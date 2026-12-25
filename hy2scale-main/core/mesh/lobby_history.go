package mesh

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"time"
)

const lobbyPageBytes = 128 * 1024

type LobbyProposal struct {
	Base     MembershipHash
	Entry    MembershipEntry
	Offer    LobbyOffer
	Proof    MembershipHash
	Progress int
	Seen     time.Time
}

func LobbyCanAdmit(state MembershipState, device DeviceID) bool {
	return state.Members[device].Allows(MembershipJoin) && !state.NeedsRotation
}

func lobbyHistory(records map[MembershipHash]MembershipEntry, tips []MembershipHash) (map[MembershipHash]MembershipEntry, bool) {
	history := make(map[MembershipHash]MembershipEntry)
	stack := slices.Clone(tips)
	for len(stack) != 0 {
		hash := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if _, seen := history[hash]; seen {
			continue
		}
		entry, exists := records[hash]
		if !exists {
			return nil, false
		}
		history[hash] = entry
		stack = append(stack, entry.Frontier...)
	}
	return history, true
}

func (ledger *Membership) ReplayLobbyHistory(tips []MembershipHash, entries []MembershipEntry) (*Membership, bool) {
	ledger.mu.RLock()
	combined := maps.Clone(ledger.entries)
	network, founder := ledger.state.NetworkID, ledger.state.Founder
	ledger.mu.RUnlock()
	received := make(map[MembershipHash]struct{}, len(entries))
	for _, entry := range entries {
		hash := entry.Hash()
		if _, duplicate := received[hash]; duplicate {
			return nil, false
		}
		received[hash] = struct{}{}
		combined[hash] = entry
	}
	history, complete := lobbyHistory(combined, tips)
	if !complete {
		return nil, false
	}
	for hash := range received {
		if _, exists := history[hash]; !exists {
			return nil, false
		}
	}
	remote, err := ReplayMembership(network, founder, slices.Collect(maps.Values(history)))
	return remote, err == nil
}

func (ledger *Membership) MergeLobbyAdmission(remote *Membership, admitter, peer, newcomer DeviceID, invite MembershipHash) bool {
	remote.mu.RLock()
	remoteEntries := remote.entries
	remote.mu.RUnlock()
	entries := make([]MembershipEntry, 0, len(remoteEntries))
	ledger.mu.Lock()
	defer ledger.mu.Unlock()
	for hash, entry := range remoteEntries {
		if _, known := ledger.entries[hash]; !known {
			entries = append(entries, entry)
		}
	}
	var merged *Membership
	if len(ledger.entries) != 0 {
		merged = &Membership{state: ledger.state, entries: maps.Clone(ledger.entries)}
	}
	if merged != nil && (merged.Merge(entries) != nil || !merged.State().HasMember(peer) || !merged.ProvesLobbyAdmission(admitter, newcomer, invite)) {
		return false
	}
	return ledger.mergeLocked(entries, time.Now()) == nil
}

func ValidLobbyTips(known MembershipHash, tips []MembershipHash) bool {
	if len(tips) == 0 {
		return known == (MembershipHash{})
	}
	return slices.IsSortedFunc(tips, compareMembershipHash) &&
		sha256.Sum256(membershipPayload("revision", tips)) == known
}

func LobbyKeyAck(key GroupKey, entry MembershipHash) MembershipHash {
	mac := hmac.New(sha256.New, key[:])
	mac.Write([]byte(membershipDomain + "lobby/admission-ack\x00"))
	mac.Write(entry[:])
	return MembershipHash(mac.Sum(nil))
}

func PrepareLobbyAdmission(ledger *Membership, private ed25519.PrivateKey, request JoinRequest, now time.Time) (*LobbyProposal, error) {
	ledger.mu.RLock()
	staged := &Membership{state: ledger.state, frontier: slices.Clone(ledger.frontier), entries: maps.Clone(ledger.entries)}
	ledger.mu.RUnlock()
	entry, err := staged.AppendJoin(private, request, now)
	if err != nil {
		return nil, err
	}
	key, err := staged.EpochKey(private)
	if err != nil {
		return nil, err
	}
	offer := LobbyOffer{Entry: entry.Hash(), Number: entry.Epoch.Number, Commitment: entry.Epoch.Commitment, Key: key}
	return &LobbyProposal{Base: ledger.State().Revision, Entry: entry, Offer: offer, Proof: LobbyKeyAck(key, offer.Entry), Seen: now}, nil
}

func LobbyPage(ledger *Membership, request LobbyMessage, proposal *LobbyProposal) (LobbyMessage, bool, error) {
	ledger.mu.RLock()
	revision := ledger.state.Revision
	if request.Cursor == nil && proposal == nil && revision == request.Known && slices.Equal(ledger.frontier, request.Tips) {
		tips := slices.Clone(ledger.frontier)
		ledger.mu.RUnlock()
		return LobbyMessage{Known: revision, Tips: tips, BaseTips: request.Tips}, false, nil
	}
	tips, baseTips := slices.Clone(ledger.frontier), request.Tips
	offset := 0
	if request.Cursor != nil {
		cursor := request.Cursor
		revision, tips, offset = cursor.Revision, cursor.Tips, cursor.Offset
		baseTips = cursor.BaseTips
	}
	if proposal != nil && revision != proposal.Base {
		ledger.mu.RUnlock()
		return LobbyMessage{}, false, errors.New("admission history changed during delivery")
	}
	history, found := lobbyHistory(ledger.entries, tips)
	known, baseFound := lobbyHistory(ledger.entries, baseTips)
	if !baseFound {
		baseTips = nil
	}
	ledger.mu.RUnlock()
	if !found {
		return LobbyMessage{}, false, errors.New("requested history snapshot unavailable")
	}
	for hash := range known {
		delete(history, hash)
	}
	ordered := orderMembershipEntries(history)
	if offset > len(ordered) {
		return LobbyMessage{}, false, errors.New("history cursor out of range")
	}
	reply := LobbyMessage{Known: revision, Tips: tips, BaseTips: baseTips, Offset: offset, Preparing: proposal != nil}
	encoded := 0
	for _, item := range ordered[offset:] {
		record, err := json.Marshal(item.entry)
		if err != nil {
			return LobbyMessage{}, false, err
		}
		if len(reply.Entries) != 0 && encoded+len(record)+1 > lobbyPageBytes {
			break
		}
		reply.Entries = append(reply.Entries, record)
		encoded += len(record) + 1
	}
	reply.More = offset+len(reply.Entries) < len(ordered)
	if proposal != nil && !reply.More {
		reply.Offer = &proposal.Offer
	}
	wire, err := json.Marshal(reply)
	if err != nil || len(wire)+256 > lobbyMaxMessage {
		return LobbyMessage{}, false, errors.New("history page exceeds transport frame budget")
	}
	return reply, len(reply.Entries) != 0 || reply.Offer != nil, nil
}
