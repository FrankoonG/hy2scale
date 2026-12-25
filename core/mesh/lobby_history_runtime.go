package mesh

import (
	"crypto/hmac"
	"crypto/rand"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"time"
)

const (
	lobbyDownloadBytes = 64 * 1024 * 1024
	lobbyTransferIdle  = 25 * time.Second
)

type lobbyDownload struct {
	cursor    LobbyCursor
	preparing bool
	entries   []MembershipEntry
	hashes    map[MembershipHash]struct{}
	bytes     int
	seen      time.Time
}

type lobbyRuntime struct {
	failure         string
	proposal        *LobbyProposal
	proposalSession [32]byte
	downloads       map[[32]byte]*lobbyDownload
	staged          *Membership
	stagedSession   [32]byte
	ack             MembershipHash
	approvals       map[string]*liveAdmission
}

func logLobbyAdmissionFailure(current *network, err error) {
	slog.Warn("membership admission delivery failed", "network", current.id.RoomID.String(), "error", err)
}

func (current *network) lobbyRequestLocked(peer DeviceID, session *Session, scope RendezvousScope) (LobbyMessage, bool) {
	if !current.lobbyEnabledLocked() {
		return LobbyMessage{}, false
	}
	state := current.membership.State()
	if scope.Historical || (current.membershipState.PendingJoin == nil && !scope.Mailbox &&
		scope.Invite == (MembershipHash{}) && scope.Epoch != state.Epoch.Number) {
		return LobbyMessage{}, false
	}
	message := LobbyMessage{Request: true}
	base := current.membership
	if pending := current.membershipState.PendingJoin; pending != nil {
		if current.lobby.failure == "join_denied" {
			return LobbyMessage{}, false
		}
		admitter := current.membershipState.JoinAdmitter
		if admitter == "" {
			return LobbyMessage{}, false
		}
		message.Admitter = admitter
		if current.admissionRecoveryLocked(scope) {
			invite := pending.Invite.ID()
			message.Complete, base = &invite, nil
		} else if peer != admitter || scope.Invite != pending.Invite.ID() {
			return LobbyMessage{}, false
		} else {
			message.Join, base = pending, nil
			if current.lobby.stagedSession == session.ID() && current.membershipRevision == current.membershipSaved {
				message.Ack, base = current.lobby.ack, current.lobby.staged
			}
			if pending.Invite.RequiresApproval {
				item := current.observeAdmissionLocked(session, pending.Invite, false, time.Now())
				if item == nil {
					return LobbyMessage{}, false
				}
				message.Shown = item.shown
			}
		}
	} else if scope.Invite != (MembershipHash{}) {
		return LobbyMessage{}, false
	} else if !state.HasMember(current.device) && !current.membershipState.Left {
		return LobbyMessage{}, false
	} else if !state.HasMember(peer) {
		base = nil
	}
	if base != nil {
		message.Known, message.Tips = base.HistoryFrontier()
	}
	message.WantKey = true
	if key, err := current.membership.EpochKey(current.key); err == nil {
		clear(key[:])
		message.WantKey = false
	}
	if state.HasMember(peer) && state.HasMember(current.device) && current.device < peer {
		if pair := current.membershipState.MailboxPairs[peer]; pair != ([32]byte{}) && current.membershipRevision == current.membershipSaved {
			message.Pair = &pair
		}
	}
	if download := current.lobby.downloads[session.ID()]; download != nil {
		cursor := download.cursor
		message.Cursor = &cursor
	}
	return message, true
}

func (manager *Manager) lobbyRequest(current *network, session *Session, scope RendezvousScope) (LobbyMessage, bool) {
	current.mu.Lock()
	defer current.mu.Unlock()
	if !current.authorizeLobbyLocked(session.Peer(), scope) {
		return LobbyMessage{}, false
	}
	if notice := current.removalNoticeLocked(session.Peer(), scope); notice != nil {
		return LobbyMessage{Removal: notice}, true
	}
	message, ok := current.lobbyRequestLocked(session.Peer(), session, scope)
	if now := time.Now(); ok && current.leavingLocked(now) && current.membership.State().HasMember(session.Peer()) {
		entry, _ := current.membership.departure(current.device)
		message.Removal = &entry
	}
	if current.membershipRevision != current.membershipSaved && !current.membershipSaving {
		manager.refreshMembershipLocked(current)
	}
	return message, ok
}

func (manager *Manager) expireLobby(current *network, now time.Time) {
	current.mu.Lock()
	defer current.mu.Unlock()
	for id, download := range current.lobby.downloads {
		if now.Sub(download.seen) > lobbyTransferIdle {
			delete(current.lobby.downloads, id)
		}
	}
	if proposal := current.lobby.proposal; proposal != nil && now.Sub(proposal.Seen) > lobbyTransferIdle {
		current.lobby.proposal = nil
		logLobbyAdmissionFailure(current, errors.New("no progress delivering history or waiting for epoch key acknowledgement"))
	}
	current.expireAdmissionsLocked(now)
}

// observeAdmissionLocked takes in a request, over session, of the peer
// (incoming) or of this device for admission by invite; nil: too many wait. An
// admission is the device's, not the session's: the peer proved its identity
// in each session, so a code compared in one of them is good for all.
func (current *network) observeAdmissionLocked(session *Session, invite Invite, incoming bool, now time.Time) *liveAdmission {
	newcomer := current.device
	if incoming {
		newcomer = session.Peer()
	}
	id := admissionID(newcomer, invite.ID())
	item := current.lobby.approvals[id]
	if item == nil || item.expired(now) {
		if current.lobby.approvals == nil {
			current.lobby.approvals = make(map[string]*liveAdmission)
		}
		if item == nil && !current.makeAdmissionRoomLocked(now) {
			return nil
		}
		item = &liveAdmission{PendingAdmission: PendingAdmission{ID: id, Device: session.Peer()}, invite: invite, incoming: incoming}
		current.lobby.approvals[id] = item
	}
	item.observe(session, now)
	item.seen = now
	return item
}

func (manager *Manager) serveLobby(current *network, session *Session, scope RendezvousScope, message LobbyMessage, now time.Time) (LobbyMessage, bool) {
	peer := session.Peer()
	ledger := current.membership
	state := ledger.State()
	if len(message.Entries) != 0 || message.Offer != nil || message.Failure || message.Preparing || message.More || message.Offset != 0 {
		return LobbyMessage{}, false
	}
	if current.membershipRevision != current.membershipSaved {
		return LobbyMessage{unsaved: true}, false
	}
	if !state.HasMember(current.device) && !current.membershipState.Left {
		return LobbyMessage{}, false
	}
	if message.Cursor != nil && (message.Cursor.Offset < 1 || !ValidLobbyTips(message.Cursor.Revision, message.Cursor.Tips)) {
		return LobbyMessage{}, false
	}
	if message.Join != nil && (message.Admitter != current.device || message.Join.Newcomer != peer || message.Join.Invite.ID() != scope.Invite || message.Join.Invite.Issuer != current.device) {
		return LobbyMessage{}, false
	}
	if scope.Invite != (MembershipHash{}) && message.Join == nil {
		return LobbyMessage{}, false
	}
	if message.EpochKey != nil {
		return LobbyMessage{}, false
	}
	if message.Complete != nil {
		if message.Join != nil || message.Ack != (MembershipHash{}) || !current.memberLocked(current.device) ||
			!ledger.ProvesLobbyAdmission(message.Admitter, peer, *message.Complete) {
			return LobbyMessage{}, false
		}
	} else if message.Join != nil && state.HasMember(peer) && (!current.memberLocked(current.device) ||
		!ledger.ProvesLobbyAdmission(message.Admitter, peer, message.Join.Invite.ID())) {
		return LobbyMessage{}, false
	}
	var proposal *LobbyProposal
	if message.Complete == nil && !state.HasMember(peer) {
		if message.Join == nil || !LobbyCanAdmit(state, current.device) || !message.Join.Invite.ValidAt(now.UnixMilli()) || ledger.InviteSpent(message.Join.Invite) || message.Join.Verify() != nil {
			return LobbyMessage{}, false
		}
		if message.Join.Invite.RequiresApproval {
			item := current.observeAdmissionLocked(session, message.Join.Invite, true, now)
			if item == nil {
				return LobbyMessage{}, false
			}
			if item.decision < 0 {
				return LobbyMessage{Failure: true, Denied: true}, true
			}
			if item.decision == 0 {
				// the newcomer's choice of the session to show is taken; one
				// this device never had (its request was lost, or this device
				// was restarted) is answered with this device's own
				if message.Shown != "" && !item.show(message.Shown, now) {
					return LobbyMessage{Shown: item.shown}, true
				}
				return LobbyMessage{}, false
			}
		}
		proposal = current.lobby.proposal
		if proposal != nil && current.lobby.proposalSession != session.ID() && proposal.Base == state.Revision {
			return LobbyMessage{}, false
		}
		if proposal == nil || proposal.Base != state.Revision {
			current.lobby.proposal = nil
			if message.Cursor != nil || message.Ack != (MembershipHash{}) {
				return LobbyMessage{Failure: true}, true
			}
			var err error
			proposal, err = PrepareLobbyAdmission(ledger, current.key, *message.Join, now)
			if err != nil {
				logLobbyAdmissionFailure(current, err)
				return LobbyMessage{Failure: true}, true
			}
			rand.Read(proposal.Offer.AdmissionPair[:])
			current.lobby.proposal = proposal
			current.lobby.proposalSession = session.ID()
		}
		if message.Ack != (MembershipHash{}) {
			if !hmac.Equal(message.Ack[:], proposal.Proof[:]) || !message.Join.Invite.ValidAt(now.UnixMilli()) {
				return LobbyMessage{Failure: true}, true
			}
			if err := ledger.Merge([]MembershipEntry{proposal.Entry}); err != nil {
				logLobbyAdmissionFailure(current, err)
				current.lobby.proposal = nil
				return LobbyMessage{Failure: true}, true
			}
			if !ledger.InstallEpochKey(current.key, proposal.Offer.Number, proposal.Offer.Commitment, proposal.Offer.Key) {
				manager.refreshMembershipLocked(current)
				return LobbyMessage{Failure: true}, true
			}
			current.lobby.proposal = nil
			// used up: the device, removed later, is asked about again
			delete(current.lobby.approvals, admissionID(peer, scope.Invite))
			current.setPairLocked(peer, proposal.Offer.AdmissionPair)
			manager.refreshMembershipLocked(current)
			return LobbyMessage{}, false
		}
	}
	reply, ready, err := LobbyPage(ledger, message, proposal)
	if err != nil {
		if proposal != nil {
			logLobbyAdmissionFailure(current, err)
			return LobbyMessage{Failure: true}, true
		}
		return LobbyMessage{}, false
	}
	if proposal != nil && reply.Offset+len(reply.Entries) > proposal.Progress {
		proposal.Progress, proposal.Seen = reply.Offset+len(reply.Entries), now
	}
	if proposal == nil && state.HasMember(peer) && !state.NeedsRotation && !reply.More {
		if (message.WantKey || message.Known != state.Revision) && !current.membershipState.Left {
			if key, err := ledger.EpochKey(current.key); err == nil {
				reply.EpochKey = &LobbyOffer{Number: state.Epoch.Number, Commitment: state.Epoch.Commitment, Key: key}
				ready = true
			}
		}
		if pair := current.membershipState.MailboxPairs[peer]; pair != ([32]byte{}) && (scope.Invite != (MembershipHash{}) || current.device < peer && message.Pair == nil) {
			reply.Pair, ready = &pair, true
		}
	}
	return reply, ready
}

func (current *network) allowsLobbyMessageLocked(peer DeviceID, scope RendezvousScope, message LobbyMessage) bool {
	return current.ctx.Err() == nil && current.lobbyEnabledLocked() && (!scope.Historical || message.Request) &&
		current.authorizeLobbyLocked(peer, scope) && current.removalNoticeLocked(peer, scope) == nil && ValidLobbyTips(message.Known, message.Tips)
}

func (current *network) needsLobbyPairLocked(peer DeviceID, message LobbyMessage) bool {
	if message.Pair == nil || *message.Pair == ([32]byte{}) || peer >= current.device ||
		current.membershipState.MailboxPairs[peer] != ([32]byte{}) {
		return false
	}
	state := current.membership.State()
	return state.HasMember(peer) && state.HasMember(current.device)
}

func (current *network) isSyncedLobbySupplementLocked(sessionID [32]byte, message LobbyMessage) bool {
	if current.membershipState.PendingJoin != nil || current.lobby.downloads[sessionID] != nil ||
		message.Join != nil || message.Complete != nil || message.Cursor != nil || message.Offset != 0 ||
		message.Failure || message.Preparing || message.More || message.Offer != nil || len(message.Entries) != 0 {
		return false
	}
	ledger := current.membership
	ledger.mu.RLock()
	defer ledger.mu.RUnlock()
	return ledger.state.Revision == message.Known && slices.Equal(ledger.frontier, message.Tips)
}

func (manager *Manager) handleLobby(current *network, session *Session, scope RendezvousScope, message LobbyMessage) (LobbyMessage, bool) {
	peer := session.Peer()
	sessionID := session.ID()
	if message.Join == nil {
		current.mu.Lock()
		if !current.allowsLobbyMessageLocked(peer, scope, message) {
			current.mu.Unlock()
			return LobbyMessage{}, false
		}
		if !current.needsLobbyPairLocked(peer, message) {
			if message.Request {
				reply, ready := manager.serveLobby(current, session, scope, message, time.Now())
				current.mu.Unlock()
				return reply, ready
			}
			if message.EpochKey == nil && current.isSyncedLobbySupplementLocked(sessionID, message) {
				current.mu.Unlock()
				return LobbyMessage{}, false
			}
		}
		current.mu.Unlock()
	}
	manager.rangeTxnMu.Lock()
	defer manager.rangeTxnMu.Unlock()
	current.mu.Lock()
	defer current.mu.Unlock()
	if !current.allowsLobbyMessageLocked(peer, scope, message) {
		return LobbyMessage{}, false
	}
	now := time.Now()
	if current.needsLobbyPairLocked(peer, message) {
		current.setPairLocked(peer, *message.Pair)
		manager.refreshMembershipLocked(current)
	}
	if message.Request {
		return manager.serveLobby(current, session, scope, message, now)
	}
	pending := current.membershipState.PendingJoin
	admitter := current.membershipState.JoinAdmitter
	if pending != nil && admitter == "" || (message.Preparing || message.Offer != nil || message.Failure) && (pending == nil || admitter != peer) {
		return LobbyMessage{}, false
	}
	if message.Failure && pending != nil {
		delete(current.lobby.downloads, sessionID)
		current.lobby.staged, current.lobby.ack = nil, MembershipHash{}
		current.lobby.failure = "join_delivery_failed"
		if message.Denied {
			current.lobby.failure = "join_denied"
			delete(current.lobby.approvals, admissionID(current.device, pending.Invite.ID()))
		}
		return LobbyMessage{}, false
	}
	if message.Shown != "" {
		if pending != nil && admitter == peer && scope.Invite == pending.Invite.ID() {
			if item := current.lobby.approvals[admissionID(current.device, scope.Invite)]; item != nil {
				item.show(message.Shown, time.Now())
			}
		}
		return LobbyMessage{}, false
	}
	if message.Join != nil || message.Complete != nil || message.Cursor != nil || message.Offset < 0 ||
		message.More && (len(message.Entries) == 0 || message.Offer != nil) || message.Preparing != (message.More && message.Preparing || message.Offer != nil) ||
		len(message.Entries) == 0 && message.Offer == nil && message.EpochKey == nil && message.Pair == nil {
		return LobbyMessage{}, false
	}
	state := current.membership.State()
	download := current.lobby.downloads[sessionID]
	if current.isSyncedLobbySupplementLocked(sessionID, message) {
		if (state.HasMember(current.device) || current.membershipState.Left) &&
			current.installLobbyEpochKeyLocked(peer, state, message.EpochKey) {
			current.lobby.staged, current.lobby.ack, current.lobby.failure = nil, MembershipHash{}, ""
			manager.refreshMembershipLocked(current)
		}
		return LobbyMessage{}, false
	}
	if message.Offset == 0 && (download == nil || download.cursor.Revision != message.Known || download.preparing != message.Preparing) {
		if download == nil && len(current.lobby.downloads) >= 4 && message.More {
			return LobbyMessage{}, false
		}
		download = &lobbyDownload{cursor: LobbyCursor{Revision: message.Known, Tips: message.Tips, BaseTips: message.BaseTips}, preparing: message.Preparing, hashes: make(map[MembershipHash]struct{})}
	}
	if download == nil || download.cursor.Offset != message.Offset || download.cursor.Revision != message.Known || download.preparing != message.Preparing || !slices.Equal(download.cursor.BaseTips, message.BaseTips) {
		return LobbyMessage{}, false
	}
	retained := download.bytes
	for other, active := range current.lobby.downloads {
		if other != sessionID {
			retained += active.bytes
		}
	}
	for _, encoded := range message.Entries {
		retained += len(encoded)
		if retained > lobbyDownloadBytes {
			delete(current.lobby.downloads, sessionID)
			return LobbyMessage{}, false
		}
		var entry MembershipEntry
		if json.Unmarshal(encoded, &entry) != nil || !entry.ValidShape() || entry.NetworkID != state.NetworkID {
			delete(current.lobby.downloads, sessionID)
			return LobbyMessage{}, false
		}
		hash := entry.Hash()
		if _, duplicate := download.hashes[hash]; duplicate {
			delete(current.lobby.downloads, sessionID)
			return LobbyMessage{}, false
		}
		download.hashes[hash] = struct{}{}
		download.bytes += len(encoded)
		download.entries = append(download.entries, entry)
	}
	if message.More {
		download.cursor.Offset, download.seen = len(download.entries), now
		if current.lobby.downloads == nil {
			current.lobby.downloads = make(map[[32]byte]*lobbyDownload)
		}
		current.lobby.downloads[sessionID] = download
		return current.lobbyRequestLocked(peer, session, scope)
	}
	delete(current.lobby.downloads, sessionID)
	base := current.membership
	if pending != nil && current.lobby.staged != nil && current.lobby.stagedSession == session.ID() {
		base = current.lobby.staged
	}
	remote, valid := base.ReplayLobbyHistory(message.Tips, download.entries)
	if !valid {
		return LobbyMessage{}, false
	}
	remoteState := remote.State()
	if remoteState.Revision != message.Known || !state.HasMember(peer) && !remoteState.HasMember(peer) {
		return LobbyMessage{}, false
	}
	if offer := message.Offer; offer != nil {
		if scope.Invite != pending.Invite.ID() || !LobbyCanAdmit(remoteState, peer) || !LobbyCanAdmit(remoteState, pending.Invite.Issuer) ||
			offer.Number <= remoteState.Epoch.Number || offer.Entry == (MembershipHash{}) {
			return LobbyMessage{}, false
		}
		key := offer.Key
		if !ValidateEpochKey(state.NetworkID, offer.Number, offer.Commitment, key) {
			return LobbyMessage{}, false
		}
		current.joinOfferedSettings = &remoteState.Settings
		preflight := manager.checkRangeSettings(current, remoteState.Settings)
		manager.refreshRangeClaimLocked(current)
		if preflight != nil || current.rangeConflict != "" {
			clear(key[:])
			current.lobby.staged, current.lobby.ack = nil, MembershipHash{}
			return LobbyMessage{}, false
		}
		current.lobby.staged, current.lobby.ack = remote, LobbyKeyAck(key, offer.Entry)
		current.lobby.stagedSession = session.ID()
		if candidate := current.membershipState.JoinCandidate; candidate == nil || *candidate != *offer {
			staged := *offer
			current.membershipState.JoinCandidate = &staged
			manager.refreshMembershipLocked(current)
		}
		clear(key[:])
		current.lobby.failure = ""
		return current.lobbyRequestLocked(peer, session, scope)
	}
	if pending != nil && (!remoteState.HasMember(peer) || !remote.ProvesLobbyAdmission(admitter, current.device, pending.Invite.ID())) {
		return LobbyMessage{}, false
	}
	if pending != nil && current.admissionRecoveryLocked(scope) {
		candidate := current.membershipState.JoinCandidate
		if !remote.ProvesLobbyAdmissionEntry(admitter, current.device, pending.Invite.ID(), candidate.Entry) || remoteState.NeedsRotation ||
			(!scope.Mailbox && (remoteState.Epoch.Number != candidate.Number || remoteState.Epoch.Commitment != candidate.Commitment)) {
			return LobbyMessage{}, false
		}
	}
	if !state.HasMember(current.device) && !current.membershipState.Left && !remoteState.HasMember(current.device) {
		return LobbyMessage{}, false
	}
	if pending == nil && remoteState.NeedsRotation && !state.NeedsRotation && !current.membershipState.Left && !manager.couldRotateLocked(current) {
		return LobbyMessage{}, false // asked for again: see acceptLobbyLeave
	}
	if pending == nil && !current.membershipState.Left && state.HasMember(peer) && !remoteState.HasMember(peer) && !current.takesLeaveLocked(peer, now) {
		return LobbyMessage{}, false // its own leave, not this device's to take yet
	}
	if pending != nil {
		if !current.membership.MergeLobbyAdmission(remote, admitter, peer, current.device, pending.Invite.ID()) {
			return LobbyMessage{}, false
		}
	} else if err := current.membership.Merge(download.entries); err != nil {
		return LobbyMessage{}, false
	} else {
		manager.rotateAtOnceLocked(current, state.HasMember(peer) && !remoteState.HasMember(peer))
	}
	merged := current.membership.State()
	changed := state.Revision != merged.Revision
	if current.installLobbyEpochKeyLocked(peer, merged, message.EpochKey) {
		changed = true
	}
	if pending != nil && merged.HasMember(current.device) && message.Pair != nil && *message.Pair != ([32]byte{}) {
		current.setPairLocked(peer, *message.Pair)
		changed = true
	}
	if pending != nil && merged.HasMember(current.device) && current.membershipState.JoinCandidate != nil {
		if pair := current.membershipState.JoinCandidate.AdmissionPair; pair != ([32]byte{}) {
			current.setPairLocked(admitter, pair)
		}
	}
	if changed {
		current.lobby.staged, current.lobby.ack, current.lobby.failure = nil, MembershipHash{}, ""
		manager.refreshMembershipLocked(current)
	}
	return LobbyMessage{}, false
}

func (current *network) installLobbyEpochKeyLocked(peer DeviceID, state MembershipState, offer *LobbyOffer) bool {
	if offer == nil || !state.HasMember(peer) || state.NeedsRotation {
		return false
	}
	key, err := current.membership.EpochKey(current.key)
	clear(key[:])
	return err != nil && current.membership.InstallEpochKey(current.key, offer.Number, offer.Commitment, offer.Key)
}
