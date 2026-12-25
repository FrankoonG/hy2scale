package mesh

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"slices"
	"time"
)

func (manager *Manager) syncLobby(ctx context.Context, current *network, stream MemberStream, scope RendezvousScope) {
	hooks := LobbyHooks{
		Device: current.device, PeerLimit: MaxMembers,
		Authorize: func(peer DeviceID) bool {
			current.mu.Lock()
			defer current.mu.Unlock()
			return current.authorizeLobbyLocked(peer, scope)
		},
		Notice: func(raw []byte) {
			var entry MembershipEntry
			if json.Unmarshal(raw, &entry) != nil {
				return
			}
			// the entry is signed: the ledger checks its author and rights
			manager.rangeTxnMu.Lock()
			defer manager.rangeTxnMu.Unlock()
			current.mu.Lock()
			defer current.mu.Unlock()
			if entry.Change.Kind == MembershipLeave {
				current.leaveTakenLocked(entry)
				return
			}
			if current.membershipState.PendingJoin != nil || current.membershipState.Left {
				return
			}
			if current.membership.acceptRemoval(current.device, entry) {
				manager.refreshMembershipLocked(current)
				return
			}
			// one this device cannot merge yet (it is behind on the epochs;
			// a retained lobby tells a beaconer the removals of its epoch):
			// removed itself, it no longer speaks for the network in any
			// lobby; another member removed, it refuses that device until
			// its ledger decides
			target, ok := current.membership.toldRemoval(entry)
			switch {
			case !ok:
			case target == current.device:
				current.toldRemoved = &entry
				manager.refreshMembershipLocked(current)
			case current.toldRemovedPeers[target] == (MembershipHash{}) && len(current.toldRemovedPeers) < MaxMembers:
				if current.toldRemovedPeers == nil {
					current.toldRemovedPeers = make(map[DeviceID]MembershipHash)
				}
				current.toldRemovedPeers[target] = entry.Hash()
			}
		},
		Quiet: func(peer DeviceID) bool {
			current.mu.Lock()
			defer current.mu.Unlock()
			if current.nodePeerLocked(peer) {
				return true
			}
			link := current.linkLocked()
			return link != nil && link.reachableLocked(peer)
		},
		Opened: func(session *Session) {
			current.mu.Lock()
			defer current.mu.Unlock()
			peer := session.Peer()
			state := current.membership.State()
			if current.authorizeLobbyLocked(peer, scope) && !current.membershipState.Left && state.HasMember(current.device) && state.HasMember(peer) {
				if _, generated := current.pairForLobbyLocked(peer); generated {
					manager.refreshMembershipLocked(current)
				}
			}
		},
		Request: func(session *Session) (LobbyMessage, bool) {
			if !scope.Historical && !scope.Mailbox && scope.Invite == (MembershipHash{}) && scope.Peer == "" {
				current.mu.Lock()
				current.noteLobbyLiveLocked(session.Peer(), time.Now())
				current.mu.Unlock()
			}
			message, ok := manager.lobbyRequest(current, session, scope)
			if ok && message.Removal == nil {
				message.Directory = manager.directoryAdvertisement(current, session.Peer(), scope, nil)
			}
			return message, ok
		},
		Handle: func(session *Session, message LobbyMessage) (LobbyMessage, bool) {
			if message.Removal != nil && (message.Removal.Change.Kind != MembershipLeave || manager.acceptLobbyLeave(current, session.Peer(), scope, *message.Removal)) {
				manager.acceptLobbyRemoval(current, session.Peer(), scope, *message.Removal)
				return LobbyMessage{}, false
			}
			if message.Directory != nil {
				manager.directoryAdvertisement(current, session.Peer(), scope, message.Directory)
			}
			return manager.handleLobby(current, session, scope, message)
		},
		Expire: func(now time.Time) { manager.expireLobby(current, now) },
		Behind: func(peer DeviceID, message LobbyMessage) bool {
			current.mu.Lock()
			defer current.mu.Unlock()
			if message.Removal != nil && (message.Removal.Author != peer || !current.takesLeaveLocked(peer, time.Now())) {
				return false
			}
			return current.membershipState.PendingJoin == nil && ValidLobbyTips(message.Known, message.Tips) &&
				slices.ContainsFunc(message.Tips, func(tip MembershipHash) bool { return !current.membership.knows(tip) })
		},
	}
	if scope.Historical {
		// one member answers a beacon in a retained lobby: the members this
		// device sees online (itself included) take turns in the order of a
		// hash of the beacon's tag and a 30 s slot; the next one answers only
		// when no one has by its turn (the first may still be in that epoch,
		// or offline after all)
		hooks.ResponderRank = func(tag Tag, now time.Time) int {
			current.mu.Lock()
			defer current.mu.Unlock()
			state := current.membership.State()
			if !state.HasMember(current.device) {
				return -1
			}
			link := current.linkLocked()
			slot := binary.BigEndian.AppendUint64(nil, uint64(now.Unix()/30))
			key := func(device DeviceID) []byte {
				mac := hmac.New(sha256.New, scope.Secret[:])
				mac.Write(tag[:])
				mac.Write(slot)
				mac.Write([]byte(device))
				return mac.Sum(nil)
			}
			own := key(current.device)
			rank := 0
			for device := range state.Members {
				if device == current.device || !current.nodePeerLocked(device) && (link == nil || !link.peerOnlineLocked(device)) {
					continue
				}
				if bytes.Compare(key(device), own) < 0 {
					rank++
				}
			}
			return rank
		}
		// to any beaconer: the removals made in that epoch or before (each
		// entry names the epoch it was made in), which every device of that
		// epoch knew or was told then; a removal made in a later epoch is
		// none of theirs (one of a member removed there goes in its own
		// epoch's lobby, which those removed earlier never knew)
		hooks.Notices = func() [][]byte {
			current.mu.Lock()
			defer current.mu.Unlock()
			var notices [][]byte
			for _, entry := range current.retainedNoticesLocked(scope) {
				if raw, err := json.Marshal(entry); err == nil {
					notices = append(notices, raw)
				}
			}
			return notices
		}
		// a device refused there (shown in a handshake, or its session ended
		// by its removal) learns its own removal, if it was removed and was
		// not told already (one made in a later epoch; never another's): one
		// answer carries one notice
		hooks.RemovalNotice = func(peer DeviceID) []byte {
			current.mu.Lock()
			defer current.mu.Unlock()
			entry := current.removalNoticeLocked(peer, scope)
			if entry == nil || current.membership.State().HasMember(peer) {
				return nil
			}
			for _, told := range current.retainedNoticesLocked(scope) {
				if told.Hash() == entry.Hash() {
					return nil
				}
			}
			raw, err := json.Marshal(*entry)
			if err != nil {
				return nil
			}
			return raw
		}
	}
	if !scope.Mailbox && scope.Invite == (MembershipHash{}) {
		hooks.LeaveNotice = func(peer DeviceID) []byte {
			current.mu.Lock()
			defer current.mu.Unlock()
			return current.leaveNoticeLocked(peer)
		}
	}
	if !scope.Historical && !scope.Mailbox && scope.Invite == (MembershipHash{}) {
		hooks.RotationState = func() (MembershipState, bool) {
			current.mu.Lock()
			defer current.mu.Unlock()
			state := current.membership.State()
			if manager.keyRecoveryDueLocked(current, state, time.Now()) {
				state.NeedsRotation = true // the election runs to rekey
			}
			return state, manager.rotationReadyLocked(current, state)
		}
		hooks.Rotate = func(revision MembershipHash, now time.Time) {
			manager.rotateLobby(current, revision, now)
		}
	}
	RunLobby(ctx, stream, scope, current.key, hooks)
}

func (current *network) authorizeLobbyLocked(peer DeviceID, scope RendezvousScope) bool {
	if current.ctx.Err() != nil || !current.lobbyEnabledLocked() || scope.Peer != "" && peer != scope.Peer || current.peerToldRemovedLocked(peer) {
		return false
	}
	state := current.membership.State()
	removedPeer := current.removalNoticeLocked(peer, scope) != nil
	if scope.Historical {
		// a retained lobby serves members only: a removed device (holding
		// that epoch's key) learns nothing there, not even who is online;
		// the ledger, not a memory of notices sent, decides
		if current.membershipState.Left || !state.HasMember(peer) || !state.HasMember(current.device) || scope.Room == current.membershipLobbyScope.Room {
			return false
		}
		now := time.Now()
		for _, lobby := range current.membershipState.RecoveryLobbies {
			if lobby.scope() == scope && lobby.retained(state.Epoch.Number, now) {
				return true
			}
		}
		return false
	}
	if scope.Invite != (MembershipHash{}) {
		if pending := current.membershipState.PendingJoin; pending != nil {
			return pending.Invite.ID() == scope.Invite && peer == pending.Invite.Issuer
		}
		return !current.membershipState.Left && LobbyCanAdmit(state, current.device)
	}
	if current.membershipState.PendingJoin != nil && current.admissionRecoveryLocked(scope) {
		return !current.membershipState.Left
	}
	if !scope.Mailbox && (scope.Epoch != state.Epoch.Number || !current.membershipState.Left && scope.Room != current.membershipLobbyScope.Room) {
		return false
	}
	return removedPeer || state.HasMember(peer) && (state.HasMember(current.device) || current.membershipState.Left && !scope.Mailbox)
}

// peerToldRemovedLocked: this device was told peer's removal (a signed entry
// it could not merge yet) and its ledger has not taken that entry in since.
func (current *network) peerToldRemovedLocked(peer DeviceID) bool {
	hash, ok := current.toldRemovedPeers[peer]
	if !ok {
		return false
	}
	if current.membership.knows(hash) || current.membershipState.PendingJoin != nil {
		delete(current.toldRemovedPeers, peer)
		return false
	}
	return true
}

// retainedNoticesLocked: the removals a retained lobby of scope tells any
// beaconer: those made in its epoch or before (an entry names the epoch it
// was made in), the last 8.
func (current *network) retainedNoticesLocked(scope RendezvousScope) []MembershipEntry {
	if current.membershipState.Left || !current.membership.State().HasMember(current.device) {
		return nil
	}
	state := current.membership.State()
	entries := current.membership.Entries()
	epochs := make(map[MembershipHash]uint64)
	for _, entry := range entries {
		if entry.Epoch != nil {
			epochs[entry.Epoch.Commitment] = entry.Epoch.Number
		}
	}
	var notices []MembershipEntry
	for _, entry := range entries {
		if entry.Change.Kind != MembershipRemove || state.HasMember(entry.Change.Target) {
			continue
		}
		if number, ok := epochs[entry.PriorEpoch]; entry.PriorEpoch != (MembershipHash{}) && (!ok || number > scope.Epoch) {
			continue
		}
		notices = append(notices, entry)
	}
	return notices[max(0, len(notices)-8):]
}

func (current *network) removalNoticeLocked(peer DeviceID, scope RendezvousScope) *MembershipEntry {
	if scope.Invite != (MembershipHash{}) || scope.Mailbox || current.membershipState.Left ||
		!current.membership.State().HasMember(current.device) {
		return nil
	}
	entry, ok := current.membership.departure(peer)
	if !ok || entry.Change.Kind != MembershipRemove {
		return nil
	}
	return &entry
}

func (manager *Manager) acceptLobbyRemoval(current *network, peer DeviceID, scope RendezvousScope, entry MembershipEntry) {
	manager.rangeTxnMu.Lock()
	defer manager.rangeTxnMu.Unlock()
	current.mu.Lock()
	defer current.mu.Unlock()
	if current.membershipState.PendingJoin != nil || current.membershipState.Left ||
		!current.authorizeLobbyLocked(peer, scope) || !current.membership.State().HasMember(peer) ||
		!current.membership.acceptRemoval(current.device, entry) {
		return
	}
	manager.refreshMembershipLocked(current)
}
