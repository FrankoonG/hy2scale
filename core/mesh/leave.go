package mesh

import "time"

// A device that left stays in the lobby of the epoch it left (in node rooms
// and on public relays), its leave entry in each request, until a member has
// taken it: otherwise the others would list the device for good, and the
// creator could not leave after it. A member met in a retained lobby (the
// others are in a newer epoch) takes it there.
const (
	// leaveOffer: the longest it stays for that, from when it left
	leaveOffer = 7 * 24 * time.Hour
	// leaveSettle: a member that has the entry ends its session with the
	// device (it idles out here after 110 s); once every session has been
	// gone for this long, no member met still lacks the entry
	leaveSettle = 90 * time.Second
	// leaveHold: how long a member that sees the creator online leaves the
	// entry to it (takesLeaveLocked)
	leaveHold = 10 * time.Second
)

// leavingLocked: this device left the network by its own entry and may still
// have to hand that entry over.
func (current *network) leavingLocked(now time.Time) bool {
	if current.membership == nil || !current.membershipState.Left {
		return false
	}
	entry, departed := current.membership.departure(current.device)
	return departed && entry.Change.Kind == MembershipLeave && now.Sub(time.UnixMilli(entry.Clock.Physical)) < leaveOffer
}

// takesLeaveLocked: this device takes in the leave entry a device offers it
// now. A leave without a rotation takes the data plane down, so with the
// creator online the others leave it to the creator, who rotates at once
// (rotateAtOnceLocked), and get both from it; one still offered it after
// leaveHold (the creator does not meet the device) takes it.
func (current *network) takesLeaveLocked(device DeviceID, now time.Time) bool {
	owner := current.membership.State().Owner
	link := current.linkLocked()
	if owner == current.device || owner == "" || owner == device ||
		!current.nodePeerLocked(owner) && (link == nil || !link.peerOnlineLocked(owner)) {
		return true
	}
	since, held := current.leaveHeld[device]
	if !held || now.Sub(since) > time.Minute {
		if current.leaveHeld == nil || len(current.leaveHeld) > MaxMembers {
			current.leaveHeld = make(map[DeviceID]time.Time)
		}
		current.leaveHeld[device] = now
		return false
	}
	return now.Sub(since) >= leaveHold
}

// acceptLobbyLeave takes in the leave entry of peer, sent by peer itself; it
// reports whether the entry holds. One that names history this device does
// not have yet does not merge: the history is asked for as usual.
func (manager *Manager) acceptLobbyLeave(current *network, peer DeviceID, scope RendezvousScope, entry MembershipEntry) bool {
	manager.rangeTxnMu.Lock()
	defer manager.rangeTxnMu.Unlock()
	current.mu.Lock()
	defer current.mu.Unlock()
	if entry.Author != peer || current.membershipState.PendingJoin != nil || current.membershipState.Left ||
		!current.authorizeLobbyLocked(peer, scope) || !current.membership.State().HasMember(peer) || !current.takesLeaveLocked(peer, time.Now()) ||
		current.membership.Merge([]MembershipEntry{entry}) != nil {
		return false
	}
	manager.rotateAtOnceLocked(current)
	manager.refreshMembershipLocked(current)
	return !current.membership.State().HasMember(peer)
}

// rotateAtOnceLocked: a merged leave (unlike a removal, which brings its own
// epoch) leaves the network without a usable epoch, and its data plane down,
// until someone rotates. The creator does so in the same step; without it
// the members elect one (lobby_rotation.go), which takes some seconds.
func (manager *Manager) rotateAtOnceLocked(current *network) {
	state := current.membership.State()
	if state.NeedsRotation && state.Members[current.device] == RoleCreator && manager.rotationReadyLocked(current, state) {
		_, _ = current.membership.Append(current.key, MembershipChange{Kind: MembershipRotate}, time.Now())
	}
}

// finishLeaveLocked ends that once the entry was taken or leaveOffer has
// passed: the epoch's key is forgotten (also in the saved membership), and
// with it the lobby.
func (manager *Manager) finishLeaveLocked(current *network, now time.Time) {
	if !current.membershipState.Left || current.membershipState.EpochSecret == (GroupKey{}) ||
		current.membershipRevision != current.membershipSaved {
		return
	}
	if current.leavingLocked(now) {
		if current.leaveServed.IsZero() || now.Sub(current.leaveServed) < leaveSettle {
			return
		}
	} else if entry, departed := current.membership.departure(current.device); !departed || entry.Change.Kind != MembershipLeave {
		return
	}
	current.leaveServed = time.Time{}
	current.membership.forgetEpochKey()
	clear(current.membershipState.EpochSecret[:])
	manager.refreshMembershipLocked(current)
}

// forgetEpochKey drops the locally cached epoch key.
func (ledger *Membership) forgetEpochKey() {
	ledger.mu.Lock()
	defer ledger.mu.Unlock()
	clear(ledger.localKey[:])
	ledger.localDevice = ""
}
