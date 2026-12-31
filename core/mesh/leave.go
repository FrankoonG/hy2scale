package mesh

import (
	"encoding/json"
	"errors"
	"slices"
	"time"
)

// A device that left stays in the lobby of the epoch it left (in node rooms
// and on public relays), its leave entry in each request, until a member says
// it has it (the entry comes back as a notice): otherwise the others would
// list the device for good, and the creator could not leave after it. A
// member met in a retained lobby (the others are in a newer epoch) takes it,
// or says so, there.
const (
	// leaveOffer: the longest it stays for that, from when it left
	leaveOffer = 7 * 24 * time.Hour
	// leaveHold: how long each member before this one has to take the entry
	// (takesLeaveLocked); at most leaveTurns of them are waited for
	leaveHold  = 10 * time.Second
	leaveTurns = 6
	// maxDeleted: networks kept for their leave after the user deleted them
	maxDeleted = 8
)

// leavingLocked: this device left the network by its own entry and may still
// have to hand that entry over.
func (current *network) leavingLocked(now time.Time) bool {
	if current.membership == nil || !current.membershipState.Left {
		return false
	}
	entry, departed := current.membership.departure(current.device)
	return departed && entry.Change.Kind == MembershipLeave &&
		(current.cfg.Rejoin != "" || now.Sub(time.UnixMilli(entry.Clock.Physical)) < leaveOffer)
}

// leaveNoticeLocked: the entry by which device left, for a device this one
// has not as a member any more. Not before that is saved: the device that left
// does not say it again once told, and a crash here would lose it for good.
func (current *network) leaveNoticeLocked(device DeviceID) []byte {
	if current.membershipState.PendingJoin != nil || current.membershipState.Left || current.membershipRevision != current.membershipSaved {
		return nil
	}
	entry, departed := current.membership.departure(device)
	if !departed || entry.Change.Kind != MembershipLeave {
		return nil
	}
	raw, err := json.Marshal(entry)
	if err != nil {
		return nil
	}
	return raw
}

// leaveTakenLocked: a member sent this device's own leave entry back, or the
// entry by which it was removed meanwhile (the others do not list it then
// either).
func (current *network) leaveTakenLocked(entry MembershipEntry) {
	own, departed := current.membership.departure(current.device)
	if !current.membershipState.Left || !departed {
		return
	}
	state := current.membership.State()
	if own.Hash() == entry.Hash() || entry.Change.Kind == MembershipRemove && entry.Change.Target == current.device && entry.Author != current.device &&
		entry.NetworkID == state.NetworkID && state.Members[entry.Author].Allows(MembershipRemove) && entry.signatureValid() {
		current.leaveTaken = true
	}
}

// leaveTurnLocked: this device's turn to take a leave in and rotate: 0 the
// creator if it is online, then the members online by device ID (as in the
// election). Two members rotating at the same moment would each be alone in
// its epoch until they meet again.
func (current *network) leaveTurnLocked(leaver DeviceID) (turn int) {
	state := current.membership.State()
	if state.Owner == current.device {
		return 0
	}
	link := current.linkLocked()
	for device := range state.Members {
		if device != current.device && device != leaver && (device == state.Owner || device < current.device) &&
			(current.nodePeerLocked(device) || link != nil && link.peerOnlineLocked(device)) {
			turn++
		}
	}
	return turn
}

// heldLeave: a leave this device leaves to the members before it, since when
// its turn is turn.
type heldLeave struct {
	since, seen time.Time
	turn        int
}

// takesLeaveLocked: this device takes in the leave entry a member offers it
// now. A leave without a rotation takes the data plane down, so the members
// leave it to one of them, which rotates at once (rotateAtOnceLocked), and
// get both from it: to the first by turn (leaveTurnLocked), to the next ones
// each leaveHold later (those before do not meet the device). A turn that
// changed (a member before this one went offline, seen by the others at the
// same moment) starts anew.
func (current *network) takesLeaveLocked(device DeviceID, now time.Time) bool {
	turn := min(current.leaveTurnLocked(device), leaveTurns)
	if turn == 0 {
		return true
	}
	for other, held := range current.leaveHeld {
		if now.Sub(held.seen) > time.Minute {
			delete(current.leaveHeld, other)
		}
	}
	held, ok := current.leaveHeld[device]
	if !ok || held.turn != turn {
		held = heldLeave{since: now, turn: turn}
	}
	held.seen = now
	if current.leaveHeld == nil {
		current.leaveHeld = make(map[DeviceID]heldLeave)
	}
	current.leaveHeld[device] = held
	return now.Sub(held.since) >= time.Duration(turn)*leaveHold
}

// acceptLobbyLeave takes in the leave entry of peer, sent by peer itself; it
// reports whether the entry holds. One that names history this device does
// not have yet does not merge: the history is asked for as usual. Nor is one
// taken while this device could not rotate (its membership is being saved):
// it is offered again within seconds.
func (manager *Manager) acceptLobbyLeave(current *network, peer DeviceID, scope RendezvousScope, entry MembershipEntry) bool {
	manager.rangeTxnMu.Lock()
	defer manager.rangeTxnMu.Unlock()
	current.mu.Lock()
	defer current.mu.Unlock()
	if entry.Author != peer || current.membershipState.PendingJoin != nil || current.membershipState.Left ||
		!current.authorizeLobbyLocked(peer, scope) || !current.membership.State().HasMember(peer) || !current.takesLeaveLocked(peer, time.Now()) ||
		!manager.couldRotateLocked(current) || current.membership.Merge([]MembershipEntry{entry}) != nil {
		return false
	}
	manager.rotateAtOnceLocked(current, true)
	manager.refreshMembershipLocked(current)
	return !current.membership.State().HasMember(peer)
}

// rotateAtOnceLocked: a merged leave (unlike a removal, which brings its own
// epoch) leaves the network without a usable epoch, and its data plane down,
// until someone rotates. The device that took it from the one that left does
// so in the same step (took); one that got it from another member without a
// rotation joins the election (lobby_rotation.go), which takes some seconds.
// The election needs the lobby of the epoch, though: a leave made in an
// earlier epoch than the others are in takes the ledger back to that one
// (what followed did not know of the leave), whose key a member that joined
// later never had, and closes the lobby they share. Whoever has it rotates
// then.
func (manager *Manager) rotateAtOnceLocked(current *network, took bool) {
	state := current.membership.State()
	if state.NeedsRotation && (took || state.Epoch.Number < current.membershipLobbyEpoch.Number) &&
		manager.rotationReadyLocked(current, state) {
		_, _ = current.membership.Append(current.key, MembershipChange{Kind: MembershipRotate}, time.Now())
	}
}

// couldRotateLocked: rotateAtOnceLocked would rotate if a merge asked for it.
func (manager *Manager) couldRotateLocked(current *network) bool {
	state := current.membership.State()
	state.NeedsRotation = true
	return manager.rotationReadyLocked(current, state)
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
		if !current.leaveTaken {
			return
		}
	} else if entry, departed := current.membership.departure(current.device); !departed || entry.Change.Kind != MembershipLeave {
		return
	}
	current.leaveTaken = false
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

// leaveUntold: this device left network id, and no member that stays is known
// to have the leave, or that is still being saved (a network put in its place
// then could be overwritten).
func (manager *Manager) leaveUntold(id string) bool {
	current := manager.networkByID(id)
	if current == nil {
		return false
	}
	current.mu.Lock()
	defer current.mu.Unlock()
	return current.leavingLocked(time.Now()) && len(current.membership.State().Members) != 0 &&
		(current.membershipState.EpochSecret != (GroupKey{}) && !current.leaveTaken || current.membershipRevision != current.membershipSaved)
}

// deletedLocked: the network was deleted by the user and has no leave to hand
// over any more. It is true once a minute, in case dropping it fails.
func (current *network) deletedLocked(now time.Time) bool {
	if !current.cfg.Deleted || current.leavingLocked(now) && current.membershipState.EpochSecret != (GroupKey{}) ||
		current.membershipRevision != current.membershipSaved || now.Sub(current.dropTried) < time.Minute {
		return false
	}
	current.dropTried = now
	return true
}

// dropDeleted installs the controller as what drops a deleted network
// (deletedLocked) from the configuration.
func (controller *Controller) dropDeleted() {
	if controller.manager == nil {
		return
	}
	drop := func(id string) {
		controller.mu.Lock()
		defer controller.mu.Unlock()
		_ = controller.dropDeletedLocked(id)
	}
	controller.manager.deletedDrop.Store(&drop)
}

// dropDeletedLocked drops network id if the user deleted it (controller.mu
// held), or starts the join that waited for it.
func (controller *Controller) dropDeletedLocked(id string) error {
	errKept := errors.New("kept")
	drop := func(enabled bool) error {
		return controller.edit(func(cfg *Config) error {
			index := networkIndex(*cfg, id)
			if index < 0 || !cfg.Networks[index].Deleted {
				return errKept
			}
			old := cfg.Networks[index]
			if old.Rejoin == "" {
				cfg.Networks = slices.Delete(cfg.Networks, index, index+1)
				return nil
			}
			network, err := old.joinAgain(cfg.DeviceSeed)
			if err != nil {
				return err
			}
			network.Enabled = network.Enabled && enabled
			cfg.Networks[index] = network
			return nil
		})
	}
	err := drop(true)
	if errors.Is(err, ErrRangeConflict) {
		// another network took its range meanwhile: joined switched off,
		// switching it on names the conflict
		err = drop(false)
	}
	if errors.Is(err, errKept) {
		return nil
	}
	return err
}
