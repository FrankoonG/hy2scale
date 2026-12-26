package mesh

import (
	"sync"
	"time"
)

// epochKeyRecovery: a network whose current epoch key this device has not
// had for this long (the one that rotated never handed the key out) is rekeyed by its creator, or by an admin
// where the creator did not (each epochKeyTurn after the one before it).
const (
	epochKeyRecovery = 2 * time.Minute
	epochKeyTurn     = time.Minute
)

// epochKeyMissing: *network → when this device last found itself without the
// current epoch's key (absent: it has it).
var epochKeyMissing sync.Map

// keyRecoveryDueLocked reports (and tracks) whether this device should rekey
// network current because the current epoch's key has been missing too long.
func (manager *Manager) keyRecoveryDueLocked(current *network, state MembershipState, now time.Time) bool {
	role := state.Members[current.device]
	if !current.memberLocked(current.device) || (role != RoleCreator && role != RoleAdmin) {
		epochKeyMissing.Delete(current)
		return false
	}
	if _, err := current.membership.StoredEpochKey(current.key); err == nil {
		epochKeyMissing.Delete(current)
		return false
	}
	since, _ := epochKeyMissing.LoadOrStore(current, now)
	turn := 0
	if role != RoleCreator {
		turn = 1
		for device, other := range state.Members {
			if other == RoleAdmin && device < current.device {
				turn++
			}
		}
	}
	return now.Sub(since.(time.Time)) >= epochKeyRecovery+time.Duration(turn)*epochKeyTurn
}

// recoverEpochKeyLocked rekeys the network when that is due. Without the key
// there is no lobby of the epoch, whose election makes the other rotations.
func (manager *Manager) recoverEpochKeyLocked(current *network, now time.Time) {
	if current.membership == nil {
		return
	}
	state := current.membership.State()
	if !manager.keyRecoveryDueLocked(current, state, now) {
		return
	}
	state.NeedsRotation = true
	if !manager.rotationReadyLocked(current, state) {
		return
	}
	if _, err := current.membership.Append(current.key, MembershipChange{Kind: MembershipRotate}, now); err == nil {
		epochKeyMissing.Delete(current)
		manager.refreshMembershipLocked(current)
	}
}

func (manager *Manager) rotationReadyLocked(current *network, state MembershipState) bool {
	if !state.NeedsRotation && manager.keyRecoveryDueLocked(current, state, time.Now()) {
		state.NeedsRotation = true
	}
	if current.ctx.Err() != nil || !current.wantedEnabled || current.rangeConflict != "" ||
		current.membershipSaveFailed || current.membershipRevision != current.membershipSaved || !state.NeedsRotation ||
		!current.memberLocked(current.device) || !state.Members[current.device].Allows(MembershipRotate) {
		return false
	}
	manager.membershipSaverMu.RLock()
	defer manager.membershipSaverMu.RUnlock()
	return manager.membershipSaver != nil
}

func (manager *Manager) rotateLobby(current *network, revision MembershipHash, now time.Time) {
	current.mu.Lock()
	defer current.mu.Unlock()
	state := current.membership.State()
	if state.Revision == revision && manager.rotationReadyLocked(current, state) {
		if _, err := current.membership.Append(current.key, MembershipChange{Kind: MembershipRotate}, now); err == nil {
			epochKeyMissing.Delete(current)
			manager.refreshMembershipLocked(current)
		}
	}
}
