package mesh

import (
	"sync"
	"time"
)

// epochKeyRecovery: a network whose current epoch key this device has not
// had for this long while the membership needs no rotation (the device that
// rotated never handed the key out) is rekeyed by its creator or an admin.
const epochKeyRecovery = 2 * time.Minute

// epochKeyMissing: *network → when this device last found itself without the
// current epoch's key (absent: it has it).
var epochKeyMissing sync.Map

// keyRecoveryDueLocked reports (and tracks) whether this device should rekey
// network current because the current epoch's key has been missing too long.
func (manager *Manager) keyRecoveryDueLocked(current *network, state MembershipState, now time.Time) bool {
	role := state.Members[current.device]
	if state.NeedsRotation || !current.memberLocked(current.device) || (role != RoleCreator && role != RoleAdmin) {
		epochKeyMissing.Delete(current)
		return false
	}
	if _, err := current.membership.EpochKey(current.key); err == nil {
		epochKeyMissing.Delete(current)
		return false
	}
	since, _ := epochKeyMissing.LoadOrStore(current, now)
	return now.Sub(since.(time.Time)) >= epochKeyRecovery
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
