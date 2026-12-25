package mesh

import "time"

func (manager *Manager) rotationReadyLocked(current *network, state MembershipState) bool {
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
			manager.refreshMembershipLocked(current)
		}
	}
}
