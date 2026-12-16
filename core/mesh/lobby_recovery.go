package mesh

import "time"

// A retired epoch lobby is kept (listened to, see RunLobby for what a retained
// lobby does) for the last few epochs and at most two weeks: long enough for a
// member offline across a rotation to catch up there; a member away longer
// catches up through its pair mailboxes. A member stuck on an epoch more
// than maxRecoveryLobbies rotations back before it ever exchanged a pair
// secret (a burst of more than 16 joins within a few minutes of its own) has
// neither, and stays behind until it is invited again.
const (
	recoveryLobbyEpochs = 4
	// ... or retired this recently, however many epochs came after: joins
	// rotate the epoch, so admitting a dozen members in a minute moves it a
	// dozen times, and a member that missed one rotation of the burst must
	// still find a lobby that serves its epoch
	recoveryLobbyRecent = 15 * time.Minute
	recoveryLobbyAge    = 14 * 24 * time.Hour
	maxRecoveryLobbies  = 16 // newest first: each is a lobby listened to
)

type RecoveryLobby struct {
	Room      RoomID   `yaml:"room"`
	Epoch     uint64   `yaml:"epoch"`
	Secret    [32]byte `yaml:"prefilter"`
	RetiredAt int64    `yaml:"retired_at"`
}

func (lobby RecoveryLobby) scope() RendezvousScope {
	return RendezvousScope{Room: lobby.Room, Epoch: lobby.Epoch, Secret: lobby.Secret, Historical: true}
}

func (lobby RecoveryLobby) retained(epoch uint64, now time.Time) bool {
	return lobby.Room != (RoomID{}) && lobby.Secret != ([32]byte{}) && lobby.Epoch > 0 && lobby.Epoch <= epoch &&
		(epoch-lobby.Epoch <= recoveryLobbyEpochs || lobby.RetiredAt > now.Add(-recoveryLobbyRecent).UnixMilli()) &&
		lobby.RetiredAt > now.Add(-recoveryLobbyAge).UnixMilli()
}

func pruneRecoveryLobbies(lobbies []RecoveryLobby, epoch uint64, now time.Time) []RecoveryLobby {
	var kept []RecoveryLobby
	for index := len(lobbies) - 1; index >= 0 && len(kept) < maxRecoveryLobbies; index-- {
		if lobby := lobbies[index]; lobby.retained(epoch, now) {
			kept = append(kept, lobby)
		}
	}
	for left, right := 0, len(kept)-1; left < right; left, right = left+1, right-1 {
		kept[left], kept[right] = kept[right], kept[left]
	}
	return kept
}

func (current *network) updateRecoveryLobbiesLocked(state MembershipState, now time.Time) {
	if current.membershipState.Left || !state.HasMember(current.device) {
		current.membershipState.RecoveryLobbies = nil
		current.membershipLobbyScope = RendezvousScope{}
		current.membershipLobbyEpoch = MembershipEpoch{}
		return
	}
	if state.Epoch != current.membershipLobbyEpoch {
		if old := current.membershipLobbyScope; old.Room != (RoomID{}) {
			lobbies := append(current.membershipState.RecoveryLobbies, RecoveryLobby{Room: old.Room, Epoch: old.Epoch, Secret: old.Secret, RetiredAt: now.UnixMilli()})
			current.membershipState.RecoveryLobbies = pruneRecoveryLobbies(lobbies, state.Epoch.Number, now)
		}
		current.membershipLobbyEpoch = state.Epoch
		current.membershipLobbyScope = RendezvousScope{}
	}
	if current.membershipLobbyScope.Room == (RoomID{}) {
		if key, err := current.membership.StoredEpochKey(current.key); err == nil {
			current.membershipLobbyScope = EpochRendezvous(state.NetworkID, state.Epoch.Number, key)
			clear(key[:])
		}
	}
}
