package mesh

import (
	"time"
)

const (
	lobbyRotationSettle  = 2 * time.Second
	lobbyRotationTimeout = 30 * time.Second
)

type lobbyRotationOffer struct {
	revision MembershipHash
	seen     time.Time
}

type lobbyRotationElection struct {
	revision MembershipHash
	since    time.Time
	turns    map[DeviceID]time.Time
}

func (election *lobbyRotationElection) reconcile(hooks LobbyHooks, peers map[Tag]*lobbyPeer, state MembershipState, ready bool, now time.Time) {
	if !state.NeedsRotation {
		election.revision, election.turns = MembershipHash{}, nil
		return
	}
	if election.revision != state.Revision {
		election.revision, election.since, election.turns = state.Revision, now, make(map[DeviceID]time.Time)
		return
	}
	if now.Sub(election.since) < lobbyRotationSettle {
		return
	}
	var candidate DeviceID
	consider := func(device DeviceID) {
		if since, tried := election.turns[device]; tried && now.Sub(since) >= lobbyRotationTimeout {
			return
		}
		if candidate == "" || device < candidate {
			candidate = device
		}
	}
	if ready {
		consider(hooks.Device)
	}
	for _, peer := range peers {
		if peer.session == nil {
			continue
		}
		device := peer.session.Peer()
		if peer.rotation.revision == state.Revision && now.Sub(peer.rotation.seen) < 8*time.Second && state.Members[device].Allows(MembershipRotate) {
			consider(device)
		}
	}
	if candidate == "" {
		clear(election.turns)
		return
	}
	if _, tried := election.turns[candidate]; !tried {
		election.turns[candidate] = now
	}
	if candidate != hooks.Device {
		return
	}
	hooks.Rotate(state.Revision, now)
}
