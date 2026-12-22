package mesh

import "time"

// NetworkView.State of a network that is on and has no member online:
//
//	waiting_for_admission  joined with an invite, not admitted yet
//	waiting_for_members    a place to meet exists, no other member is online
//	cannot_rendezvous      no place to meet: neither a public service nor a
//	                       node hosting rooms can be used
//
// A node's refusal (RoomFailure) is told only while nothing else is left to
// meet over. The state says nothing about relays: a member met but reached
// over no path is marked itself (MemberView.NoRelay).
const (
	StateWaitingForAdmission = "waiting_for_admission"
	StateWaitingForMembers   = "waiting_for_members"
	StateCannotRendezvous    = "cannot_rendezvous"
)

const (
	// public services failing this long (none up) do not count any more
	rendezvousDownAfter = 30 * time.Second
	// a member met on a public service this lately (its presences there come
	// up to a minute apart) ...
	unreachedMet = 90 * time.Second
	// ... and reached over no path for this long (a punch gives up within
	// punchTimeout) has no relay
	unreachedAfter = 30 * time.Second
)

// rendezvousUsable: whether some public service members can meet over is
// allowed here, and whether one is up. Services not in use now and not known
// to fail count as up.
func (public *publicTransport) rendezvousUsable() (allowed, up bool) {
	var failed, quiet bool
	for _, endpoint := range public.catalog.ActiveEndpoints() {
		switch endpoint.Kind {
		case PublicNostr, PublicMQTT:
			allowed = true
		case PublicDHT:
			allowed = true
			if endpoint.Health == nil {
				quiet = true
			} else if endpoint.Health.Error == "" {
				up = true
			} else {
				failed = true
			}
		}
	}
	if !allowed || up {
		return allowed, up
	}
	public.mu.Lock()
	hubs := make([]*laneHub, 0, len(public.hubs))
	for _, hub := range public.hubs {
		hubs = append(hubs, hub)
	}
	failed = failed || len(public.failing) != 0
	public.mu.Unlock()
	for _, hub := range hubs {
		if hub.watching() {
			return true, true
		}
	}
	return true, !failed || quiet
}

// noteRendezvous records what the network can meet over; node: some node
// that may host its rooms is reachable.
func (manager *Manager) noteRendezvous(current *network, node bool, now time.Time) {
	allowed, up := false, false
	if public := manager.publicLanes.Load(); public != nil {
		allowed, up = public.rendezvousUsable()
	}
	current.mu.Lock()
	defer current.mu.Unlock()
	current.nodeRooms = node
	switch {
	case up:
		current.publicLost = time.Time{}
	case !allowed:
		current.publicLost = now.Add(-rendezvousDownAfter)
	case current.publicLost.IsZero():
		current.publicLost = now
	}
}

// publicGoneLocked: no public service to meet over (none allowed, or none up
// for rendezvousDownAfter).
func (current *network) publicGoneLocked(now time.Time) bool {
	return !current.publicLost.IsZero() && now.Sub(current.publicLost) >= rendezvousDownAfter
}

func (current *network) cannotRendezvousLocked(now time.Time) bool {
	return !current.nodeRooms && current.publicGoneLocked(now)
}

// noteUnreachedLocked records since when each member met on a public service
// is reached over no path.
func (current *network) noteUnreachedLocked(now time.Time) {
	if !current.cfg.Enabled || current.link == nil {
		clear(current.unreached)
		return
	}
	met := make(map[DeviceID]bool)
	for _, plane := range current.rooms {
		if !plane.public && !plane.assisted {
			continue
		}
		for device, live := range plane.presence {
			if device != current.device && now.Sub(live.seen) < unreachedMet && current.memberLocked(device) {
				met[device] = true
			}
		}
	}
	for device := range met {
		if current.nodePeerLocked(device) || current.link.directSeen(device) || current.link.reachableLocked(device) {
			delete(met, device)
		}
	}
	for device := range current.unreached {
		if !met[device] {
			delete(current.unreached, device)
		}
	}
	for device := range met {
		if current.unreached == nil {
			current.unreached = make(map[DeviceID]time.Time)
		}
		if current.unreached[device].IsZero() {
			current.unreached[device] = now
		}
	}
}

func (current *network) noRelayLocked(device DeviceID, now time.Time) bool {
	since := current.unreached[device]
	return !since.IsZero() && now.Sub(since) >= unreachedAfter
}
