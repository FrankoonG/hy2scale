package mesh

import (
	"context"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

type roomSession struct {
	target        RoomTarget
	wireID        Identity
	rendezvous    RendezvousScope
	stop          context.CancelFunc
	done          chan struct{}
	state, reason string
	plane         atomic.Pointer[relay] // the session's current plane (node rooms)
	retiring      sync.Once
	attempt       atomic.Pointer[roomAttempt] // the last one to join the room
}

// roomAttempt: when a room was last joined, or not for want of a way to it (a
// refusal came from the room itself: the path to it works).
type roomAttempt struct {
	at     time.Time
	failed bool
}

// onDeadPath: the session's room cannot be reached by its path.
func (session *roomSession) onDeadPath() bool {
	attempt := session.attempt.Load()
	return attempt != nil && attempt.failed
}

// roomDrainMax: how long a node room session of a past epoch lasts while
// flows still ride it.
const roomDrainMax = 30 * time.Minute

// retire ends a node room session of a past epoch once no flow rides its
// plane (at most roomDrainMax): an epoch rotates on every join and removal,
// and the flows over the room (exit flows among them) must not all be cut.
// No new flow is routed to it (the new epoch's room replaces it), and a
// removed member's connections on it are closed all along (closeRemoved).
// It ends at once when the network is switched off or this device is removed.
func (session *roomSession) retire(current *network) {
	session.retiring.Do(func() {
		go func() {
			defer session.stop()
			deadline := time.Now().Add(roomDrainMax)
			for time.Now().Before(deadline) && current.ctx.Err() == nil {
				if plane := session.plane.Load(); plane == nil || plane.idle() {
					return
				}
				current.mu.Lock()
				drains := current.drainsLocked()
				current.mu.Unlock()
				if !drains {
					return
				}
				select {
				case <-session.done:
					return
				case <-time.After(time.Second):
				}
			}
		}()
	})
}

// betweenEpochsLocked: no data room only because the next epoch is not usable
// yet (being saved, or still to be made after a leave): the rooms of the last
// one are drained as at any rotation. Seen by one in some ticks of runRooms;
// it used to cut every flow over the node rooms then.
func (current *network) betweenEpochsLocked() bool {
	return current.dataRoom.RoomID == (RoomID{}) && current.drainsLocked()
}

// drainsLocked: flows of past epochs go on: the network is on and this device
// a member, by the entries it has as well as the saved ones.
func (current *network) drainsLocked() bool {
	return current.wantedEnabled && current.rangeConflict == "" && !current.membershipSaveFailed && current.staysLocked(current.device)
}

// serves: the session already runs in the room target names, by its path. The
// target's latency is no part of it: measured anew every few seconds, it would
// end the session each time.
func (session *roomSession) serves(target RoomTarget) bool {
	return session.target.NodeID == target.NodeID && session.target.Path == target.Path && session.target.DERP == target.DERP
}

type rendezvousRoute struct {
	room RoomID
	node string
}

func (manager *Manager) runRooms(current *network) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	sessions := make(map[string]*roomSession)
	lobbies := make(map[rendezvousRoute]*roomSession)
	publicRooms := make(map[publicRoute]publicRoom)
	failures := make(roomPathFailures)
	var extra string
	var probe RoomTarget
	provider, realRooms := coreRoomOf(manager.room)
	for current.ctx.Err() == nil {
		manager.persist(current)
		manager.retryRangeConflict(current)
		current.mu.Lock()
		enabled, pins := current.cfg.Enabled, current.cfg.DERP
		wireID := current.dataRoomLocked()
		between := current.betweenEpochsLocked()
		now := time.Now()
		manager.finishLeaveLocked(current, now)
		manager.recoverEpochKeyLocked(current, now)
		deleted := current.deletedLocked(now)
		scopes := current.rendezvousScopesLocked(now)
		publicScopes := current.publicScopesLocked(scopes)
		hints := current.lobbyHintsLocked()
		current.mu.Unlock()
		if drop := manager.deletedDrop.Load(); deleted && drop != nil {
			go (*drop)(current.id.RoomID.String())
		}
		manager.reconcilePublicRooms(current, publicRooms, publicScopes, wireID, now)
		for id, session := range sessions {
			select {
			case <-session.done:
				delete(sessions, id)
			default:
			}
		}
		for id, session := range lobbies {
			select {
			case <-session.done:
				delete(lobbies, id)
			default:
			}
		}
		var targets []RoomTarget
		wantedLobby := make(map[rendezvousRoute]*roomSession)
		var hasRoomCandidate bool
		if (enabled || len(scopes) != 0) && realRooms {
			visible := provider.Targets()
			failures.forget(now)
			for _, session := range sessions {
				failures.note(session, now)
			}
			for _, session := range lobbies {
				failures.note(session, now)
			}
			failures.outage(visible, now)
			for _, scope := range scopes {
				open := make(map[string]string) // this scope's lobbies keep the paths they work on
				for id, session := range lobbies {
					if id.room == scope.Room && !session.onDeadPath() {
						open[id.node] = session.target.Path
					}
				}
				lobbyTargets := chooseRoomTargets(scope.Room, visible, nil, open, failures.forLobby(now))
				for _, paths := range [][]string{pins, hints} {
					if len(paths) == 0 {
						continue
					}
					for _, target := range chooseRoomTargets(scope.Room, visible, paths, open, failures.forLobby(now)) {
						if !containsRoom(lobbyTargets, target.NodeID) {
							lobbyTargets = append(lobbyTargets, target)
						}
					}
				}
				for _, target := range lobbyTargets {
					wantedLobby[rendezvousRoute{scope.Room, target.NodeID}] = &roomSession{target: target, rendezvous: scope}
				}
			}
			hasRoomCandidate = slices.ContainsFunc(visible, func(target RoomTarget) bool { return target.Gateway || target.DERP })
			active := make(map[string]string)
			for id, session := range sessions {
				if !session.onDeadPath() {
					active[id] = session.target.Path
				}
			}
			targets = chooseRoomTargets(wireID.RoomID, visible, pins, active, failures.forData(now))
			if len(pins) == 0 {
				eligible := slices.DeleteFunc(slices.Clone(visible), func(target RoomTarget) bool { return !target.Gateway && !target.DERP })
				var paths []string
				for _, target := range eligible {
					paths = append(paths, target.Path)
				}
				if len(paths) != 0 {
					all := chooseRoomTargets(wireID.RoomID, eligible, paths, active, failures.forData(now))
					current.mu.Lock()
					for _, candidate := range all {
						if containsRoom(targets, candidate.NodeID) {
							continue
						}
						if candidate.NodeID == extra || current.needsRoomLocked(candidate.NodeID) {
							targets = append(targets, candidate)
							extra = candidate.NodeID
							break
						}
					}
					current.mu.Unlock()
				}
				visibleWithoutDERP := func(candidate RoomTarget) bool {
					return !candidate.DERP && !candidate.Gateway && !containsRoom(targets, candidate.NodeID)
				}
				if !slices.ContainsFunc(visible, func(target RoomTarget) bool {
					return target.NodeID == probe.NodeID && target.Path == probe.Path && visibleWithoutDERP(target)
				}) {
					probe = RoomTarget{}
				}
				if probe.Path == "" {
					for _, target := range visible {
						old := sessions[target.NodeID]
						if visibleWithoutDERP(target) && old != nil && old.target.DERP && old.target.Path == target.Path {
							probe = target
							break
						}
					}
				}
				if probe.Path != "" {
					targets = append(targets, probe)
				}
			} else {
				extra = ""
				probe = RoomTarget{}
			}
		} else if manager.room != nil {
			if enabled {
				targets = []RoomTarget{{}}
			}
			for _, scope := range scopes {
				wantedLobby[rendezvousRoute{room: scope.Room}] = &roomSession{rendezvous: scope}
			}
		}
		if wireID.RoomID == (RoomID{}) {
			targets = nil
		}
		for id, session := range lobbies {
			if wanted := wantedLobby[id]; wanted == nil || !session.serves(wanted.target) || wanted.rendezvous != session.rendezvous {
				session.stop()
				delete(lobbies, id)
			}
		}
		for id, session := range wantedLobby {
			if lobbies[id] == nil {
				ctx, stop := context.WithCancel(current.ctx)
				session.wireID.RoomID = id.room
				session.stop, session.done = stop, make(chan struct{})
				lobbies[id] = session
				go manager.runRoom(ctx, current, session, provider)
			}
		}
		wanted := make(map[string]RoomTarget)
		for _, target := range targets {
			wanted[target.NodeID] = target
		}
		for id, session := range sessions {
			if between {
				session.retire(current)
				delete(sessions, id)
			} else if target, ok := wanted[id]; !ok || !session.serves(target) {
				session.stop()
				delete(sessions, id)
			} else if wireID.RoomID != session.wireID.RoomID {
				session.retire(current) // a new epoch: drained, not cut
				delete(sessions, id)
			}
		}
		for _, target := range targets {
			if sessions[target.NodeID] == nil {
				ctx, stop := context.WithCancel(current.ctx)
				current.mu.Lock()
				session := &roomSession{target: target, wireID: wireID, stop: stop, done: make(chan struct{})}
				// the epoch's end retires the session (drained, not cut)
				context.AfterFunc(current.dataEpochCtx, func() { session.retire(current) })
				if current.dataRoomLocked().RoomID != wireID.RoomID {
					stop()
				}
				current.mu.Unlock()
				sessions[target.NodeID] = session
				go manager.runRoom(ctx, current, session, provider)
			}
		}
		manager.noteRendezvous(current, manager.room != nil && (!realRooms || hasRoomCandidate || len(targets) != 0), now)
		current.mu.Lock()
		current.noteUnreachedLocked(now)
		current.roomState, current.roomReason = StateWaitingForMembers, ""
		if current.cannotRendezvousLocked(now) {
			current.roomState = StateCannotRendezvous
		}
		for _, target := range targets {
			session := sessions[target.NodeID]
			if session.reason != "" && current.publicGoneLocked(now) && (len(current.rooms) == 0 || session.state == "derp_off") {
				current.roomState, current.roomReason = session.state, session.reason
				break
			}
		}
		current.mu.Unlock()
		select {
		case <-current.ctx.Done():
		case <-ticker.C:
		}
	}
}

func containsRoom(targets []RoomTarget, id string) bool {
	return slices.ContainsFunc(targets, func(target RoomTarget) bool { return target.NodeID == id })
}

func (current *network) needsRoomLocked(node string) bool {
	for _, other := range current.announced {
		if time.Since(time.UnixMilli(other.time)) >= presenceTTL || !slices.Contains(other.nodes, node) {
			continue
		}
		if !slices.ContainsFunc(other.nodes, func(id string) bool {
			plane := current.rooms[id]
			return plane != nil && plane.packets.ctx.Err() == nil
		}) {
			return true
		}
	}
	return false
}

func (manager *Manager) runRoom(ctx context.Context, current *network, session *roomSession, provider *CoreRoom) {
	defer close(session.done)
	defer session.stop()
	delay := time.Second
	for ctx.Err() == nil {
		joinCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		var stream MemberStream
		var err error
		if provider != nil {
			stream, err = provider.join(joinCtx, session.wireID.RoomID, session.target.Path)
		} else {
			stream, err = manager.room.Join(joinCtx, session.wireID.RoomID)
		}
		cancel()
		current.mu.Lock()
		session.state, session.reason = RoomFailure(err)
		session.attempt.Store(&roomAttempt{at: time.Now(), failed: err != nil && session.reason == ""})
		current.mu.Unlock()
		if err == nil {
			delay = time.Second
			if session.rendezvous.Room != (RoomID{}) {
				if inNodeRoom(stream) {
					// a node's operator sees no lobby record kinds (room_mask.go)
					stream = newMaskedLobbyStream(stream, session.rendezvous)
				}
				manager.syncLobby(ctx, current, stream, session.rendezvous)
			} else {
				manager.syncMembers(ctx, current, session.wireID, stream, session.target, func(plane *relay) { session.plane.Store(plane) }, inNodeRoom(stream))
			}
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
		case <-timer.C:
		}
		timer.Stop()
		delay = min(delay*2, 30*time.Second)
	}
}
