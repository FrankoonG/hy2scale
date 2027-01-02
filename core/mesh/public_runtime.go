package mesh

import (
	"context"
	"crypto/sha256"
	"errors"
	"math/rand/v2"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

type publicTransport struct {
	catalog     *PublicCatalog
	newLane     func(PublicEndpoint) (Lane, error)
	ctx         context.Context
	mu          sync.Mutex
	lanes       map[string]Lane
	hubs        map[string]*laneHub
	failing     map[string]*laneFailure // relays failing (cleared on success)
	wanted      map[string]time.Time    // relays a network would choose, when last
	reached     time.Time               // a relay last took a subscription
	dialled     time.Time               // for that the others were dialled again, last
	reachedNext chan struct{}           // closed the next time (nil: nobody asked)
	stop        context.CancelFunc
	directory   atomic.Pointer[DHTDirectory]
	unmapped    atomic.Pointer[string] // what noteUnmapped logged last
	told        map[string]laneTold    // why relays were not reached, as logged
	walkAgain   atomic.Bool            // the next DHT refresh is due now
	replays     publicReplays          // frames accepted lately, per scope, by the device's rooms
}

// SetPublicLanes sets the device policy and the factories for live lanes.
// A nil factory supplies MQTT; Nostr requires an injected BIP340 provider.
func (manager *Manager) SetPublicLanes(catalog *PublicCatalog, factory func(PublicEndpoint) (Lane, error)) {
	manager.SetPublicRendezvous(catalog, factory, DHTOptions{})
}

// SetPublicRendezvous also supplies directory routing-table persistence.
func (manager *Manager) SetPublicRendezvous(catalog *PublicCatalog, factory func(PublicEndpoint) (Lane, error), directoryOptions DHTOptions) {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if manager.closed {
		return
	}
	if old := manager.publicLanes.Swap(nil); old != nil {
		old.stop()
	}
	if catalog == nil {
		return
	}
	if factory == nil {
		factory = func(endpoint PublicEndpoint) (Lane, error) {
			if endpoint.Kind == PublicMQTT {
				return NewMQTTLane(endpoint.Address)
			}
			return nil, errors.New("BIP340 provider unavailable")
		}
	}
	ctx, stop := context.WithCancel(context.Background())
	public := &publicTransport{catalog: catalog, newLane: factory, ctx: ctx, lanes: make(map[string]Lane), stop: stop}
	manager.publicLanes.Store(public)
	manager.runtimeWorkers.Go(func() { manager.runPublicDirectory(ctx, public, directoryOptions) })
	manager.runtimeWorkers.Go(public.probeRelays)
	manager.runtimeWorkers.Go(func() { manager.watchAddresses(ctx, public) })
}

// publicActive: the device uses public rendezvous now (not turned off, some
// endpoint enabled).
func (manager *Manager) publicActive() bool {
	public := manager.publicLanes.Load()
	return public != nil && len(public.catalog.ActiveEndpoints()) != 0
}

type publicRoute struct {
	endpoint string
	room     RoomID
}

type publicRoom struct {
	owner *publicTransport
	scope RendezvousScope
	stop  context.CancelFunc
}

// publicRankScope: the key a network ranks relays by (its id: members,
// joiners and members back from a long absence rank alike; other networks,
// and anyone without the id, differently). All scopes of the network use the
// relays chosen from that ranking.
func publicRankScope(network RoomID) RendezvousScope {
	return RendezvousScope{Secret: sha256.Sum256(append([]byte(domain+"public-rank/"), network[:]...))}
}

// probeRelays probes down relays while the transport runs.
func (public *publicTransport) probeRelays() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-public.ctx.Done():
			return
		case now := <-ticker.C:
			public.probeDown(now)
		}
	}
}

func (manager *Manager) reconcilePublicRooms(current *network, rooms map[publicRoute]publicRoom, scopes []RendezvousScope, wireID Identity, now time.Time) {
	public := manager.publicLanes.Load()
	wanted := make(map[publicRoute]RendezvousScope)
	endpoints := make(map[string]PublicEndpoint)
	var inUse []string
	if public != nil && len(scopes) != 0 || public != nil && wireID.RoomID != (RoomID{}) {
		var active []PublicEndpoint
		for _, endpoint := range public.catalog.ActiveEndpoints() {
			if endpoint.Kind == PublicNostr || endpoint.Kind == PublicMQTT {
				active = append(active, endpoint)
			}
		}
		current.mu.Lock()
		hints := current.laneHintsLocked(now)
		var networkID RoomID
		if current.membership != nil {
			networkID = current.membership.State().NetworkID
		}
		// whoever an invite was given to is waited for as well
		missed := len(scopes) != 0 && (current.missesLocked(now) ||
			slices.ContainsFunc(scopes, func(scope RendezvousScope) bool { return scope.Invite != (MembershipHash{}) }))
		current.mu.Unlock()
		rank := publicRankScope(networkID)
		own := public.chooseLanes(active, nil, rank, now)
		// the relays this device announces (presence, invites): those it stays
		// on, not one it takes in turn
		if wireID.RoomID != (RoomID{}) && current.publicWantedLocked() {
			for _, endpoint := range own {
				if len(inUse) < maxLaneAnnounce {
					inUse = append(inUse, laneToken(endpoint))
				}
			}
		}
		if len(scopes) != 0 {
			chosen := public.withHints(own, hints, now)
			spare := public.spareLanes(active, chosen, rank, now)
			current.mu.Lock()
			chosen = append(chosen, current.laneTurn.take(spare, missed, now)...)
			current.mu.Unlock()
			public.noteUnreached(own, chosen, now)
			nostr := slices.ContainsFunc(chosen, func(endpoint PublicEndpoint) bool { return endpoint.Kind == PublicNostr })
			for _, endpoint := range chosen {
				endpoints[endpoint.ID] = endpoint
				for _, scope := range scopes {
					// pair mailboxes ride the Nostr relays only, when there are any
					if scope.Mailbox && nostr && endpoint.Kind == PublicMQTT {
						continue
					}
					wanted[publicRoute{endpoint.ID, scope.Room}] = scope
				}
			}
		}
	}
	current.mu.Lock()
	current.lanesInUse = inUse
	current.mu.Unlock()
	for route, room := range rooms {
		if room.owner != public || wanted[route] != room.scope {
			room.stop()
			delete(rooms, route)
		}
	}
	for route, scope := range wanted {
		if _, ok := rooms[route]; ok {
			continue
		}
		ctx, stop := context.WithCancel(current.ctx)
		rooms[route] = publicRoom{public, scope, stop}
		go manager.runPublicLobby(ctx, current, public, endpoints[route.endpoint], scope, wireID)
	}
}

// lobbyMet: a member with a session in the current epoch lobby this
// recently is met there (a session idles quietly: requests go out each
// second while it lasts; a new one follows at the next beacon).
// lobbyMetGrace: from when the device first looks, every member counts as
// met (sessions form in seconds; mailboxes are not opened and dropped
// again for each member at start).
const (
	lobbyMet      = 2 * time.Minute
	lobbyMetGrace = 2 * time.Minute
)

func (current *network) noteLobbyLiveLocked(peer DeviceID, now time.Time) {
	if current.lobbyLive == nil {
		current.lobbyLive = make(map[DeviceID]time.Time)
	}
	current.lobbyLive[peer] = now
	if len(current.lobbyLive) > 2*MaxMembers {
		for device, at := range current.lobbyLive {
			if now.Sub(at) > lobbyMet {
				delete(current.lobbyLive, device)
			}
		}
	}
}

// lobbyLiveLocked: peer was met in the current epoch lobby lately.
func (current *network) lobbyLiveLocked(peer DeviceID, now time.Time) bool {
	if current.lobbyLiveFrom.IsZero() {
		current.lobbyLiveFrom = now
	}
	if now.Sub(current.lobbyLiveFrom) < lobbyMetGrace {
		return true
	}
	at, ok := current.lobbyLive[peer]
	return ok && now.Sub(at) < lobbyMet
}

// publicScopesLocked: the scopes this device keeps on public relays. A pair
// mailbox is kept only while the pair has no other path (a node room, a
// direct path or a member relay) or the member is not met in the current
// epoch lobby (lobbyLiveLocked), the epoch lobby and the data room only
// while some member is not met in a node room.
func (current *network) publicScopesLocked(scopes []RendezvousScope) []RendezvousScope {
	now := time.Now()
	if current.leavingLocked(now) {
		// only to hand over the entry that says so
		return slices.DeleteFunc(slices.Clone(scopes), func(scope RendezvousScope) bool {
			return scope.Invite != (MembershipHash{}) || scope.Mailbox || scope.Historical
		})
	}
	if !current.publicEnabledLocked() || !current.lobbyEnabledLocked() {
		return nil
	}
	state := current.membership.State()
	needPeer := false
	for device := range state.Members {
		if device != current.device && !current.nodePeerLocked(device) {
			needPeer = true
			break
		}
	}
	link := current.linkLocked()
	result := slices.DeleteFunc(slices.Clone(scopes), func(scope RendezvousScope) bool {
		if scope.Invite != (MembershipHash{}) {
			return false
		}
		if scope.Peer != "" {
			if current.nodePeerLocked(scope.Peer) {
				return true
			}
			// a pair mailbox is needed for a member out of reach, and for one
			// reached but not met in this device's epoch lobby (it may be on
			// another epoch, past the retained lobbies: the mailbox is where
			// the two catch up)
			return scope.Mailbox && state.HasMember(current.device) && link != nil && link.reachableLocked(scope.Peer) &&
				current.lobbyLiveLocked(scope.Peer, now)
		}
		if !state.HasMember(current.device) || len(state.Members) <= 1 {
			return false
		}
		return !needPeer
	})
	if wire := current.dataRoomLocked(); needPeer && current.cfg.Enabled && wire.RoomID != (RoomID{}) {
		result = append(result, RendezvousScope{Room: wire.RoomID, Secret: wire.frame})
	}
	return result
}

func (manager *Manager) runPublicLobby(ctx context.Context, current *network, public *publicTransport, endpoint PublicEndpoint, scope RendezvousScope, wireID Identity) {
	delay := 2 * time.Second
	for ctx.Err() == nil {
		start := time.Now()
		hub, err := public.hub(endpoint)
		if err == nil {
			member := scope.Room == wireID.RoomID
			var room *publicLobby
			room, err = openPublicRoom(ctx, hub, scope, start, member)
			if err == nil {
				if member {
					epochRoom := wireID.RoomID
					publicID := wireID
					publicID.RoomID = RoomID(publicLaneMaterial(scope, 0, "signal-address"))
					publicID.frame = publicLaneMaterial(scope, 0, "signal-frame")
					manager.syncMemberPlane(ctx, current, publicID, epochRoom, room, "public/"+endpoint.ID, true)
				} else {
					manager.syncLobby(ctx, current, room, scope)
				}
				if time.Since(start) >= time.Minute {
					delay = 2 * time.Second
				}
			}
		}
		timer := time.NewTimer(delay + rand.N(delay/2))
		select {
		case <-ctx.Done():
		case <-timer.C:
		}
		timer.Stop()
		delay = min(delay*2, time.Minute)
	}
}

// publicWantedLocked: this network may use public rendezvous at all (the
// relays it would use are worth announcing even before any scope needs them).
func (current *network) publicWantedLocked() bool {
	current.mu.Lock()
	defer current.mu.Unlock()
	return current.cfg.Enabled && current.publicEnabledLocked() && current.lobbyEnabledLocked()
}

func boolOrder(b bool) int {
	if b {
		return 1
	}
	return 0
}
