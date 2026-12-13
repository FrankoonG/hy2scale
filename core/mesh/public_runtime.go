package mesh

import (
	"context"
	"errors"
	"math/rand/v2"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

type publicTransport struct {
	catalog   *PublicCatalog
	newLane   func(PublicEndpoint) (Lane, error)
	mu        sync.Mutex
	lanes     map[string]Lane
	failing   map[string]time.Time // relays failing since (cleared on success)
	stop      context.CancelFunc
	directory atomic.Pointer[DHTDirectory]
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
	public := &publicTransport{catalog: catalog, newLane: factory, lanes: make(map[string]Lane), stop: stop}
	manager.publicLanes.Store(public)
	manager.runtimeWorkers.Go(func() { manager.runPublicDirectory(ctx, public, directoryOptions) })
}

// publicActive: the device uses public rendezvous now (not turned off, some
// endpoint enabled).
func (manager *Manager) publicActive() bool {
	public := manager.publicLanes.Load()
	return public != nil && len(public.catalog.ActiveEndpoints()) != 0
}

func (public *publicTransport) lane(endpoint PublicEndpoint) (Lane, error) {
	public.mu.Lock()
	defer public.mu.Unlock()
	if lane := public.lanes[endpoint.ID]; lane != nil {
		return lane, nil
	}
	lane, err := public.newLane(endpoint)
	if err == nil && lane != nil {
		public.lanes[endpoint.ID] = lane
	}
	return lane, err
}

type publicRoute struct {
	endpoint string
	room     RoomID
}

type publicRoom struct {
	owner  *publicTransport
	period int64
	scope  RendezvousScope
	stop   context.CancelFunc
}

func (manager *Manager) reconcilePublicRooms(current *network, rooms map[publicRoute]publicRoom, scopes []RendezvousScope, wireID Identity, now time.Time) {
	public := manager.publicLanes.Load()
	wanted := make(map[publicRoute]RendezvousScope)
	endpoints := make(map[string]PublicEndpoint)
	period := publicPeriodAt(now)
	var inUse []string
	if public != nil {
		var active []PublicEndpoint
		for _, endpoint := range public.catalog.ActiveEndpoints() {
			if endpoint.Kind == PublicNostr || endpoint.Kind == PublicMQTT {
				active = append(active, endpoint)
			}
		}
		current.mu.Lock()
		hints := current.laneHintsLocked(now)
		current.mu.Unlock()
		// the relays this device announces (presence, invites): those it
		// ranks first for the member data room, whether that room is in use
		// yet or not (a new network's first invite); every other scope (an
		// invite's lobby) is also served on them
		var own []laneHint
		if wireID.RoomID != (RoomID{}) && current.publicWantedLocked() {
			for _, endpoint := range public.chooseLanes(active, nil, RendezvousScope{Room: wireID.RoomID, Secret: wireID.frame}, now) {
				own = append(own, laneHint{kind: endpoint.Kind, address: endpoint.Address, seen: now})
				if len(inUse) < maxLaneAnnounce {
					inUse = append(inUse, laneToken(endpoint))
				}
			}
		}
		for _, scope := range scopes {
			scopeHints := hints
			if scope.Room != wireID.RoomID {
				scopeHints = append(slices.Clone(own), hints...)
			}
			for _, endpoint := range public.chooseLanes(active, scopeHints, scope, now) {
				endpoints[endpoint.ID] = endpoint
				wanted[publicRoute{endpoint.ID, scope.Room}] = scope
			}
		}
	}
	current.mu.Lock()
	current.lanesInUse = inUse
	current.mu.Unlock()
	for route, room := range rooms {
		if room.owner != public || room.period != period || wanted[route] != room.scope {
			room.stop()
			delete(rooms, route)
		}
	}
	for route, scope := range wanted {
		if _, ok := rooms[route]; ok {
			continue
		}
		ctx, stop := context.WithCancel(current.ctx)
		rooms[route] = publicRoom{public, period, scope, stop}
		go manager.runPublicLobby(ctx, current, public, endpoints[route.endpoint], scope, wireID, period)
	}
}

func (current *network) publicScopesLocked(scopes []RendezvousScope) []RendezvousScope {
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
	result := slices.DeleteFunc(slices.Clone(scopes), func(scope RendezvousScope) bool {
		if scope.Invite != (MembershipHash{}) {
			return false
		}
		if scope.Peer != "" {
			return current.nodePeerLocked(scope.Peer)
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

func (manager *Manager) runPublicLobby(ctx context.Context, current *network, public *publicTransport, endpoint PublicEndpoint, scope RendezvousScope, wireID Identity, period int64) {
	delay := 2 * time.Second
	for ctx.Err() == nil && publicPeriodAt(time.Now()) == period {
		start := time.Now()
		lane, err := public.lane(endpoint)
		if err == nil && lane != nil {
			member := scope.Room == wireID.RoomID
			stream, openErr := openPublicRoom(ctx, lane, scope, start, member)
			err = openErr
			public.noteLaneResult(endpoint.ID, err == nil, time.Now())
			if err == nil {
				stamp, latency := time.Now(), time.Since(start).Milliseconds()
				public.catalog.SetHealth(endpoint.ID, &PublicHealth{LastOK: &stamp, LatencyMS: &latency})
				if member {
					epochRoom := wireID.RoomID
					publicID := wireID
					publicID.RoomID = RoomID(publicLaneMaterial(scope, period, "signal-address"))
					publicID.frame = publicLaneMaterial(scope, period, "signal-frame")
					manager.syncMemberPlane(ctx, current, publicID, epochRoom, stream, "public/"+endpoint.ID, true)
				} else {
					manager.syncLobby(ctx, current, stream, scope)
				}
				if time.Since(start) >= time.Minute {
					delay = 2 * time.Second
				}
			}
		}
		if err != nil && ctx.Err() == nil {
			message := "connection unavailable"
			if errors.Is(err, ErrNostrRateLimited) {
				message = "rate limited"
			}
			public.catalog.SetHealth(endpoint.ID, &PublicHealth{Error: message})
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
