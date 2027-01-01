package mesh

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// Signal rooms are public rooms two devices share outside any member
// network: whoever knows the room's secret meets there (core/nodepunch: a
// node and a user's client). They ride on this device's relay connections
// like the rooms of its networks, watched after all of those where a relay
// caps the topics. A room carries session frames only (Session); what is
// said in a session is the caller's. Rooms of one group use the same relays,
// ranked by the group's key, so a node waiting for many users keeps as few
// connections as for one.
//
// They work without any member network. With public services off, or none
// usable, a room is open but on no relay.

// SignalFrame is a frame a signal room received: who sent it, on which
// relay ("kind address").
type SignalFrame struct {
	Relay  string
	Sender Tag
	Body   []byte
}

// SignalGroup holds this device's signal rooms of one group.
type SignalGroup struct {
	manager *Manager
	rank    RendezvousScope
	hints   []laneHint // the relays the other side uses, when known
	ctx     context.Context
	stop    context.CancelFunc
	done    chan struct{}
	wake    chan struct{}
	wide    atomic.Bool // see Widen

	mu     sync.Mutex
	rooms  map[*SignalRoom]struct{}
	chosen []PublicEndpoint
}

// SignalRoom is one signal room, on every relay of its group.
type SignalRoom struct {
	group *SignalGroup
	scope RendezvousScope
	tag   Tag
	rank  int
	ctx   context.Context
	stop  context.CancelFunc

	frames  chan SignalFrame
	mu      sync.Mutex
	lanes   map[string]*signalLane // by endpoint ID
	changed chan struct{}          // closed and replaced when lanes come or go
}

// signalLane is a room on one relay.
type signalLane struct {
	owner *publicTransport
	relay string
	stop  context.CancelFunc
	lobby *publicLobby // nil until the relay carries the room
}

// Room ranks: a decoy gives way to a room someone may come to.
const (
	signalRank      = 4
	signalDecoyRank = 5
	signalQueue     = 64
	signalEvery     = 2 * time.Second
)

// OpenSignalGroup starts a group. key ranks the relays: the two sides of a
// room pass the same one. relays are those the other side said it uses
// ("kind address"); only relays this device lists too are taken from them.
func (manager *Manager) OpenSignalGroup(key [32]byte, relays []string) *SignalGroup {
	ctx, stop := context.WithCancel(context.Background())
	group := &SignalGroup{manager: manager, ctx: ctx, stop: stop, done: make(chan struct{}), wake: make(chan struct{}, 1),
		rank:  RendezvousScope{Secret: sha256.Sum256(append([]byte(domain+"signal-rank/"), key[:]...))},
		rooms: make(map[*SignalRoom]struct{})}
	for _, token := range relays[:min(len(relays), maxLaneAnnounce)] {
		if kind, address, ok := parseLaneToken(token); ok {
			// from: any name but "", which would be the trusted relays of an
			// invite this device joined with
			group.hints = append(group.hints, laneHint{kind: kind, address: address, from: "signal"})
		}
	}
	go group.run()
	return group
}

// Widen has the group take every relay it can use from now on, not two of
// them: the other side may reach none of those (see chooseLanes).
func (group *SignalGroup) Widen() {
	if !group.wide.Swap(true) {
		group.poke()
	}
}

// Open opens a room. tag is this side's address in it (zero: a random one
// for this room); a decoy is watched like any other and nobody comes to it.
func (group *SignalGroup) Open(secret [32]byte, tag Tag, decoy bool) *SignalRoom {
	ctx, stop := context.WithCancel(group.ctx)
	room := &SignalRoom{group: group, tag: tag, rank: signalRank, ctx: ctx, stop: stop,
		scope:  RendezvousScope{Secret: sha256.Sum256(append([]byte(domain+"signal-room/"), secret[:]...))},
		frames: make(chan SignalFrame, signalQueue), lanes: make(map[string]*signalLane), changed: make(chan struct{})}
	if decoy {
		room.rank = signalDecoyRank
	}
	if tag == (Tag{}) {
		rand.Read(room.tag[:])
	}
	group.mu.Lock()
	group.rooms[room] = struct{}{}
	group.mu.Unlock()
	group.poke()
	return room
}

// Relays: the relays the group is on now, as the other side is told
// (OpenSignalGroup).
func (group *SignalGroup) Relays() []string {
	group.mu.Lock()
	defer group.mu.Unlock()
	return laneTokens(group.chosen)
}

// SignalRelays: the relays a group of key would use now, without opening
// one (what a contact names).
func (manager *Manager) SignalRelays(key [32]byte) []string {
	public := manager.publicLanes.Load()
	if public == nil {
		return nil
	}
	rank := RendezvousScope{Secret: sha256.Sum256(append([]byte(domain+"signal-rank/"), key[:]...))}
	return laneTokens(public.chooseLanes(relayEndpoints(public.catalog), nil, rank, false, time.Now()))
}

func laneTokens(endpoints []PublicEndpoint) []string {
	var tokens []string
	for _, endpoint := range endpoints[:min(len(endpoints), maxLaneAnnounce)] {
		tokens = append(tokens, laneToken(endpoint))
	}
	return tokens
}

// relayEndpoints: the active endpoints rooms can ride on.
func relayEndpoints(catalog *PublicCatalog) []PublicEndpoint {
	return slices.DeleteFunc(slices.Clone(catalog.ActiveEndpoints()), func(endpoint PublicEndpoint) bool {
		return endpoint.Kind != PublicNostr && endpoint.Kind != PublicMQTT
	})
}

// PublicUsable: public services are on and some relay may be used.
func (manager *Manager) PublicUsable() bool {
	public := manager.publicLanes.Load()
	return public != nil && len(relayEndpoints(public.catalog)) != 0
}

// Close closes the group's rooms; relay connections nothing else uses close
// a little later.
func (group *SignalGroup) Close() {
	group.stop()
	<-group.done
}

func (group *SignalGroup) poke() {
	select {
	case group.wake <- struct{}{}:
	default:
	}
}

func (group *SignalGroup) run() {
	defer close(group.done)
	ticker := time.NewTicker(signalEvery)
	defer ticker.Stop()
	for {
		var changed <-chan struct{}
		if public := group.manager.publicLanes.Load(); public != nil {
			changed = public.catalog.Changed()
		}
		group.reconcile(time.Now())
		select {
		case <-group.ctx.Done():
			return
		case <-ticker.C:
		case <-group.wake:
		case <-changed:
		}
	}
}

// reconcile puts every room on the relays chosen now, as networks do with
// theirs (reconcilePublicRooms).
func (group *SignalGroup) reconcile(now time.Time) {
	public := group.manager.publicLanes.Load()
	group.mu.Lock()
	rooms := make([]*SignalRoom, 0, len(group.rooms))
	for room := range group.rooms {
		rooms = append(rooms, room)
	}
	group.mu.Unlock()
	var chosen []PublicEndpoint
	if public != nil && len(rooms) != 0 {
		own := public.chooseLanes(relayEndpoints(public.catalog), nil, group.rank, group.wide.Load(), now)
		chosen = public.withHints(own, group.hints, now)
		public.noteUnreached(own, chosen, now)
	}
	group.mu.Lock()
	group.chosen = chosen
	group.mu.Unlock()
	for _, room := range rooms {
		room.place(public, chosen)
	}
}

func (room *SignalRoom) place(public *publicTransport, chosen []PublicEndpoint) {
	room.mu.Lock()
	defer room.mu.Unlock()
	for id, lane := range room.lanes {
		if lane.owner != public || !slices.ContainsFunc(chosen, func(endpoint PublicEndpoint) bool { return endpoint.ID == id }) {
			lane.stop()
			delete(room.lanes, id)
		}
	}
	if room.ctx.Err() != nil {
		return
	}
	for _, endpoint := range chosen {
		if room.lanes[endpoint.ID] != nil {
			continue
		}
		ctx, stop := context.WithCancel(room.ctx)
		lane := &signalLane{owner: public, relay: laneToken(endpoint), stop: stop}
		room.lanes[endpoint.ID] = lane
		go room.serve(ctx, public, endpoint, lane)
	}
}

func (room *SignalRoom) serve(ctx context.Context, public *publicTransport, endpoint PublicEndpoint, lane *signalLane) {
	delay := 2 * time.Second
	for ctx.Err() == nil {
		start := time.Now()
		if hub, err := public.hub(endpoint); err == nil {
			lobby := newPublicRoom(hub, room.scope, false)
			lobby.tag, lobby.rank = room.tag, room.rank
			if watchPublicRoom(ctx, hub, lobby) == nil {
				room.setLobby(lane, lobby)
				room.receive(ctx, lane, lobby)
				room.setLobby(lane, nil)
				_ = lobby.Close()
			}
		}
		if time.Since(start) >= time.Minute {
			delay = 2 * time.Second
		}
		select {
		case <-ctx.Done():
		case <-time.After(probeDelay(delay)):
		}
		delay = min(delay*2, time.Minute)
	}
}

func (room *SignalRoom) setLobby(lane *signalLane, lobby *publicLobby) {
	room.mu.Lock()
	defer room.mu.Unlock()
	lane.lobby = lobby
	close(room.changed)
	room.changed = make(chan struct{})
}

func (room *SignalRoom) receive(ctx context.Context, lane *signalLane, lobby *publicLobby) {
	for {
		frame, err := lobby.Receive(ctx)
		if err != nil {
			return
		}
		select {
		case room.frames <- SignalFrame{Relay: lane.relay, Sender: frame.Sender, Body: frame.Body}:
		default: // the reader is behind
		}
	}
}

// Tag is this side's address in the room.
func (room *SignalRoom) Tag() Tag { return room.tag }

// Relays: the relays carrying the room now, and a channel closed when that
// changes.
func (room *SignalRoom) Relays() ([]string, <-chan struct{}) {
	room.mu.Lock()
	defer room.mu.Unlock()
	var relays []string
	for _, lane := range room.lanes {
		if lane.lobby != nil {
			relays = append(relays, lane.relay)
		}
	}
	slices.Sort(relays)
	return relays, room.changed
}

// Send sends a session frame to a tag on one relay.
func (room *SignalRoom) Send(ctx context.Context, relay string, to Tag, body []byte) error {
	room.mu.Lock()
	var lobby *publicLobby
	for _, lane := range room.lanes {
		if lane.relay == relay {
			lobby = lane.lobby
		}
	}
	room.mu.Unlock()
	if lobby == nil {
		return errLaneNotConnected
	}
	return lobby.Send(ctx, to, body)
}

// Receive returns the next frame for this side.
func (room *SignalRoom) Receive(ctx context.Context) (SignalFrame, error) {
	select {
	case <-ctx.Done():
		return SignalFrame{}, ctx.Err()
	case <-room.ctx.Done():
		return SignalFrame{}, ErrRoomClosed
	case frame := <-room.frames:
		return frame, nil
	}
}

// Close takes the room off its relays.
func (room *SignalRoom) Close() {
	room.stop()
	room.group.mu.Lock()
	delete(room.group.rooms, room)
	room.group.mu.Unlock()
	room.mu.Lock()
	defer room.mu.Unlock()
	for id, lane := range room.lanes {
		lane.stop()
		delete(room.lanes, id)
	}
}

// SignalBodyLimit is the largest plaintext a session record in a signal room
// carries.
const SignalBodyLimit = publicBodyLimit - SessionRecordOverhead