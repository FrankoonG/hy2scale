package mesh

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"slices"
	"sync"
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
	ctx     context.Context
	stop    context.CancelFunc
	done    chan struct{}
	wake    chan struct{}

	// of run
	until time.Time // see Await: several spare relays are taken until then
	step  time.Time // then one more or less may be taken again
	turn  laneTurn

	mu     sync.Mutex
	rooms  map[*SignalRoom]struct{}
	hints  []laneHint          // relays the other side uses, when known
	kept   map[string]keptLane // see Keep
	waits  bool                // see Await
	more   int                 // spare relays taken
	own    []PublicEndpoint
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

	signalSpare = 4                  // relays besides the usual ones, at most
	signalStart = 10 * time.Minute   // whoever waits takes them this long first
	signalStep  = time.Second        // one after the other
	signalKept  = 24 * time.Hour     // and stays on one it was needed on...
	signalKeep  = 7 * 24 * time.Hour // ...longer when needed again an hour or more later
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

// Widen has the group take one relay more, for good (up to signalSpare): the
// other side may reach none of those it is on (see chooseLanes).
func (group *SignalGroup) Widen() {
	group.mu.Lock()
	group.more++
	group.mu.Unlock()
	group.poke()
}

// Await is for the side that waits, for as long as the group is open. It
// does not know which relays the other side reaches: one relay more than the
// usual is taken, each of the others in turn, and for the first minutes,
// when those who were connected look for this side, several at once.
func (group *SignalGroup) Await() {
	group.mu.Lock()
	group.waits = true
	group.mu.Unlock()
	group.poke()
}

// keptLane is the relay one of those waited for needed.
type keptLane struct {
	hint  laneHint
	first time.Time
}

// Keep stays on relay ("kind address"), where who came by because it had to,
// for a day, or days when it does so again: it will likely need it the next
// time. One relay each, and the two needed last of all. An empty relay drops
// who's.
func (group *SignalGroup) Keep(who, relay string) {
	group.mu.Lock()
	defer group.mu.Unlock()
	kind, address, ok := parseLaneToken(relay)
	if !ok {
		delete(group.kept, who)
		return
	}
	if slices.ContainsFunc(group.own, func(endpoint PublicEndpoint) bool { return endpoint.Kind == kind && endpoint.Address == address }) {
		return
	}
	now := time.Now()
	lane, known := group.kept[who]
	if !known || lane.hint.kind != kind || lane.hint.address != address {
		lane.first = now
	}
	lane.hint = laneHint{kind: kind, address: address, seen: now, from: "signal"}
	if group.kept == nil {
		group.kept = make(map[string]keptLane)
	}
	group.kept[who] = lane
}

// hintsLocked: the relays to be on besides the usual, newest first.
func (group *SignalGroup) hintsLocked(now time.Time) []laneHint {
	hints := slices.Clone(group.hints)
	for who, lane := range group.kept {
		keep := signalKept
		if lane.hint.seen.Sub(lane.first) >= time.Hour {
			keep = signalKeep
		}
		if now.Sub(lane.hint.seen) > keep {
			delete(group.kept, who)
			continue
		}
		hints = append(hints, lane.hint)
	}
	slices.SortStableFunc(hints, func(a, b laneHint) int { return b.seen.Compare(a.seen) })
	return hints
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
	return laneTokens(public.chooseLanes(relayEndpoints(public.catalog), nil, rank, time.Now()))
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
	hints := group.hintsLocked(now)
	rooms := make([]*SignalRoom, 0, len(group.rooms))
	for room := range group.rooms {
		rooms = append(rooms, room)
	}
	group.mu.Unlock()
	var own, chosen []PublicEndpoint
	if public != nil && len(rooms) != 0 {
		active := relayEndpoints(public.catalog)
		own = public.chooseLanes(active, nil, group.rank, now)
		chosen = public.withHints(own, hints, now)
		spare := public.spareLanes(active, chosen, group.rank, now)
		if !group.waiting() {
			// there for seconds: one that failed a while ago may be back
			spare = append(spare, public.downLanes(active, chosen, group.rank, now)...)
		}
		chosen = append(chosen, group.spare(spare, now)...)
		public.noteUnreached(own, chosen, now)
	}
	group.mu.Lock()
	group.own, group.chosen = own, chosen
	group.mu.Unlock()
	for _, room := range rooms {
		room.place(public, chosen)
	}
}

// waiting: the group is of the side that waits (Await).
func (group *SignalGroup) waiting() bool {
	group.mu.Lock()
	defer group.mu.Unlock()
	return group.waits
}

// spare: those of the spare relays the group takes as well.
func (group *SignalGroup) spare(relays []PublicEndpoint, now time.Time) []PublicEndpoint {
	group.mu.Lock()
	defer group.mu.Unlock()
	if group.waits {
		if group.until.IsZero() {
			group.until = now.Add(probeDelay(signalStart))
			group.turn.again, group.turn.began = true, now
		}
		all := 0
		if now.Before(group.until) {
			all = min(len(relays), signalSpare)
		}
		// one more or less at a time, not all at the same moment
		if group.more != all && !now.Before(group.step) {
			if group.more < all {
				group.more++
			} else {
				group.more--
			}
			wait := probeDelay(signalStep)
			group.step = now.Add(wait)
			time.AfterFunc(wait, group.poke)
		}
		if group.more == 0 && !now.Before(group.until) {
			return group.turn.take(relays, true, now)
		}
	}
	return relays[:min(group.more, len(relays), signalSpare)]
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
	if hub, err := public.hub(endpoint); err == nil && !room.group.waiting() {
		hub.dialSoon() // it may be waiting long after earlier failures
	}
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