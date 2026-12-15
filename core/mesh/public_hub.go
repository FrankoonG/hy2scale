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

// A laneHub is this device's one connection to one relay. Every public room
// (lobbies, mailboxes, data rooms, of every network) using the relay is
// carried on it: the hub watches the union of their topics and hands each
// received message to the rooms of its topic. The rooms authenticate frames
// themselves and report those that fail; a relay whose topics are flooded with
// unauthentic frames is marked jammed, so members move to the next relay.
const (
	hubIdle        = 30 * time.Second // no rooms this long: the connection closes
	hubJamWindow   = 10 * time.Second
	hubJamFrames   = 256 // unauthentic frames in a window that mark the relay jammed
	hubJamRatio    = 8   // ... when they outnumber authentic ones this many times
	hubRoomQueue   = 256
	hubOpenTimeout = 15 * time.Second
)

var errLaneNotConnected = errors.New("public lane not connected")

type laneHub struct {
	owner    *publicTransport // nil: a standalone hub (OpenPublicLobby)
	endpoint PublicEndpoint
	lane     Lane
	ctx      context.Context
	cancel   context.CancelFunc
	done     chan struct{}

	mu         sync.Mutex
	rooms      map[*publicLobby]struct{}
	byTopic    map[string][]*publicLobby
	watched    []string
	conn       LaneConn
	changed    chan struct{} // closed and replaced when conn or watched change
	wake       chan struct{}
	emptySince time.Time
	generation atomic.Uint64

	bad, good   atomic.Int64
	windowStart time.Time
}

func newLaneHub(parent context.Context, owner *publicTransport, endpoint PublicEndpoint, lane Lane) *laneHub {
	ctx, cancel := context.WithCancel(parent)
	hub := &laneHub{owner: owner, endpoint: endpoint, lane: lane, ctx: ctx, cancel: cancel, done: make(chan struct{}),
		rooms: make(map[*publicLobby]struct{}), changed: make(chan struct{}), wake: make(chan struct{}, 1), emptySince: time.Now()}
	go hub.run()
	return hub
}

func (hub *laneHub) poke() {
	select {
	case hub.wake <- struct{}{}:
	default:
	}
}

func (hub *laneHub) signalLocked() {
	close(hub.changed)
	hub.changed = make(chan struct{})
}

func (hub *laneHub) register(room *publicLobby) error {
	hub.mu.Lock()
	defer hub.mu.Unlock()
	if hub.ctx.Err() != nil {
		return ErrRoomClosed
	}
	hub.rooms[room] = struct{}{}
	hub.poke()
	return nil
}

func (hub *laneHub) unregister(room *publicLobby) {
	hub.mu.Lock()
	delete(hub.rooms, room)
	if len(hub.rooms) == 0 {
		hub.emptySince = time.Now()
		if hub.owner == nil {
			hub.cancel()
		}
	}
	hub.mu.Unlock()
	hub.poke()
}

// waitWatching waits until the connection is up and watches topic.
func (hub *laneHub) waitWatching(ctx context.Context, topic string) error {
	ctx, cancel := context.WithTimeout(ctx, hubOpenTimeout)
	defer cancel()
	for {
		hub.mu.Lock()
		ready := hub.conn != nil && slices.Contains(hub.watched, topic)
		changed := hub.changed
		hub.mu.Unlock()
		if ready {
			return nil
		}
		select {
		case <-changed:
		case <-hub.ctx.Done():
			return ErrRoomClosed
		case <-ctx.Done():
			return errLaneNotConnected
		}
	}
}

func (hub *laneHub) publish(ctx context.Context, topic string, data []byte) error {
	hub.mu.Lock()
	conn := hub.conn
	watching := slices.Contains(hub.watched, topic)
	hub.mu.Unlock()
	if conn == nil {
		return errLaneNotConnected
	}
	if !watching {
		// a topic just entered (period change): watch it before speaking on it
		hub.poke()
		if err := hub.waitWatching(ctx, topic); err != nil {
			return err
		}
	}
	return conn.Publish(ctx, topic, data)
}

func (hub *laneHub) noteFrame(authentic bool) {
	if authentic {
		hub.good.Add(1)
	} else {
		hub.bad.Add(1)
	}
}

func (hub *laneHub) run() {
	defer close(hub.done)
	defer hub.closeRooms()
	delay := 2 * time.Second
	for hub.ctx.Err() == nil {
		if hub.idle() {
			hub.cancel()
			return
		}
		start := time.Now()
		conn, err := hub.connect()
		if err == nil {
			err = hub.serve(conn, start)
			if err == nil {
				delay = 2 * time.Second
				if time.Since(start) < time.Minute {
					delay = 4 * time.Second
				}
			}
		}
		if err != nil && hub.ctx.Err() == nil && hub.owner != nil {
			message := "connection unavailable"
			if errors.Is(err, ErrNostrRateLimited) {
				message = "rate limited"
			}
			hub.owner.catalog.SetHealth(hub.endpoint.ID, &PublicHealth{Error: message})
			hub.owner.noteLaneResult(hub.endpoint.ID, false, time.Now())
		}
		timer := time.NewTimer(delay + rand.N(delay/2))
		select {
		case <-hub.ctx.Done():
		case <-timer.C:
		}
		timer.Stop()
		if err != nil {
			delay = min(delay*2, time.Minute)
		}
	}
}

func (hub *laneHub) idle() bool {
	hub.mu.Lock()
	defer hub.mu.Unlock()
	return len(hub.rooms) == 0 && time.Since(hub.emptySince) >= hubIdle
}

func (hub *laneHub) connect() (LaneConn, error) {
	ctx, cancel := context.WithTimeout(hub.ctx, hubOpenTimeout)
	defer cancel()
	conn, err := ConnectLane(ctx, hub.lane)
	if err != nil {
		return nil, err
	}
	if conn == nil {
		return nil, errLaneNotConnected
	}
	return conn, nil
}

// serve runs one connection; it is healthy once it watches some topic.
func (hub *laneHub) serve(conn LaneConn, started time.Time) error {
	ctx, cancel := context.WithCancel(hub.ctx)
	defer cancel()
	failed := make(chan struct{})
	go func() {
		defer close(failed)
		for {
			message, err := conn.Recv(ctx)
			if err != nil {
				return
			}
			hub.dispatch(message)
		}
	}()
	hub.mu.Lock()
	hub.conn, hub.watched = conn, nil
	hub.generation.Add(1)
	hub.signalLocked()
	hub.mu.Unlock()
	defer func() {
		hub.mu.Lock()
		hub.conn, hub.watched, hub.byTopic = nil, nil, nil
		hub.signalLocked()
		hub.mu.Unlock()
		_ = conn.Close()
	}()
	hub.windowStart = time.Now()
	hub.bad.Store(0)
	hub.good.Store(0)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	healthy := false
	for {
		now := time.Now()
		if hub.owner != nil && hub.idle() {
			return nil
		}
		if err := hub.rewatch(ctx, conn, now); err != nil {
			if healthy {
				return nil
			}
			return err
		}
		if !healthy && hub.watching() {
			healthy = true
			if hub.owner != nil {
				stamp, latency := time.Now(), time.Since(started).Milliseconds()
				hub.owner.catalog.SetHealth(hub.endpoint.ID, &PublicHealth{LastOK: &stamp, LatencyMS: &latency})
				hub.owner.noteLaneResult(hub.endpoint.ID, true, stamp)
			}
		}
		hub.checkJam(now)
		select {
		case <-ctx.Done():
			return nil
		case <-failed:
			if healthy {
				return nil
			}
			return errLaneNotConnected
		case <-hub.wake:
		case <-ticker.C:
		}
	}
}

// rewatch watches the topics the rooms want now.
func (hub *laneHub) rewatch(ctx context.Context, conn LaneConn, now time.Time) error {
	hub.mu.Lock()
	byTopic := make(map[string][]*publicLobby)
	for room := range hub.rooms {
		for _, topic := range room.topics(now) {
			byTopic[topic] = append(byTopic[topic], room)
		}
	}
	wanted := make([]string, 0, len(byTopic))
	for topic := range byTopic {
		wanted = append(wanted, topic)
	}
	slices.Sort(wanted)
	same := slices.Equal(wanted, hub.watched)
	// rooms joining an already watched topic are served at once
	hub.byTopic = byTopic
	hub.mu.Unlock()
	if same {
		return nil
	}
	if err := conn.Watch(ctx, wanted); err != nil {
		return err
	}
	hub.mu.Lock()
	hub.watched = wanted
	hub.signalLocked()
	hub.mu.Unlock()
	return nil
}

func (hub *laneHub) watching() bool {
	hub.mu.Lock()
	defer hub.mu.Unlock()
	return len(hub.watched) != 0
}

func (hub *laneHub) dispatch(message LaneMessage) {
	hub.mu.Lock()
	rooms := hub.byTopic[message.Topic]
	for _, room := range rooms {
		room.deliver(message)
	}
	hub.mu.Unlock()
}

func (hub *laneHub) checkJam(now time.Time) {
	if now.Sub(hub.windowStart) < hubJamWindow {
		return
	}
	bad, good := hub.bad.Swap(0), hub.good.Swap(0)
	hub.windowStart = now
	if hub.owner != nil && bad >= hubJamFrames && bad > hubJamRatio*good {
		hub.owner.noteJam(hub.endpoint.ID, now)
	}
}

func (hub *laneHub) closeRooms() {
	hub.mu.Lock()
	rooms := make([]*publicLobby, 0, len(hub.rooms))
	for room := range hub.rooms {
		rooms = append(rooms, room)
	}
	hub.mu.Unlock()
	for _, room := range rooms {
		room.kill()
	}
}

// hub returns the live hub for endpoint, starting one if needed.
func (public *publicTransport) hub(endpoint PublicEndpoint) (*laneHub, error) {
	public.mu.Lock()
	defer public.mu.Unlock()
	if hub := public.hubs[endpoint.ID]; hub != nil && hub.ctx.Err() == nil {
		return hub, nil
	}
	lane := public.lanes[endpoint.ID]
	if lane == nil {
		var err error
		lane, err = public.newLane(endpoint)
		if err != nil {
			return nil, err
		}
		if lane == nil {
			return nil, errLaneNotConnected
		}
		public.lanes[endpoint.ID] = lane
	}
	if public.hubs == nil {
		public.hubs = make(map[string]*laneHub)
	}
	hub := newLaneHub(public.ctx, public, endpoint, lane)
	public.hubs[endpoint.ID] = hub
	return hub, nil
}

const publicJamFor = 10 * time.Minute

func (public *publicTransport) noteJam(id string, now time.Time) {
	public.mu.Lock()
	defer public.mu.Unlock()
	if public.jammed == nil {
		public.jammed = make(map[string]time.Time)
	}
	public.jammed[id] = now
}

func (public *publicTransport) isJammed(id string, now time.Time) bool {
	public.mu.Lock()
	defer public.mu.Unlock()
	since, ok := public.jammed[id]
	if ok && now.Sub(since) >= publicJamFor {
		delete(public.jammed, id)
		return false
	}
	return ok
}
