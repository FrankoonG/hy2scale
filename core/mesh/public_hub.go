package mesh

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// A laneHub is this device's one connection to one relay. Every public room
// (lobbies, mailboxes, data rooms, of every network) using the relay is
// carried on it: the hub watches the union of their topics, most important
// first (a lane may cap how many it carries), and hands each received message
// to the rooms of its topic. Rooms authenticate frames themselves; frames
// that fail cost a decryption and nothing else. A connection that ends soon
// after it came up is redialled with a growing delay.
const (
	hubIdle        = 30 * time.Second // no rooms this long, and up to half as long again: the connection closes
	hubRoomQueue   = 256
	hubOpenTimeout = 15 * time.Second
	hubRedialMin   = 2 * time.Second
	hubRedialMax   = 30 * time.Second
	hubLongSession = time.Minute // a session this long resets the redial delay
)

var errLaneNotConnected = errors.New("public lane not connected")

type laneHub struct {
	owner   *publicTransport // nil: a standalone hub (OpenPublicLobby)
	replays *publicReplays   // the device's replay sets (nil: each room its own)

	retained     map[string]bool // the topics of retained lobbies only, as last told to retainedConn
	retainedConn LaneConn
	endpoint     PublicEndpoint
	lane         Lane
	ctx          context.Context
	cancel       context.CancelFunc
	done         chan struct{}

	mu         sync.Mutex
	rooms      map[*publicLobby]struct{}
	byTopic    map[string][]*publicLobby
	watched    []string // sorted
	conn       LaneConn
	changed    chan struct{} // closed and replaced when conn or watched change
	wake       chan struct{}
	again      chan struct{} // see redial
	soon       chan struct{} // see networkChanged
	early      chan struct{} // see dialSoon
	waiting    atomic.Bool   // for the next attempt to connect
	emptyUntil time.Time     // without rooms it closes then
	generation atomic.Uint64
}

func newLaneHub(parent context.Context, owner *publicTransport, endpoint PublicEndpoint, lane Lane) *laneHub {
	ctx, cancel := context.WithCancel(parent)
	hub := &laneHub{owner: owner, endpoint: endpoint, lane: lane, ctx: ctx, cancel: cancel, done: make(chan struct{}),
		rooms: make(map[*publicLobby]struct{}), changed: make(chan struct{}), wake: make(chan struct{}, 1), again: make(chan struct{}, 1), soon: make(chan struct{}, 1), early: make(chan struct{}, 1), emptyUntil: time.Now().Add(hubIdle)}
	if owner != nil {
		hub.replays = &owner.replays
	}
	go hub.run()
	return hub
}

func (hub *laneHub) poke() {
	select {
	case hub.wake <- struct{}{}:
	default:
	}
}

// redial ends the connection (or the wait for the next) and makes a new one
// at once.
func (hub *laneHub) redial() {
	select {
	case hub.again <- struct{}{}:
	default:
	}
}

// networkChanged: a connection is asked whether it still works, the wait for
// the next attempt ends.
func (hub *laneHub) networkChanged() {
	hub.mu.Lock()
	conn := hub.conn
	hub.mu.Unlock()
	if conn != nil {
		if checker, ok := conn.(interface{ Check() }); ok {
			checker.Check()
		}
		return
	}
	select {
	case hub.soon <- struct{}{}:
	default:
	}
}

// dialSoon ends the wait for the next attempt to connect; the waits after it
// are as long as they would have been.
func (hub *laneHub) dialSoon() {
	if !hub.waiting.Load() {
		return
	}
	select {
	case hub.early <- struct{}{}:
	default:
	}
}

var errHubRedial = errors.New("relay connection to be made again")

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
		hub.emptyUntil = time.Now().Add(probeDelay(hubIdle))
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
		_, watching := slices.BinarySearch(hub.watched, topic)
		ready := hub.conn != nil && watching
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

// noteCorrespondent: the room authenticated a frame from lane key from.
func (hub *laneHub) noteCorrespondent(topic, from string) {
	if from == "" {
		return
	}
	hub.mu.Lock()
	conn := hub.conn
	hub.mu.Unlock()
	if replier, ok := conn.(LaneReplier); ok {
		replier.NoteCorrespondent(topic, from)
	}
}

// publish sends the frame seal makes on topic; to, when the lane can address
// it, names the one correspondent it is for. seal is given the binding of
// the lane key the frame goes out under (empty on a lane that does not bind
// frames).
func (hub *laneHub) publish(ctx context.Context, topic, to string, seal func(binding string) ([]byte, error)) error {
	hub.mu.Lock()
	conn := hub.conn
	_, watching := slices.BinarySearch(hub.watched, topic)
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
	if sealer, ok := conn.(LaneSealer); ok {
		return sealer.PublishSealed(ctx, topic, to, seal)
	}
	data, err := seal("")
	if err != nil {
		return err
	}
	if replier, ok := conn.(LaneReplier); ok && to != "" {
		return replier.PublishTo(ctx, topic, to, data)
	}
	return conn.Publish(ctx, topic, data)
}

func (hub *laneHub) run() {
	defer close(hub.done)
	defer hub.closeRooms()
	defer hub.forget()
	delay := hubRedialMin
	for hub.ctx.Err() == nil {
		if hub.idle() {
			hub.cancel()
			return
		}
		start := time.Now()
		conn, err := hub.connect()
		connected := err == nil
		if connected {
			err = hub.serve(conn, start)
		}
		if errors.Is(err, errHubRedial) {
			delay = hubRedialMin
			continue
		}
		if err == nil && time.Since(start) >= hubLongSession {
			delay = hubRedialMin
		}
		if err != nil && hub.ctx.Err() == nil && hub.owner != nil {
			message := "connection unavailable"
			if errors.Is(err, ErrNostrRateLimited) {
				message = "rate limited"
			}
			if errors.Is(err, ErrNostrAuthRequired) {
				message = "requires authentication"
			}
			if errors.Is(err, ErrNostrRejected) {
				message = "refuses events"
			}
			hub.owner.catalog.SetHealth(hub.endpoint.ID, &PublicHealth{Error: message})
			hub.owner.noteReason(hub.endpoint, laneReason(err, connected), time.Now())
			switch {
			case errors.Is(err, ErrNostrAuthRequired):
				hub.owner.noteUnusable(hub.endpoint, publicUnusable, time.Now())
			case errors.Is(err, ErrNostrRejected):
				hub.owner.noteUnusable(hub.endpoint, publicRefusing, time.Now())
			default:
				hub.owner.noteLaneResult(hub.endpoint, false, start, time.Now())
			}
		}
		timer := time.NewTimer(delay + rand.N(delay/2))
		select {
		case <-hub.early: // from before
		default:
		}
		hub.waiting.Store(true)
		select {
		case <-hub.ctx.Done():
		case <-timer.C:
		case <-hub.again:
		case <-hub.early:
		case <-hub.soon:
			timer.Stop()
			hub.waiting.Store(false)
			delay = hubRedialMin
			continue
		}
		timer.Stop()
		hub.waiting.Store(false)
		// failures, and sessions that end soon after they began, back off
		if err != nil || time.Since(start) < hubLongSession {
			delay = min(delay*2, hubRedialMax)
		}
	}
}

// forget drops what was kept for a relay a member announced (not one this
// device lists) once its hub is gone.
func (hub *laneHub) forget() {
	if hub.owner == nil || !strings.HasPrefix(hub.endpoint.ID, "hint-") {
		return
	}
	public := hub.owner
	public.mu.Lock()
	defer public.mu.Unlock()
	if public.hubs[hub.endpoint.ID] == hub {
		delete(public.hubs, hub.endpoint.ID)
		delete(public.lanes, hub.endpoint.ID)
		delete(public.told, hub.endpoint.ID)
		// its refusal outlasts the hub: the invite naming it would bring it back
		if failure := public.failing[hub.endpoint.ID]; failure == nil || !failure.unusable || !time.Now().Before(failure.retryAt) {
			delete(public.failing, hub.endpoint.ID)
		}
	}
}

func (hub *laneHub) idle() bool {
	hub.mu.Lock()
	defer hub.mu.Unlock()
	return len(hub.rooms) == 0 && !time.Now().Before(hub.emptyUntil)
}

// resting: it neither dials now nor carries anything.
func (hub *laneHub) resting() bool {
	if hub.waiting.Load() {
		return true
	}
	hub.mu.Lock()
	defer hub.mu.Unlock()
	return hub.conn != nil && len(hub.rooms) == 0
}

// missed: rooms wait for its next attempt to connect.
func (hub *laneHub) missed() bool {
	hub.mu.Lock()
	defer hub.mu.Unlock()
	return hub.waiting.Load() && len(hub.rooms) != 0
}

var errLaneAddress = errors.New("relay name resolves to a local address")

func (hub *laneHub) connect() (LaneConn, error) {
	ctx, cancel := context.WithTimeout(hub.ctx, hubOpenTimeout)
	defer cancel()
	if strings.HasPrefix(hub.endpoint.ID, "hint-") {
		// an announced relay must not lead this device to its own network
		if host := publicEndpointHost(hub.endpoint); host != "" {
			if ips, err := lookupPublicHost(ctx, "ip", host); err == nil && slices.ContainsFunc(ips, func(ip netip.Addr) bool { return !publicIP(ip) }) {
				return nil, errLaneAddress
			}
		}
	}
	conn, err := ConnectLane(ctx, hub.lane)
	if err != nil {
		return nil, err
	}
	if conn == nil {
		return nil, errLaneNotConnected
	}
	return conn, nil
}

// publicIP: an address a public service may have (not loopback, private,
// link-local, shared (CGNAT), unspecified or multicast).
func publicIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !netip.MustParsePrefix("100.64.0.0/10").Contains(ip)
}

// serve runs one connection; it is healthy once it watches some topic. The
// end of a healthy one is no error, unless the relay refused this device's
// events: connecting again would only repeat it.
func (hub *laneHub) serve(conn LaneConn, started time.Time) error {
	ctx, cancel := context.WithCancel(hub.ctx)
	defer cancel()
	failed := make(chan struct{})
	var ended error // why, once failed is closed
	go func() {
		defer close(failed)
		for {
			message, err := conn.Recv(ctx)
			if err != nil {
				ended = err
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
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	healthy := false
	lost := func(err error) error {
		if !healthy || errors.Is(err, ErrNostrRejected) {
			return err
		}
		select {
		case <-failed:
			if errors.Is(ended, ErrNostrRejected) {
				return ended
			}
		default:
		}
		return nil
	}
	for {
		now := time.Now()
		if hub.owner != nil && hub.idle() {
			return nil
		}
		if err := hub.rewatch(ctx, conn, now); err != nil {
			return lost(err)
		}
		if !healthy && hub.watching() {
			healthy = true
			if hub.owner != nil {
				stamp, latency := time.Now(), time.Since(started).Milliseconds()
				hub.owner.catalog.SetHealth(hub.endpoint.ID, &PublicHealth{LastOK: &stamp, LatencyMS: &latency})
				hub.owner.noteReached(hub.endpoint.ID)
				hub.owner.noteLaneResult(hub.endpoint, true, started, stamp)
				hub.owner.noteReason(hub.endpoint, "", stamp)
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-failed:
			return lost(errLaneNotConnected)
		case <-hub.again:
			return errHubRedial
		case <-hub.wake:
		case <-ticker.C:
		}
	}
}

// rewatch watches the topics the rooms want now, most important first.
func (hub *laneHub) rewatch(ctx context.Context, conn LaneConn, now time.Time) error {
	hub.mu.Lock()
	byTopic := make(map[string][]*publicLobby)
	rank := make(map[string]int)
	current := make(map[string]bool) // topics some room of the current epochs watches
	for room := range hub.rooms {
		for index, topic := range room.topics(now) {
			byTopic[topic] = append(byTopic[topic], room)
			if !room.scope.Historical {
				current[topic] = true
			}
			// the current period's topic before the overlapping ones
			order := 2*room.priority() + min(index, 1)
			if previous, ok := rank[topic]; !ok || order < previous {
				rank[topic] = order
			}
		}
	}
	wanted := make([]string, 0, len(byTopic))
	retained := make(map[string]bool)
	for topic := range byTopic {
		wanted = append(wanted, topic)
		if !current[topic] {
			retained[topic] = true
		}
	}
	slices.Sort(wanted)
	same := slices.Equal(wanted, hub.watched)
	// a topic's class can change with the same topics watched (an epoch's
	// retained lobby opened before its current room closed): told apart
	// from the watching
	classChanged := hub.retainedConn != conn || !maps.Equal(retained, hub.retained)
	if classChanged {
		hub.retained, hub.retainedConn = retained, conn
	}
	// rooms joining an already watched topic are served at once
	hub.byTopic = byTopic
	hub.mu.Unlock()
	if classer, ok := conn.(LaneRetainedTopics); ok && classChanged {
		classer.SetRetained(maps.Clone(retained))
	}
	if same {
		return nil
	}
	ordered := slices.Clone(wanted)
	slices.SortStableFunc(ordered, func(a, b string) int { return cmp.Compare(rank[a], rank[b]) })
	if err := conn.Watch(ctx, ordered); err != nil {
		return err
	}
	hub.mu.Lock()
	hub.watched = wanted
	hub.signalLocked()
	hub.mu.Unlock()
	return nil
}

// useful: the connection watches the rooms' topics, and as far as the lane can
// tell the relay takes what is published.
func (hub *laneHub) useful() bool {
	hub.mu.Lock()
	conn, watching := hub.conn, len(hub.watched) != 0
	hub.mu.Unlock()
	if taker, ok := conn.(LaneTaker); ok && !taker.Taking() {
		return false
	}
	return watching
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

// laneFor returns the lane of endpoint, creating it if needed.
func (public *publicTransport) laneFor(endpoint PublicEndpoint) (Lane, error) {
	public.mu.Lock()
	defer public.mu.Unlock()
	return public.laneLocked(endpoint)
}

func (public *publicTransport) laneLocked(endpoint PublicEndpoint) (Lane, error) {
	if lane := public.lanes[endpoint.ID]; lane != nil {
		return lane, nil
	}
	lane, err := public.newLane(endpoint)
	if err != nil {
		return nil, err
	}
	if lane == nil {
		return nil, errLaneNotConnected
	}
	public.lanes[endpoint.ID] = lane
	return lane, nil
}

// hub returns the live hub for endpoint, starting one if needed.
func (public *publicTransport) hub(endpoint PublicEndpoint) (*laneHub, error) {
	public.mu.Lock()
	defer public.mu.Unlock()
	if hub := public.hubs[endpoint.ID]; hub != nil && hub.ctx.Err() == nil {
		return hub, nil
	}
	lane, err := public.laneLocked(endpoint)
	if err != nil {
		return nil, err
	}
	if public.hubs == nil {
		public.hubs = make(map[string]*laneHub)
	}
	hub := newLaneHub(public.ctx, public, endpoint, lane)
	public.hubs[endpoint.ID] = hub
	return hub, nil
}
