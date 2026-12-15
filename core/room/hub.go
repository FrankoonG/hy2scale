package room

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/FrankoonG/hy2scale/core/proto"
)

// Limits bound what a hub keeps. Zero fields take the defaults.
type Limits struct {
	Rooms   int // rooms on the node (default 4096)
	Members int // members of one room (default 256)
	// Queue: bytes waiting for one member (default 1 MiB), every frame
	// counted with its header and bookkeeping. A data frame that does not
	// fit is dropped for that member: a slow member never holds up a room.
	// A join or leave notice that does not fit drops the member (it could
	// no longer follow the room). The clients' own protocol recovers losses.
	Queue int
	// Memory: bytes waiting for all members of the hub (default 64 MiB);
	// past it data frames are dropped and members owed a notice are dropped.
	Memory int
	// WriteTimeout: a member that takes longer to take one frame is dropped
	// (default 15 s): a member that stops reading never pins its queue.
	WriteTimeout time.Duration
	// OwnerRooms: memberships one owner (a user, or the address a stream
	// comes from) holds on the node at once (default Rooms / 8); OwnerMembers:
	// ... in one room (default Members / 4). One client cannot take every
	// room, nor every place in one.
	OwnerRooms, OwnerMembers int
	// Keepalive: a member that was sent nothing for this long gets a
	// KindPing (default 25 s).
	Keepalive time.Duration
}

func (l Limits) withDefaults() Limits {
	if l.Rooms <= 0 {
		l.Rooms = 4096
	}
	if l.Members <= 0 {
		l.Members = 256
	}
	if l.Queue <= 0 {
		l.Queue = 1 << 20
	}
	if l.Memory <= 0 {
		l.Memory = 64 << 20
	}
	if l.WriteTimeout <= 0 {
		l.WriteTimeout = 15 * time.Second
	}
	if l.OwnerRooms <= 0 {
		l.OwnerRooms = max(l.Rooms/8, 1)
	}
	if l.OwnerMembers <= 0 {
		l.OwnerMembers = max(l.Members/4, 1)
	}
	if l.Keepalive <= 0 {
		l.Keepalive = 25 * time.Second
	}
	return l
}

// frameOverhead: what a queued frame costs besides its payload (header,
// queue entry and its share of the queue's spare capacity).
const frameOverhead = headerLen + 85

// kindNone marks a queued notice taken back (a join whose member left
// before the notice went out): skipped.
const kindNone byte = 0xff

func frameCost(f outFrame) int { return frameOverhead + len(f.p) }

// Hub holds a node's rooms.
type Hub struct {
	lim    Limits
	mu     sync.Mutex
	rooms  map[ID]*hubRoom
	owners map[string]int // owner → memberships
	// queued: bytes waiting for every member together
	queued atomic.Int64
	// counters (Stats)
	frames, dropped, kicked atomic.Uint64
}

type hubRoom struct {
	members map[Tag]*member
	owners  map[string]int // owner → members in this room
}

type member struct {
	tag    Tag
	owner  string
	c      net.Conn
	mu     sync.Mutex
	queue  []outFrame
	queued int // bytes in queue and being written
	// joins: the join notices still in queue, by the member joining (its
	// index): its leave takes the notice back instead of adding another
	joins     map[Tag]int
	cancelled int // notices taken back, still in queue
	closed    bool
	wake      chan struct{}
	done      chan struct{}
	once      sync.Once
}

type outFrame struct {
	kind byte
	tag  Tag
	p    []byte
}

// NewHub makes an empty hub.
func NewHub(l Limits) *Hub {
	return &Hub{lim: l.withDefaults(), rooms: map[ID]*hubRoom{}, owners: map[string]int{}}
}

// Stats: rooms and members now, bytes queued for them, frames forwarded
// and dropped (a member's queue was full), members dropped (slow or
// stalled) so far.
type Stats struct {
	Rooms, Members  int
	Queued          int64
	Frames, Dropped uint64
	Kicked          uint64
}

// Stats reports the hub's state.
func (h *Hub) Stats() Stats {
	h.mu.Lock()
	s := Stats{Rooms: len(h.rooms)}
	for _, r := range h.rooms {
		s.Members += len(r.members)
	}
	h.mu.Unlock()
	s.Queued = h.queued.Load()
	s.Frames, s.Dropped, s.Kicked = h.frames.Load(), h.dropped.Load(), h.kicked.Load()
	return s
}

// Refuse answers a room stream with reason and closes it.
func Refuse(c net.Conn, reason string) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	var req JoinRequest
	if proto.ReadJSON(c, &req) != nil {
		return
	}
	proto.WriteJSON(c, JoinReply{Reason: reason, V: Version})
}

// Owner is who a stream's memberships count against: the user of a node
// access client, else the IP the stream comes from (its remote address as
// a whole when it has no IP).
func Owner(c net.Conn) string {
	if id, ok := c.(interface{ AuditIdentity() (string, string) }); ok {
		if _, user := id.AuditIdentity(); user != "" {
			return "user:" + user
		}
	}
	ra := c.RemoteAddr()
	if ra == nil {
		return ""
	}
	if ap, err := netip.ParseAddrPort(ra.String()); err == nil {
		return "ip:" + ap.Addr().Unmap().WithZone("").String()
	}
	return "addr:" + ra.String()
}

// Serve runs one member stream until it ends (or ctx does); its
// memberships count against Owner(c).
func (h *Hub) Serve(ctx context.Context, c net.Conn) {
	h.ServeAs(ctx, c, Owner(c))
}

// ServeAs is Serve with the stream's owner given by the caller.
func (h *Hub) ServeAs(ctx context.Context, c net.Conn, owner string) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	var req JoinRequest
	if err := proto.ReadJSON(c, &req); err != nil {
		return
	}
	id, err := ParseID(req.Room)
	if err != nil || req.V < 1 {
		proto.WriteJSON(c, JoinReply{Reason: ReasonBadRequest, V: Version})
		return
	}
	m := &member{tag: newTag(), owner: owner, c: c, wake: make(chan struct{}, 1), done: make(chan struct{})}
	others, reason := h.join(id, m)
	if reason != "" {
		proto.WriteJSON(c, JoinReply{Reason: reason, V: Version})
		return
	}
	defer h.leave(id, m)
	tags := make([]string, len(others))
	for i, o := range others {
		tags[i] = o.String()
	}
	c.SetDeadline(time.Now().Add(h.lim.WriteTimeout))
	if err := proto.WriteJSON(c, JoinReply{OK: true, V: Version, Tag: m.tag.String(), Members: tags, MaxPayload: MaxPayload}); err != nil {
		m.close(h)
		return
	}
	c.SetDeadline(time.Time{})
	go m.writeLoop(h)
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	for {
		kind, to, p, err := readFrame(c)
		if err != nil {
			m.close(h)
			return
		}
		switch kind {
		case KindData:
			h.forward(id, m.tag, to, p)
		case KindLeave:
			m.close(h)
			return
		}
	}
}

// join adds m to room id: the other members' tags, or why not.
func (h *Hub) join(id ID, m *member) ([]Tag, string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.owners[m.owner] >= h.lim.OwnerRooms {
		return nil, ReasonLimit
	}
	r := h.rooms[id]
	if r == nil {
		if len(h.rooms) >= h.lim.Rooms {
			return nil, ReasonLimit
		}
		r = &hubRoom{members: map[Tag]*member{}, owners: map[string]int{}}
		h.rooms[id] = r
	}
	if len(r.members) >= h.lim.Members || r.owners[m.owner] >= h.lim.OwnerMembers {
		if len(r.members) == 0 {
			delete(h.rooms, id)
		}
		return nil, ReasonFull
	}
	for r.members[m.tag] != nil {
		m.tag = newTag()
	}
	others := make([]Tag, 0, len(r.members))
	for t, o := range r.members {
		others = append(others, t)
		o.push(h, outFrame{kind: KindJoin, tag: m.tag})
	}
	r.members[m.tag] = m
	r.owners[m.owner]++
	h.owners[m.owner]++
	return others, ""
}

func (h *Hub) leave(id ID, m *member) {
	m.close(h)
	h.mu.Lock()
	defer h.mu.Unlock()
	r := h.rooms[id]
	if r == nil || r.members[m.tag] != m {
		return
	}
	delete(r.members, m.tag)
	if r.owners[m.owner]--; r.owners[m.owner] <= 0 {
		delete(r.owners, m.owner)
	}
	if h.owners[m.owner]--; h.owners[m.owner] <= 0 {
		delete(h.owners, m.owner)
	}
	if len(r.members) == 0 {
		delete(h.rooms, id)
		return
	}
	for _, o := range r.members {
		o.push(h, outFrame{kind: KindLeave, tag: m.tag})
	}
}

// forward passes a data frame of from to one member or all others.
func (h *Hub) forward(id ID, from, to Tag, p []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	r := h.rooms[id]
	if r == nil {
		return
	}
	f := outFrame{kind: KindData, tag: from, p: p}
	if to != Broadcast {
		if o := r.members[to]; o != nil && to != from {
			o.push(h, f)
		}
		return
	}
	for t, o := range r.members {
		if t != from {
			o.push(h, f)
		}
	}
}

// push queues f for m. A data frame over m's queue or the hub's memory is
// dropped; a notice over them drops m (it could no longer follow the
// room).
func (m *member) push(h *Hub, f outFrame) {
	cost := frameCost(f)
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	if f.kind == KindLeave {
		// the member never heard of it: take its join back, send no leave
		if i, ok := m.joins[f.tag]; ok {
			delete(m.joins, f.tag)
			m.queue[i].kind = kindNone
			m.queued -= frameCost(m.queue[i])
			h.queued.Add(-int64(frameCost(m.queue[i])))
			m.queue[i].p = nil
			if m.cancelled++; m.cancelled > 64 && m.cancelled > len(m.queue)/2 {
				m.compactLocked()
			}
			m.mu.Unlock()
			return
		}
	}
	if m.queued+cost > h.lim.Queue || h.queued.Load()+int64(cost) > int64(h.lim.Memory) {
		m.mu.Unlock()
		if f.kind == KindData {
			h.dropped.Add(1)
			return
		}
		h.kicked.Add(1)
		m.close(h)
		return
	}
	if f.kind == KindJoin {
		if m.joins == nil {
			m.joins = make(map[Tag]int)
		}
		m.joins[f.tag] = len(m.queue)
	}
	m.queue = append(m.queue, f)
	m.queued += cost
	h.queued.Add(int64(cost))
	m.mu.Unlock()
	if f.kind == KindData {
		h.frames.Add(1)
	}
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

func (m *member) writeLoop(h *Hub) {
	t := time.NewTimer(h.lim.Keepalive)
	defer t.Stop()
	write := func(kind byte, tag Tag, p []byte) bool {
		m.c.SetWriteDeadline(time.Now().Add(h.lim.WriteTimeout))
		if writeFrame(m.c, kind, tag, p) != nil {
			h.kicked.Add(1)
			m.close(h)
			return false
		}
		return true
	}
	for {
		select {
		case <-m.done:
			return
		case <-t.C:
			if !write(KindPing, 0, nil) {
				return
			}
			t.Reset(h.lim.Keepalive)
			continue
		case <-m.wake:
		}
		t.Reset(h.lim.Keepalive)
		m.mu.Lock()
		q := m.queue
		m.queue, m.cancelled = nil, 0
		clear(m.joins)
		m.mu.Unlock()
		for _, f := range q {
			if f.kind == kindNone {
				continue // taken back: its cost was given back then
			}
			ok := write(f.kind, f.tag, f.p)
			m.release(h, frameCost(f))
			if !ok {
				return
			}
		}
	}
}

// compactLocked drops the notices taken back from the queue.
func (m *member) compactLocked() {
	q := make([]outFrame, 0, len(m.queue)-m.cancelled)
	clear(m.joins)
	for _, f := range m.queue {
		if f.kind == kindNone {
			continue
		}
		if f.kind == KindJoin {
			m.joins[f.tag] = len(q)
		}
		q = append(q, f)
	}
	m.queue, m.cancelled = q, 0
}

// release gives back the cost of a frame written (or given up).
func (m *member) release(h *Hub, cost int) {
	m.mu.Lock()
	if m.queued >= cost {
		m.queued -= cost
		h.queued.Add(-int64(cost))
	}
	m.mu.Unlock()
}

// close ends m: its stream closes and whatever waits for it is given back.
func (m *member) close(h *Hub) {
	m.once.Do(func() {
		m.mu.Lock()
		m.closed = true
		h.queued.Add(-int64(m.queued))
		m.queue, m.queued = nil, 0
		m.mu.Unlock()
		close(m.done)
		m.c.Close()
	})
}
