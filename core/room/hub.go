package room

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/FrankoonG/hy2scale/core/proto"
)

// Limits bound what a hub keeps. Zero fields take the defaults.
type Limits struct {
	Rooms   int // rooms on the node (default 4096)
	Members int // members of one room (default 256)
	// Queue: bytes waiting for one member (default 1 MiB). A frame that
	// does not fit is dropped for that member: a slow member never holds
	// up a room. The clients' own protocol recovers losses.
	Queue int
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
	if l.Keepalive <= 0 {
		l.Keepalive = 25 * time.Second
	}
	return l
}

// Hub holds a node's rooms.
type Hub struct {
	lim   Limits
	mu    sync.Mutex
	rooms map[ID]*hubRoom
	// counters (Stats)
	frames, dropped atomic.Uint64
}

type hubRoom struct {
	members map[Tag]*member
}

type member struct {
	tag    Tag
	c      net.Conn
	mu     sync.Mutex
	queue  []outFrame
	queued int // bytes in queue
	wake   chan struct{}
	done   chan struct{}
	once   sync.Once
}

type outFrame struct {
	kind byte
	tag  Tag
	p    []byte
}

// NewHub makes an empty hub.
func NewHub(l Limits) *Hub {
	return &Hub{lim: l.withDefaults(), rooms: map[ID]*hubRoom{}}
}

// Stats: rooms and members now, frames forwarded and dropped (a member's
// queue was full) so far.
type Stats struct {
	Rooms, Members  int
	Frames, Dropped uint64
}

// Stats reports the hub's state.
func (h *Hub) Stats() Stats {
	h.mu.Lock()
	s := Stats{Rooms: len(h.rooms)}
	for _, r := range h.rooms {
		s.Members += len(r.members)
	}
	h.mu.Unlock()
	s.Frames, s.Dropped = h.frames.Load(), h.dropped.Load()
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

// Serve runs one member stream until it ends (or ctx does).
func (h *Hub) Serve(ctx context.Context, c net.Conn) {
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
	m := &member{tag: newTag(), c: c, wake: make(chan struct{}, 1), done: make(chan struct{})}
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
	if err := proto.WriteJSON(c, JoinReply{OK: true, V: Version, Tag: m.tag.String(), Members: tags, MaxPayload: MaxPayload}); err != nil {
		return
	}
	c.SetDeadline(time.Time{})
	go m.writeLoop(h.lim.Keepalive)
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	for {
		kind, to, p, err := readFrame(c)
		if err != nil {
			m.close()
			return
		}
		switch kind {
		case KindData:
			h.forward(id, m.tag, to, p)
		case KindLeave:
			m.close()
			return
		}
	}
}

// join adds m to room id: the other members' tags, or why not.
func (h *Hub) join(id ID, m *member) ([]Tag, string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	r := h.rooms[id]
	if r == nil {
		if len(h.rooms) >= h.lim.Rooms {
			return nil, ReasonLimit
		}
		r = &hubRoom{members: map[Tag]*member{}}
		h.rooms[id] = r
	}
	if len(r.members) >= h.lim.Members {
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
	return others, ""
}

func (h *Hub) leave(id ID, m *member) {
	m.close()
	h.mu.Lock()
	defer h.mu.Unlock()
	r := h.rooms[id]
	if r == nil || r.members[m.tag] != m {
		return
	}
	delete(r.members, m.tag)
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

// push queues f for m, or drops it when m's queue is full. Join and leave
// notices are always queued (they are small and members rely on them).
func (m *member) push(h *Hub, f outFrame) {
	m.mu.Lock()
	if f.kind == KindData && m.queued+len(f.p) > h.lim.Queue {
		m.mu.Unlock()
		h.dropped.Add(1)
		return
	}
	m.queue = append(m.queue, f)
	m.queued += len(f.p)
	m.mu.Unlock()
	if f.kind == KindData {
		h.frames.Add(1)
	}
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

func (m *member) writeLoop(keepalive time.Duration) {
	t := time.NewTimer(keepalive)
	defer t.Stop()
	for {
		select {
		case <-m.done:
			return
		case <-t.C:
			if writeFrame(m.c, KindPing, 0, nil) != nil {
				m.close()
				return
			}
			t.Reset(keepalive)
			continue
		case <-m.wake:
		}
		t.Reset(keepalive)
		m.mu.Lock()
		q := m.queue
		m.queue, m.queued = nil, 0
		m.mu.Unlock()
		for _, f := range q {
			if writeFrame(m.c, f.kind, f.tag, f.p) != nil {
				m.close()
				return
			}
		}
	}
}

func (m *member) close() {
	m.once.Do(func() {
		close(m.done)
		m.c.Close()
	})
}
