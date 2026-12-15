package room

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/FrankoonG/hy2scale/core/proto"
)

// Limits bound what a hub keeps. Zero fields take the defaults.
type Limits struct {
	Rooms   int // rooms on the node (default 4096)
	Members int // members of one room (default 256)
	// TotalMembers: memberships on the node in all rooms together (default
	// 16384).
	TotalMembers int
	// Queue: bytes waiting for one member (default 1 MiB), every frame
	// counted with its header and bookkeeping. A data frame that does not
	// fit is dropped for that member: a slow member never holds up a room.
	// A join or leave notice that does not fit drops the member (it could
	// no longer follow the room). The clients' own protocol recovers losses.
	Queue int
	// Memory: bytes the hub holds queued for all members (default 64 MiB).
	// A data frame's payload is counted once however many members it waits
	// for. Past it data frames are dropped, except for owners holding less
	// than a quarter of Queue, and join and leave notices: they have a
	// reserve of a quarter more (past that the member owed one is dropped).
	Memory int
	// OwnerMemory: bytes waiting for one owner's members in the whole hub
	// (default Memory / 16), whoever sent them; past it frames for that
	// owner's members are dropped, nobody else's.
	OwnerMemory int
	// WriteTimeout: a member that takes longer to take one frame is dropped
	// (default 15 s): a member that stops reading never pins its queue.
	WriteTimeout time.Duration
	// MinRate, StallWindow: a member with frames waiting all along for
	// StallWindow (default 20 s) that took less than MinRate bytes per
	// second over that time (default 8 KiB/s) is dropped: reading one
	// frame now and then does not keep a queue alive.
	MinRate     int
	StallWindow time.Duration
	// OwnerRooms: memberships one owner (a user, or the address a stream
	// comes from, IPv6 by its /64) holds on the node at once (default
	// Rooms / 32); OwnerMembers: ... in one room (default Members / 4). One
	// client cannot take every room, nor every place in one. Once half the
	// rooms exist, only owners with few memberships (OwnerRooms / 8) open
	// new ones.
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
	if l.TotalMembers <= 0 {
		l.TotalMembers = 16384
	}
	if l.Queue <= 0 {
		l.Queue = 1 << 20
	}
	if l.Memory <= 0 {
		l.Memory = 64 << 20
	}
	if l.OwnerMemory <= 0 {
		l.OwnerMemory = max(l.Memory/16, l.Queue)
	}
	if l.WriteTimeout <= 0 {
		l.WriteTimeout = 15 * time.Second
	}
	if l.MinRate <= 0 {
		l.MinRate = 8 << 10
	}
	if l.StallWindow <= 0 {
		l.StallWindow = 20 * time.Second
	}
	if l.OwnerRooms <= 0 {
		l.OwnerRooms = max(l.Rooms/32, 1)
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

// frameCost: what f counts against its member's queue (the payload in full).
func frameCost(f outFrame) int {
	if f.pl == nil {
		return frameOverhead
	}
	return frameOverhead + len(f.pl.b)
}

// Hub holds a node's rooms.
type Hub struct {
	lim     Limits
	mu      sync.Mutex
	rooms   map[ID]*hubRoom
	owners  map[string]*owner
	groups  map[string]*owner // IPv6 /48s
	members int               // memberships in all rooms
	// queued: bytes the hub holds for every member together (each payload
	// once)
	queued atomic.Int64
	// counters (Stats)
	frames, dropped, kicked atomic.Uint64
}

// owner is what one owner holds on the hub.
type owner struct {
	members int          // memberships (under Hub.mu)
	usage   atomic.Int64 // bytes waiting for its members
	// group: the owners of one IPv6 /48 together (nil: none); its budgets
	// are twice an owner's
	group *owner
	name  string // its key in Hub.owners / Hub.groups
}

// groupOf: the group an owner belongs to ("" = none: IPv4 addresses, users
// of this node): an IPv6 owner ("ip:<prefix>/64") its /48, a user a gateway
// stamped ("via:user:<name>@<gateway>", core/node ServeRoomMesh) that
// gateway's users.
func groupOf(owner string) string {
	if u, ok := strings.CutPrefix(owner, "via:user:"); ok {
		if i := strings.LastIndexByte(u, '@'); i >= 0 {
			return "gw:" + u[i+1:]
		}
		return ""
	}
	s, ok := strings.CutPrefix(owner, "ip:")
	if !ok {
		return ""
	}
	p, err := netip.ParsePrefix(s)
	if err != nil || !p.Addr().Is6() {
		return ""
	}
	g, _ := p.Addr().Prefix(48)
	return "ip:" + g.String()
}

// memberFloor: a member that keeps up (its queue at most this) may take a
// Queue past its owner's budget: an owner's slow members never starve its
// others.
const memberFloor = 64 << 10

type hubRoom struct {
	members map[Tag]*member
	owners  map[string]int // owner → members in this room
}

type member struct {
	tag    Tag
	owner  string
	own    *owner
	c      net.Conn
	mu     sync.Mutex
	queue  []outFrame
	queued int // bytes in queue and being written (frameCost)
	// joins: the join notices still in queue, by the member joining (its
	// index): its leave takes the notice back instead of adding another
	joins     map[Tag]int
	cancelled int // notices taken back, still in queue
	closed    bool
	wake      chan struct{}
	done      chan struct{}
	once      sync.Once
}

// payload is one data frame's bytes, shared by every member it waits for:
// held in memory once, counted once to the hub.
type payload struct {
	b    []byte
	refs atomic.Int32 // queue entries holding it
}

type outFrame struct {
	kind byte
	tag  Tag
	pl   *payload // data frames only
}

// NewHub makes an empty hub.
func NewHub(l Limits) *Hub {
	return &Hub{lim: l.withDefaults(), rooms: map[ID]*hubRoom{}, owners: map[string]*owner{}, groups: map[string]*owner{}}
}

// Stats: rooms and members now, bytes queued for them, frames forwarded
// and dropped (a member's queue or a memory budget was full), members
// dropped (slow or stalled) so far.
type Stats struct {
	Rooms, Members  int
	Queued          int64
	Frames, Dropped uint64
	Kicked          uint64
}

// Stats reports the hub's state.
func (h *Hub) Stats() Stats {
	h.mu.Lock()
	s := Stats{Rooms: len(h.rooms), Members: h.members}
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
// access client, else the IP the stream comes from, an IPv6 one by its /64
// (its remote address as a whole when it has no IP).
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
		ip := ap.Addr().Unmap().WithZone("")
		if ip.Is6() {
			// one site has a /64 of addresses: they are one owner
			p, _ := ip.Prefix(64)
			return "ip:" + p.String()
		}
		return "ip:" + ip.String()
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
	h.ServeWith(ctx, c, func(JoinRequest) string { return owner })
}

// ServeWith is Serve with the stream's owner given by the caller from its
// join request (a gateway's stamp, JoinRequest.Owner, taken only when the
// caller knows the stream comes from that gateway).
func (h *Hub) ServeWith(ctx context.Context, c net.Conn, ownerOf func(JoinRequest) string) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	var req JoinRequest
	if err := proto.ReadJSON(c, &req); err != nil {
		return
	}
	owner := ownerOf(req)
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
			h.forward(id, m, to, p)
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
	o := h.owners[m.owner]
	gname := groupOf(m.owner)
	g := h.groups[gname]
	if o != nil && o.members >= h.lim.OwnerRooms || g != nil && g.members >= 2*h.lim.OwnerRooms || h.members >= h.lim.TotalMembers {
		return nil, ReasonLimit
	}
	r := h.rooms[id]
	if r == nil {
		held := 0
		if o != nil {
			held = o.members
		}
		// past half the rooms only owners with few memberships open new
		// ones, past three quarters only owners with none
		if len(h.rooms) >= h.lim.Rooms || len(h.rooms) >= h.lim.Rooms/2 && held >= max(h.lim.OwnerRooms/8, 1) ||
			len(h.rooms) >= h.lim.Rooms*3/4 && held > 0 {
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
	if gname != "" && g == nil {
		g = &owner{name: gname}
		h.groups[gname] = g
	}
	if o == nil {
		o = &owner{name: m.owner, group: g}
		h.owners[m.owner] = o
	}
	if o.group != nil {
		o.group.members++
	}
	m.own = o
	for r.members[m.tag] != nil {
		m.tag = newTag()
	}
	others := make([]Tag, 0, len(r.members))
	for t, x := range r.members {
		others = append(others, t)
		x.push(h, outFrame{kind: KindJoin, tag: m.tag})
	}
	r.members[m.tag] = m
	r.owners[m.owner]++
	o.members++
	h.members++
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
	h.members--
	if r.owners[m.owner]--; r.owners[m.owner] <= 0 {
		delete(r.owners, m.owner)
	}
	if o := h.owners[m.owner]; o != nil {
		if g := o.group; g != nil {
			if g.members--; g.members <= 0 && h.groups[g.name] == g {
				delete(h.groups, g.name)
			}
		}
		if o.members--; o.members <= 0 {
			delete(h.owners, m.owner) // its frames still queued keep o until written
		}
	}
	if len(r.members) == 0 {
		delete(h.rooms, id)
		return
	}
	for _, x := range r.members {
		x.push(h, outFrame{kind: KindLeave, tag: m.tag})
	}
}

// forward passes a data frame of from to one member or all others.
func (h *Hub) forward(id ID, from *member, to Tag, p []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	r := h.rooms[id]
	if r == nil || from.own == nil {
		return
	}
	f := outFrame{kind: KindData, tag: from.tag, pl: &payload{b: p}}
	if to != Broadcast {
		if o := r.members[to]; o != nil && to != from.tag {
			o.push(h, f)
		}
		return
	}
	for t, o := range r.members {
		if t != from.tag {
			o.push(h, f)
		}
	}
}

// ownerFloor: what an owner may hold queued past the hub's Memory (up to a
// quarter more): members that keep up never lose frames because others
// filled the hub.
func (h *Hub) ownerFloor() int64 { return int64(h.lim.Queue / 4) }

// charge counts one queue entry of data frame f for a member of owner o:
// to o, the entry in full (OwnerMemory bounds what an owner's members leave
// waiting, whoever sent it); to the hub, the entry and its payload when it
// is the first entry holding it. ok = false (nothing counted): over o's
// budget, or over the hub's memory and past o's floor.
func (h *Hub) charge(m *member, f outFrame) bool {
	o := m.own
	pl := f.pl
	first := pl.refs.Add(1) == 1
	n := int64(frameOverhead)
	if first {
		n += int64(len(pl.b))
	}
	cost := int64(frameCost(f))
	keepsUp := int64(m.queued)+cost <= memberFloor
	mine := o.usage.Load() + cost
	// a member that keeps up may go a Queue past its owner's (and group's)
	// budget, no further: an owner's slow members never starve its others,
	// and many members just under the floor never add up to the hub
	limit, glimit := int64(h.lim.OwnerMemory), 2*int64(h.lim.OwnerMemory)
	if keepsUp {
		limit, glimit = limit+int64(h.lim.Queue), glimit+int64(h.lim.Queue)
	}
	ownerOK := mine <= limit && (o.group == nil || o.group.usage.Load()+cost <= glimit)
	total := h.queued.Load() + n
	globalOK := total <= int64(h.lim.Memory) ||
		mine <= h.ownerFloor() && total <= int64(h.lim.Memory+h.lim.Memory/4)
	if !ownerOK || !globalOK {
		if pl.refs.Add(-1) == 0 && !first {
			// the entries holding it left meanwhile: its bytes go
			h.queued.Add(-int64(len(pl.b)))
		}
		return false
	}
	o.usage.Add(cost)
	if o.group != nil {
		o.group.usage.Add(cost)
	}
	h.queued.Add(n)
	return true
}

// discharge gives back what one queue entry of f, for a member of owner
// o, counted (written or given up).
func (h *Hub) discharge(o *owner, f outFrame) {
	switch {
	case f.kind == kindNone:
		return // given back when taken back
	case f.pl == nil:
		h.queued.Add(-frameOverhead)
		return
	}
	o.usage.Add(-int64(frameCost(f)))
	if o.group != nil {
		o.group.usage.Add(-int64(frameCost(f)))
	}
	n := int64(frameOverhead)
	if f.pl.refs.Add(-1) == 0 {
		n += int64(len(f.pl.b))
	}
	h.queued.Add(-n)
}

// push queues f for m. A data frame over m's queue or a memory budget is
// dropped; a notice over m's queue (or the hub's notice reserve) drops m
// (it could no longer follow the room).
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
			m.queued -= frameCost(m.queue[i])
			h.queued.Add(-frameOverhead)
			m.queue[i].kind = kindNone
			if m.cancelled++; m.cancelled > 64 && m.cancelled > len(m.queue)/2 {
				m.compactLocked()
			}
			m.mu.Unlock()
			return
		}
	}
	ok := m.queued+cost <= h.lim.Queue
	if ok {
		if f.kind == KindData {
			ok = h.charge(m, f)
		} else if ok = h.queued.Load()+frameOverhead <= int64(h.lim.Memory+h.lim.Memory/4); ok {
			h.queued.Add(frameOverhead)
		}
	}
	if !ok {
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
	// behind: since when frames have been waiting all along (zero: caught
	// up); sent: bytes taken since then
	var behind time.Time
	var sent int64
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
		if len(q) == 0 {
			continue
		}
		if behind.IsZero() {
			behind, sent = time.Now(), 0
		}
		for i, f := range q {
			if f.kind == kindNone {
				continue // taken back: its cost was given back then
			}
			var p []byte
			if f.pl != nil {
				p = f.pl.b
			}
			ok := write(f.kind, f.tag, p)
			m.release(h, f)
			if ok {
				sent += int64(frameCost(f))
				if d := time.Since(behind); d >= h.lim.StallWindow && sent < int64(d.Seconds()*float64(h.lim.MinRate)) {
					h.kicked.Add(1)
					m.close(h)
					ok = false
				}
			}
			if !ok {
				for _, rest := range q[i+1:] {
					m.release(h, rest)
				}
				return
			}
		}
		m.mu.Lock()
		if len(m.queue) == 0 {
			behind = time.Time{}
		}
		m.mu.Unlock()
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

// release gives back what a frame taken from the queue counted (written
// or given up).
func (m *member) release(h *Hub, f outFrame) {
	if f.kind == kindNone {
		return
	}
	m.mu.Lock()
	m.queued -= frameCost(f)
	m.mu.Unlock()
	h.discharge(m.own, f)
}

// close ends m: its stream closes and whatever waits for it is given back
// (the frames being written are given back by the write loop).
func (m *member) close(h *Hub) {
	m.once.Do(func() {
		m.mu.Lock()
		m.closed = true
		for _, f := range m.queue {
			if f.kind != kindNone {
				m.queued -= frameCost(f)
				h.discharge(m.own, f)
			}
		}
		m.queue, m.joins = nil, nil
		m.mu.Unlock()
		close(m.done)
		m.c.Close()
	})
}
