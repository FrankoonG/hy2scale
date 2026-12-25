// Package pnat translates whole IPv4 packets of packet sessions onto one
// link address in user space (source NAT with connection tracking), the way
// a NAT router with that link as its WAN would: a packet leaves unchanged
// except for its source address and port (ICMP: echo identifier) and TTL - 1;
// replies are matched in the connection table and translated back, ICMP
// errors by the packet they quote.
//
// A NAT serves one Link (a built-in child interface: core/vnic). Each user
// instance (an owner, by key) has its own table limit and restrictions; one
// session at a time carries its packets (a new session with the same key
// takes over, so flows survive a reconnection). Mappings are
// endpoint-independent (one external port per internal address and port,
// the internal port kept when it is free); filtering is per remote.
package pnat

import (
	"errors"
	"math/rand/v2"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// Link is the interface packets leave through.
type Link interface {
	// Addr is the address translated packets of a family leave from
	// (invalid: none now).
	Addr(v6 bool) netip.Addr
	// MTU of the link.
	MTU() int
	// Send writes one IP packet out of the link (p may be reused after).
	Send(p []byte) error
	// Reserve keeps proto/port of addr for the NAT: the link's own sockets
	// do not take it. false: in use.
	Reserve(addr netip.Addr, proto uint8, port uint16) bool
	// Release ends a reservation.
	Release(addr netip.Addr, proto uint8, port uint16)
}

// Options of an owner (a user instance).
type Options struct {
	// MaxEntries caps the owner's connection entries (0: DefaultMaxEntries).
	// New flows beyond it are dropped; live ones are never evicted.
	MaxEntries int
	// The callbacks below run without the NAT's lock held (they may read
	// anything, including the NAT's Stats).
	//
	// Deny refuses a new flow to dst (restrictions).
	Deny func(dst netip.Addr) bool
	// Allow refuses new flows while it returns an error (expiry, limits).
	Allow func() error
	// OnFlow is told of each new entry; the function it returns (nil: none)
	// is called when the entry ends, with its byte counts.
	OnFlow func(f Flow) func(up, down int64)
	// MTU of the sessions' side (0: 1500): larger replies are segmented
	// (TCP receive aggregates) or fragmented.
	MTU int
}

// Flow describes a connection entry.
type Flow struct {
	Proto  uint8 // 1 icmp, 6 tcp, 17 udp
	Src    netip.AddrPort
	Dst    netip.AddrPort
	Mapped netip.AddrPort // the source it leaves with
}

// DefaultMaxEntries is an owner's table limit unless set.
const DefaultMaxEntries = 8192

// Timeouts of connection entries (Linux-like).
var (
	TCPEstablished = 2 * time.Hour
	TCPTransitory  = 2 * time.Minute // opening, closing
	TCPReset       = 10 * time.Second
	UDPUnreplied   = 30 * time.Second
	UDPReplied     = 3 * time.Minute
	ICMPTimeout    = 30 * time.Second
	fragTimeout    = 30 * time.Second
	SweepEvery     = 5 * time.Second // how often expired entries are removed
)

// ErrClosed: the NAT (its interface) is gone.
var ErrClosed = errors.New("pnat: closed")

// Stats of a NAT.
type Stats struct {
	Sessions int    `json:"sessions"`
	Entries  int    `json:"entries"`
	Dropped  uint64 `json:"dropped"`
}

type mapKey struct {
	proto uint8
	owner *owner
	src   netip.Addr
	port  uint16
}

type portKey struct {
	v6    bool
	proto uint8
	port  uint16
}

func pkey(a netip.Addr, proto uint8, port uint16) portKey { return portKey{a.Is6(), proto, port} }

type remote struct {
	addr netip.Addr
	port uint16
}

type fragKey struct {
	owner *owner // nil: inbound
	src   netip.Addr
	dst   netip.Addr
	proto uint8
	id    uint32
}

type fragRef struct {
	e     *entry
	until int64
}

type mapping struct {
	key     mapKey
	natAddr netip.Addr
	natPort uint16
	entries map[remote]*entry
}

type entry struct {
	m        *mapping
	r        remote
	last     int64 // unix nanos
	replied  bool
	estab    bool
	fin      bool
	rst      bool
	up, down int64
	end      func(up, down int64)
	dead     bool
}

func (e *entry) timeout() time.Duration {
	switch e.m.key.proto {
	case protoTCP:
		switch {
		case e.rst:
			return TCPReset
		case e.fin:
			return TCPTransitory
		case e.estab:
			return TCPEstablished
		}
		return TCPTransitory
	case protoUDP:
		if e.replied {
			return UDPReplied
		}
		return UDPUnreplied
	}
	return ICMPTimeout
}

type owner struct {
	key   string
	opts  Options
	sess  *Session
	count int
}

// NAT is the translation of one link.
type NAT struct {
	link Link

	mu      sync.Mutex
	addr    [2]netip.Addr // the link address of each family's entries
	maps    map[mapKey]*mapping
	byPort  map[portKey]*mapping
	owners  map[string]*owner
	frags   map[fragKey]fragRef
	entries int
	closed  bool
	tokens  float64 // ICMP errors this node generates (rate limit)
	tokAt   int64

	active  atomic.Bool // there are entries (inbound fast path)
	dropped atomic.Uint64
	// counters Stats reads without the lock (a status read never waits on
	// the data path)
	nEntries  atomic.Int64
	nSessions atomic.Int64
	stop    chan struct{}
}

// New starts a NAT on link.
func New(link Link) *NAT {
	n := &NAT{link: link, maps: map[mapKey]*mapping{}, byPort: map[portKey]*mapping{},
		owners: map[string]*owner{}, frags: map[fragKey]fragRef{}, stop: make(chan struct{})}
	go n.sweeper()
	return n
}

// Close ends every session and entry.
func (n *NAT) Close() {
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return
	}
	n.closed = true
	close(n.stop)
	var sess []*Session
	for _, o := range n.owners {
		if o.sess != nil {
			sess = append(sess, o.sess)
		}
	}
	ends := append(n.resetLocked(false, netip.Addr{}), n.resetLocked(true, netip.Addr{})...)
	n.mu.Unlock()
	for _, s := range sess {
		s.Close()
	}
	runEnds(ends)
}

// Stats reports the NAT's sessions and entries. It takes no lock.
func (n *NAT) Stats() Stats {
	return Stats{Sessions: int(n.nSessions.Load()), Entries: int(n.nEntries.Load()), Dropped: n.dropped.Load()}
}

// setEntriesLocked records a change of the entry count.
func (n *NAT) setEntriesLocked(d int) {
	n.entries += d
	n.nEntries.Store(int64(n.entries))
	n.active.Store(n.entries > 0)
}

// Open starts a session for owner key (a user instance), taking over the
// owner's previous session.
func (n *NAT) Open(key string, opts Options) (*Session, error) {
	if opts.MaxEntries <= 0 {
		opts.MaxEntries = DefaultMaxEntries
	}
	if opts.MTU <= 0 {
		opts.MTU = 1500
	}
	s := newSession(n)
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return nil, ErrClosed
	}
	o := n.owners[key]
	if o == nil {
		o = &owner{key: key}
		n.owners[key] = o
	}
	o.opts = opts
	old := o.sess
	o.sess, s.o = s, o
	if old == nil {
		n.nSessions.Add(1)
	}
	n.mu.Unlock()
	if old != nil {
		old.Close()
	}
	return s, nil
}

// detach: s ended.
func (n *NAT) detach(s *Session) {
	n.mu.Lock()
	defer n.mu.Unlock()
	o := s.o
	if o == nil || o.sess != s {
		return
	}
	o.sess = nil
	n.nSessions.Add(-1)
	if o.count == 0 {
		delete(n.owners, o.key)
	}
}

func runEnds(ends []func()) {
	for _, f := range ends {
		f()
	}
}

// resetLocked drops every entry of a family (its link address changed, or
// the NAT closes) and takes addr as its address from now on; returns the
// entries' end callbacks to run unlocked.
func (n *NAT) resetLocked(v6 bool, addr netip.Addr) []func() {
	var ends []func()
	for k, m := range n.maps {
		if k.src.Is6() != v6 {
			continue
		}
		for _, e := range m.entries {
			ends = append(ends, n.endLocked(e)...)
			n.setEntriesLocked(-1)
			k.owner.count--
		}
		delete(n.maps, k)
		delete(n.byPort, pkey(m.natAddr, k.proto, m.natPort))
		n.link.Release(m.natAddr, k.proto, m.natPort)
	}
	for k, f := range n.frags {
		if f.e.dead {
			delete(n.frags, k)
		}
	}
	for k, o := range n.owners {
		if o.count == 0 && o.sess == nil {
			delete(n.owners, k)
		}
	}
	n.addr[fam(v6)] = addr
	return ends
}

func fam(v6 bool) int {
	if v6 {
		return 1
	}
	return 0
}

// endLocked marks e dead and returns its end callback (the caller removes it
// from its mapping).
func (n *NAT) endLocked(e *entry) []func() {
	if e.dead {
		return nil
	}
	e.dead = true
	if e.end == nil {
		return nil
	}
	f, up, down := e.end, e.up, e.down
	return []func(){func() { f(up, down) }}
}

// removeLocked removes e (and its mapping once empty).
func (n *NAT) removeLocked(e *entry) []func() {
	ends := n.endLocked(e)
	m := e.m
	delete(m.entries, e.r)
	n.setEntriesLocked(-1)
	m.key.owner.count--
	if len(m.entries) == 0 {
		delete(n.maps, m.key)
		delete(n.byPort, pkey(m.natAddr, m.key.proto, m.natPort))
		n.link.Release(m.natAddr, m.key.proto, m.natPort)
	}
	o := m.key.owner
	if o.count == 0 && o.sess == nil {
		delete(n.owners, o.key)
	}
	return ends
}

func (n *NAT) sweeper() {
	t := time.NewTicker(SweepEvery)
	defer t.Stop()
	for {
		select {
		case <-n.stop:
			return
		case <-t.C:
		}
		now := time.Now().UnixNano()
		var ends []func()
		n.mu.Lock()
		for _, m := range n.maps {
			for _, e := range m.entries {
				if now-e.last > int64(e.timeout()) {
					ends = append(ends, n.removeLocked(e)...)
				}
			}
		}
		for k, f := range n.frags {
			if now > f.until || f.e.dead {
				delete(n.frags, k)
			}
		}
		n.mu.Unlock()
		runEnds(ends)
	}
}

// allocLocked picks the external port of a new mapping: the internal one
// when free, else one of the same class (below 512, below 1024, other).
func (n *NAT) allocLocked(addr netip.Addr, proto uint8, want uint16) (uint16, bool) {
	icmp := proto == protoICMP || proto == protoICMP6
	try := func(p uint16) bool {
		if _, used := n.byPort[pkey(addr, proto, p)]; used {
			return false
		}
		return n.link.Reserve(addr, proto, p)
	}
	if (want != 0 || icmp) && try(want) {
		return want, true
	}
	lo, hi := 1024, 65535
	switch {
	case icmp:
		lo, hi = 1, 65535
	case want < 512:
		lo, hi = 1, 511
	case want < 1024:
		lo, hi = 600, 1023
	}
	span := hi - lo + 1
	for range 64 {
		if p := uint16(lo + rand.IntN(span)); try(p) {
			return p, true
		}
	}
	start := rand.IntN(span)
	for i := range span {
		if p := uint16(lo + (start+i)%span); try(p) {
			return p, true
		}
	}
	return 0, false
}

// icmpTokenLocked: one ICMP error this NAT generates may go out now (100/s).
func (n *NAT) icmpTokenLocked() bool {
	now := time.Now().UnixNano()
	n.tokens += float64(now-n.tokAt) / 1e7
	n.tokAt = now
	if n.tokens > 100 {
		n.tokens = 100
	}
	if n.tokens < 1 {
		return false
	}
	n.tokens--
	return true
}

func (n *NAT) drop() { n.dropped.Add(1) }
