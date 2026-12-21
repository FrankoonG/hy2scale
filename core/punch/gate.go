package punch

import (
	"net/netip"
	"sync"
	"time"
)

// Gate bounds the punch requests a target serves: each request gathers
// (reflector logins, a router port mapping), opens sockets and sends check
// packets for its window, so how many run at once (in all, per source of
// the signalling stream, per requester), how often a requester may ask and
// all requesters together, and how many birthday attempts (hundreds of
// sockets, random-port sprays) run at once are limited. Zero fields take
// the defaults. Safe for concurrent use; the zero value is usable.
//
// The requester key must be an authenticated identity: a name a request
// merely carries can be changed at every request.
type Gate struct {
	// Active: requesters punching at once, one slot each (default 16):
	// filling them takes Active identities. Beyond its first a requester
	// takes up to PerKey slots from a pool of Active/4 of its own, so the
	// gate serves at most Active + Active/4 requests at once.
	Active int
	// SourceEvery: one source address (a node, or a gateway with its users)
	// asks at most once per SourceEvery (default 1 s) after a burst of
	// Active/2 (at least PerSource): it never takes the node-wide rate alone
	SourceEvery time.Duration
	// PerSource: requests of requesters already punching from one source
	// address (default 8); requesters new to the gate may go on up to three
	// quarters of Active from one source (users behind one gateway).
	PerSource int
	PerKey    int           // requests by one requester at once (default 4)
	Every     time.Duration // a requester's rate: one request per Every (default 5 s)
	Burst     int           // ... after a burst of this many (default 6)
	Birthday  int           // birthday attempts at once (default 2)
	// TotalEvery: all requesters together: one request per TotalEvery
	// after a burst of twice Active (default 500 ms)
	TotalEvery time.Duration
	// BirthdayEvery: a requester's birthday attempts: one per BirthdayEvery
	// after a burst of 2 (default 1 min)
	BirthdayEvery time.Duration
	// BirthdayNodeEvery: the node's birthday attempts from all requesters:
	// one per BirthdayNodeEvery after a burst of 4 (default 20 s). Requester
	// keys a relaying peer names (its users) cannot multiply them. They go
	// out in turns: while another party (a group, else a requester) waits
	// for one, an attempt goes to whichever was served the longest ago, and
	// inside a group the same among its requesters (birthdayTurns).
	BirthdayNodeEvery time.Duration
	// BirthdayEntries: the NAT entries (conntrack, mappings) the node's
	// birthday attempts may make on its own router: one per sprayed port, one
	// per hard socket and peer; this many a minute, at most twice as many
	// at once (default 1500). A spray's unsent ports come back.
	BirthdayEntries int
	// BirthdayToEvery: attempts towards an address only a relay's stamp
	// vouches for (BirthdayAsk.To): one per BirthdayToEvery after a burst of
	// 2, per address (an IPv6 /64) and requester group (default 15 min);
	// per address in all, one per BirthdayToEvery/3 after a burst of 4
	BirthdayToEvery time.Duration
	// ReflectEvery, ReflectBurst: reflector requests (probe_token,
	// probe_result) of one requester: one per ReflectEvery after a burst of
	// ReflectBurst (default 250 ms, 32)
	ReflectEvery time.Duration
	ReflectBurst int

	bdKeys    map[string]*gateKey
	bdGroups  map[string]*gateKey
	bdNode    *gateKey
	bdEntries *gateKey
	bdTo      map[string]*gateKey // by addrScope+"\x00"+group
	bdToAll   map[string]*gateKey // by addrScope
	bdTurns   birthdayTurns
	reflKeys  map[string]*gateKey
	srcRate   map[string]*gateKey
	// groups (AdmitIn, AdmitReflectIn): their rates and first slots
	grpRate    map[string]*gateKey
	groupFirst map[string]int
	reflGroups map[string]*gateKey
	mu         sync.Mutex
	active     int
	first      int // slots of requesters' first requests
	extra      int // slots beyond a requester's first
	birthday   int
	sources    map[string]int
	keys       map[string]*gateKey
	total      float64
	totalAt    time.Time
}

type gateKey struct {
	active int
	tokens float64
	at     time.Time
}

const gateMaxKeys = 4096

func (g *Gate) limits() (active, perSource, perKey int, every time.Duration, burst, birthday int) {
	pick := func(v, def int) int {
		if v <= 0 {
			return def
		}
		return v
	}
	every = g.Every
	if every <= 0 {
		every = 5 * time.Second
	}
	return pick(g.Active, 16), pick(g.PerSource, 8), pick(g.PerKey, 4), every, pick(g.Burst, 6), pick(g.Birthday, 2)
}

// refill: tokens after the time since at, every one per every, at most burst.
func refill(tokens float64, at, now time.Time, every time.Duration, burst int) float64 {
	return min(float64(burst), tokens+now.Sub(at).Seconds()/every.Seconds())
}

// Admit takes a slot for a request of requester key arriving from source
// (the signalling stream's address; "" = unknown): release gives it back.
// ok = false: over a limit.
func (g *Gate) Admit(source, key string) (release func(), ok bool) {
	return g.AdmitIn(source, key, "")
}

// AdmitIn is Admit for a requester of group (the identities one party
// vouches for, e.g. the users a gateway stamps; "" = none): a group's
// requesters together hold at most Active/4 slots and ask at most as often
// as one source.
func (g *Gate) AdmitIn(source, key, group string) (release func(), ok bool) {
	active, perSource, perKey, every, burst, _ := g.limits()
	totalEvery := g.TotalEvery
	if totalEvery <= 0 {
		totalEvery = 500 * time.Millisecond
	}
	now := time.Now()
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.keys == nil {
		g.keys = make(map[string]*gateKey)
		g.sources = make(map[string]int)
	}
	if g.totalAt.IsZero() {
		g.total = float64(2 * active)
	} else {
		g.total = refill(g.total, g.totalAt, now, totalEvery, 2*active)
	}
	g.totalAt = now
	if g.total < 1 {
		return nil, false
	}
	k := g.keys[key]
	if k != nil {
		k.tokens = refill(k.tokens, k.at, now, every, burst)
		k.at = now
	}
	if k != nil && k.tokens < 1 {
		return nil, false
	}
	extra := k != nil && k.active > 0
	switch {
	case extra && (k.active >= perKey || g.extra >= max(active/4, 1) || g.sources[source] >= perSource):
		return nil, false
	case !extra && (g.first >= active || g.sources[source] >= max(perSource, active*3/4)):
		return nil, false
	case !extra && group != "" && g.groupFirst[group] >= max(active/4, 1):
		return nil, false
	}
	srcEvery, srcBurst := g.SourceEvery, max(active/2, perSource)
	if srcEvery <= 0 {
		srcEvery = time.Second
	}
	if g.srcRate == nil {
		g.srcRate = make(map[string]*gateKey)
		g.grpRate = make(map[string]*gateKey)
		g.groupFirst = make(map[string]int)
	}
	sr := bucket(g.srcRate, source, now, srcEvery, srcBurst)
	if sr == nil || sr.tokens < 1 {
		return nil, false
	}
	var gr *gateKey
	if group != "" {
		if gr = bucket(g.grpRate, group, now, srcEvery, srcBurst); gr == nil || gr.tokens < 1 {
			return nil, false
		}
	}
	if k == nil {
		if len(g.keys) >= gateMaxKeys && !g.evictLocked(now, every, burst) {
			return nil, false
		}
		k = &gateKey{tokens: float64(burst), at: now}
		g.keys[key] = k
	}
	sr.tokens--
	if gr != nil {
		gr.tokens--
	}
	k.tokens--
	k.active++
	g.active++
	if extra {
		g.extra++
	} else {
		g.first++
		if group != "" {
			g.groupFirst[group]++
		}
	}
	g.total--
	g.sources[source]++
	var once sync.Once
	return func() {
		once.Do(func() {
			g.mu.Lock()
			defer g.mu.Unlock()
			if k.active--; k.active > 0 {
				g.extra--
			} else {
				g.first--
				if group != "" {
					if g.groupFirst[group]--; g.groupFirst[group] <= 0 {
						delete(g.groupFirst, group)
					}
				}
			}
			g.active--
			if g.sources[source]--; g.sources[source] <= 0 {
				delete(g.sources, source)
			}
		})
	}, true
}

// bucket: m's entry name, refilled (one per every, at most burst), made
// when missing (nil: the table is full).
func bucket(m map[string]*gateKey, name string, now time.Time, every time.Duration, burst int) *gateKey {
	b := m[name]
	if b == nil {
		if len(m) >= gateMaxKeys && !evictIdle(m, now, every, burst) {
			return nil
		}
		b = &gateKey{tokens: float64(burst), at: now}
		m[name] = b
	}
	b.tokens = refill(b.tokens, b.at, now, every, burst)
	b.at = now
	return b
}

// evictIdle makes room in a full rate table: entries back to a full burst
// go, else the one idle the longest.
func evictIdle(m map[string]*gateKey, now time.Time, every time.Duration, burst int) bool {
	var oldest string
	var oldestAt time.Time
	for name, k := range m {
		if refill(k.tokens, k.at, now, every, burst) >= float64(burst) {
			delete(m, name)
			continue
		}
		if oldest == "" || k.at.Before(oldestAt) {
			oldest, oldestAt = name, k.at
		}
	}
	if len(m) >= gateMaxKeys && oldest != "" {
		delete(m, oldest)
	}
	return len(m) < gateMaxKeys
}

// evictLocked makes room in a full key table: requesters whose rate is
// back to a full burst (as good as unknown) go; if none, the one idle the
// longest. Only requesters with a request running stay (at most Active):
// a flood of new keys never locks out the others.
func (g *Gate) evictLocked(now time.Time, every time.Duration, burst int) bool {
	var oldest string
	var oldestAt time.Time
	for name, k := range g.keys {
		if k.active > 0 {
			continue
		}
		if refill(k.tokens, k.at, now, every, burst) >= float64(burst) {
			delete(g.keys, name)
			continue
		}
		if oldest == "" || k.at.Before(oldestAt) {
			oldest, oldestAt = name, k.at
		}
	}
	if len(g.keys) >= gateMaxKeys && oldest != "" {
		delete(g.keys, oldest)
	}
	return len(g.keys) < gateMaxKeys
}

// AdmitReflect reports whether a reflector request of requester key may be
// served (its rate).
func (g *Gate) AdmitReflect(key string) bool { return g.AdmitReflectIn(key, "") }

// AdmitReflectIn is AdmitReflect for a requester of group ("" = none): the
// group's requesters together get four times one requester's rate.
func (g *Gate) AdmitReflectIn(key, group string) bool {
	every, burst := g.ReflectEvery, g.ReflectBurst
	if every <= 0 {
		every = 250 * time.Millisecond
	}
	if burst <= 0 {
		burst = 32
	}
	now := time.Now()
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.reflKeys == nil {
		g.reflKeys = make(map[string]*gateKey)
		g.reflGroups = make(map[string]*gateKey)
	}
	k := bucket(g.reflKeys, key, now, every, burst)
	if k == nil || k.tokens < 1 {
		return false
	}
	var gr *gateKey
	if group != "" {
		if gr = bucket(g.reflGroups, group, now, every/4, 4*burst); gr == nil || gr.tokens < 1 {
			return false
		}
		gr.tokens--
	}
	k.tokens--
	return true
}

// AdmitBirthday takes a slot for a birthday attempt of requester key (as
// given to Admit): Birthday at once in all, and per requester one per
// BirthdayEvery after a burst of 2, and the node's at most one per
// BirthdayNodeEvery after a burst of 4.
func (g *Gate) AdmitBirthday(key string) (release func(), ok bool) {
	return g.AdmitBirthdayIn(key, "")
}

// AdmitBirthdayIn is AdmitBirthday for a requester of group ("" = none):
// the group's requesters together get one requester's rate, so a gateway
// naming many users neither gets more nor holds the node's rate.
func (g *Gate) AdmitBirthdayIn(key, group string) (release func(), ok bool) {
	rel, ok := g.AdmitBirthdayAsk(BirthdayAsk{Key: key, Group: group})
	if !ok {
		return nil, false
	}
	return func() { rel(BirthdayDone{Used: -1}) }, true
}

// BirthdayAsk is a birthday attempt asked of the gate.
type BirthdayAsk struct {
	Key, Group string // the requester and its group (as for AdmitIn)
	// Entries: the NAT entries the attempt may make on this side's router
	// (Gate.BirthdayEntries): the ports it sprays, or its hard sockets times
	// the peers each sends to
	Entries int
	// To: the address the attempt's packets go to when only a relay's stamp
	// vouches for it (Gate.BirthdayToEvery; invalid: none, or the
	// requester's own stream's)
	To netip.Addr
}

// BirthdayDone is how a birthday attempt ended.
type BirthdayDone struct {
	Used int // the NAT entries it made (< 0: all it asked for)
	// Reached: the attempt's other side answered from BirthdayAsk.To (it is
	// the requester's, not a third party's): the address's attempt comes back
	Reached bool
}

// AdmitBirthdayAsk takes a slot for a birthday attempt: AdmitBirthdayIn's
// limits, in turns (Gate.BirthdayNodeEvery), the node's NAT entries and a
// stamped address's rate. release gives the slot back, the entries the
// attempt did not make and, when it reached the address, the address's
// attempt.
func (g *Gate) AdmitBirthdayAsk(a BirthdayAsk) (release func(BirthdayDone), ok bool) {
	_, _, _, _, _, birthday := g.limits()
	every := g.BirthdayEvery
	if every <= 0 {
		every = time.Minute
	}
	const burst = 2
	now := time.Now()
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.bdKeys == nil {
		g.bdKeys = make(map[string]*gateKey)
	}
	k := g.bdKeys[a.Key]
	if k == nil {
		if len(g.bdKeys) >= gateMaxKeys {
			for name, other := range g.bdKeys {
				if refill(other.tokens, other.at, now, every, burst) >= burst {
					delete(g.bdKeys, name)
				}
			}
			if len(g.bdKeys) >= gateMaxKeys {
				return nil, false
			}
		}
		k = &gateKey{tokens: burst, at: now}
		g.bdKeys[a.Key] = k
	}
	k.tokens = refill(k.tokens, k.at, now, every, burst)
	k.at = now
	if k.tokens < 1 {
		return nil, false
	}
	// a stamped address: its own rate (not a turn of the node's: refused,
	// the requester waits for nothing), counted per group (the peer that
	// delivers) and in all. A group that stamps an address not its
	// requester's spends its own share; the total refills faster than one
	// group's share, so what one peer burns leaves the address's owner,
	// through another peer, attempts of its own.
	toEvery := g.BirthdayToEvery
	if toEvery <= 0 {
		toEvery = 15 * time.Minute
	}
	party := a.Group
	if party == "" {
		party = a.Key
	}
	var to, toAll *gateKey
	if a.To.IsValid() {
		if g.bdTo == nil {
			g.bdTo = make(map[string]*gateKey)
		}
		scope := addrScope(a.To)
		if to = bucket(g.bdTo, scope+"\x00"+a.Group, now, toEvery, 2); to == nil || to.tokens < 1 {
			return nil, false
		}
		if g.bdToAll == nil {
			g.bdToAll = make(map[string]*gateKey)
		}
		if toAll = bucket(g.bdToAll, scope, now, toEvery/3, 4); toAll == nil || toAll.tokens < 1 {
			return nil, false
		}
	}
	wait := 2 * every // a refused party or requester asks again within this, or waits no longer
	ts := &g.bdTurns
	if ts.parties.get("", party, now, wait) == nil {
		return nil, false
	}
	var gr *gateKey
	var mt *bdTurn
	member := a.Group + "\x00" + a.Key
	if a.Group != "" {
		if g.bdGroups == nil {
			g.bdGroups = make(map[string]*gateKey)
		}
		if gr = bucket(g.bdGroups, a.Group, now, every, burst); gr == nil {
			return nil, false
		}
		if mt = ts.members.get(a.Group, member, now, wait); mt == nil {
			return nil, false
		}
		// the group's turn, then whose inside it
		if gr.tokens < 1 || !ts.members.first(a.Group, member, now, wait) {
			ts.members.wait(a.Group, member, now)
			return nil, false
		}
	}
	nodeEvery := g.BirthdayNodeEvery
	if nodeEvery <= 0 {
		nodeEvery = 20 * time.Second
	}
	const nodeBurst = 4
	if g.bdNode == nil {
		g.bdNode = &gateKey{tokens: nodeBurst, at: now}
	}
	g.bdNode.tokens = refill(g.bdNode.tokens, g.bdNode.at, now, nodeEvery, nodeBurst)
	g.bdNode.at = now
	perMin := g.BirthdayEntries
	if perMin <= 0 {
		perMin = 1500
	}
	entryEvery := time.Minute / time.Duration(perMin)
	if g.bdEntries == nil {
		g.bdEntries = &gateKey{tokens: float64(2 * perMin), at: now}
	}
	g.bdEntries.tokens = refill(g.bdEntries.tokens, g.bdEntries.at, now, entryEvery, 2*perMin)
	g.bdEntries.at = now
	cost := min(max(a.Entries, 0), 2*perMin)
	if g.birthday >= birthday || g.bdNode.tokens < 1 || g.bdEntries.tokens < float64(cost) ||
		!ts.parties.first("", party, now, wait) {
		ts.parties.wait("", party, now)
		if mt != nil {
			ts.members.wait(a.Group, member, now)
		}
		return nil, false
	}
	g.bdNode.tokens--
	g.bdEntries.tokens -= float64(cost)
	if gr != nil {
		gr.tokens--
	}
	if to != nil {
		to.tokens--
		toAll.tokens--
	}
	k.tokens--
	g.birthday++
	ts.parties.serve("", party, now)
	if mt != nil {
		ts.members.serve(a.Group, member, now)
	}
	var once sync.Once
	return func(done BirthdayDone) {
		once.Do(func() {
			g.mu.Lock()
			defer g.mu.Unlock()
			g.birthday--
			now := time.Now()
			if used := done.Used; used >= 0 && used < cost {
				e := g.bdEntries
				e.tokens = min(refill(e.tokens, e.at, now, entryEvery, 2*perMin)+float64(cost-used), float64(2*perMin))
				e.at = now
			}
			if to != nil && done.Reached {
				to.tokens = min(refill(to.tokens, to.at, now, toEvery, 2)+1, 2)
				to.at = now
				toAll.tokens = min(refill(toAll.tokens, toAll.at, now, toEvery/3, 4)+1, 4)
				toAll.at = now
			}
		})
	}, true
}

// addrScope: the rate scope of an address: itself, an IPv6 address's /64.
func addrScope(a netip.Addr) string {
	a = a.Unmap().WithZone("")
	if a.Is6() {
		p, _ := a.Prefix(64)
		return p.String()
	}
	return a.String()
}

// birthdayTurns orders the node's birthday attempts among those asking for
// them: parties (a group, else a requester) and, inside a group, its
// requesters. One refused for want of an attempt (the node's, or its
// group's) waits for the next one: while it waits (it asks again within
// the wait), an attempt goes to another only if that one was served before
// it (never served: first seen). So the attempts go round those asking,
// however fast any of them polls; new names a party makes up queue behind
// those already waiting.
type birthdayTurns struct {
	parties turnTable // scope ""
	members turnTable // by group (scope), name group + "\x00" + requester
}

type bdTurn struct {
	served, seen time.Time // last served (zero: never), first asked
	waiting      time.Time // last refused for want of a turn (zero: never)
	scope        string
}

func (t *bdTurn) rank() time.Time {
	if !t.served.IsZero() {
		return t.served
	}
	return t.seen
}

func (t *bdTurn) waits(now time.Time, wait time.Duration) bool {
	return !t.waiting.IsZero() && now.Sub(t.waiting) <= wait
}

// turnTable: turns by name, the waiting ones by scope.
type turnTable struct {
	turns   map[string]*bdTurn
	waiting map[string]map[string]struct{}
}

// get: name's turn, made when missing (nil: the table is full of waiting
// ones). A full table drops turns idle for long (as good as unknown: their
// next ask ranks them last), else the one served longest ago.
func (tt *turnTable) get(scope, name string, now time.Time, wait time.Duration) *bdTurn {
	if t := tt.turns[name]; t != nil {
		return t
	}
	if tt.turns == nil {
		tt.turns = make(map[string]*bdTurn)
		tt.waiting = make(map[string]map[string]struct{})
	}
	if len(tt.turns) >= gateMaxKeys {
		var oldest string
		var oldestAt time.Time
		for n, t := range tt.turns {
			switch {
			case t.waits(now, wait):
			case now.Sub(t.rank()) > 10*wait:
				tt.drop(n, t)
			case oldest == "" || t.rank().Before(oldestAt):
				oldest, oldestAt = n, t.rank()
			}
		}
		if len(tt.turns) >= gateMaxKeys && oldest != "" {
			tt.drop(oldest, tt.turns[oldest])
		}
		if len(tt.turns) >= gateMaxKeys {
			return nil
		}
	}
	t := &bdTurn{seen: now, scope: scope}
	tt.turns[name] = t
	return t
}

func (tt *turnTable) drop(name string, t *bdTurn) {
	delete(tt.turns, name)
	if w := tt.waiting[t.scope]; w != nil {
		if delete(w, name); len(w) == 0 {
			delete(tt.waiting, t.scope)
		}
	}
}

// first: whether name may take a turn of scope now: no other one of the
// scope waits that was served before it.
func (tt *turnTable) first(scope, name string, now time.Time, wait time.Duration) bool {
	me := tt.turns[name]
	if me == nil {
		return false
	}
	w := tt.waiting[scope]
	ok := true
	for n := range w {
		t := tt.turns[n]
		if t == nil || !t.waits(now, wait) {
			delete(w, n)
			continue
		}
		if n != name && t.rank().Before(me.rank()) {
			ok = false
		}
	}
	if len(w) == 0 {
		delete(tt.waiting, scope)
	}
	return ok
}

func (tt *turnTable) wait(scope, name string, now time.Time) {
	t := tt.turns[name]
	if t == nil {
		return
	}
	t.waiting = now
	w := tt.waiting[scope]
	if w == nil {
		w = make(map[string]struct{})
		tt.waiting[scope] = w
	}
	w[name] = struct{}{}
}

func (tt *turnTable) serve(scope, name string, now time.Time) {
	t := tt.turns[name]
	if t == nil {
		return
	}
	t.served, t.waiting = now, time.Time{}
	if w := tt.waiting[scope]; w != nil {
		if delete(w, name); len(w) == 0 {
			delete(tt.waiting, scope)
		}
	}
}
