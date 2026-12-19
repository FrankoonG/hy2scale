package punch

import (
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
	// keys a relaying peer names (its users) cannot multiply them.
	BirthdayNodeEvery time.Duration
	// ReflectEvery, ReflectBurst: reflector requests (probe_token,
	// probe_result) of one requester: one per ReflectEvery after a burst of
	// ReflectBurst (default 250 ms, 32)
	ReflectEvery time.Duration
	ReflectBurst int

	bdKeys   map[string]*gateKey
	bdGroups map[string]*gateKey
	bdNode   *gateKey
	reflKeys map[string]*gateKey
	srcRate  map[string]*gateKey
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
	_, _, _, _, _, birthday := g.limits()
	every := g.BirthdayEvery
	if every <= 0 {
		every = time.Minute
	}
	const burst = 2
	now := time.Now()
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.birthday >= birthday {
		return nil, false
	}
	if g.bdKeys == nil {
		g.bdKeys = make(map[string]*gateKey)
	}
	k := g.bdKeys[key]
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
		g.bdKeys[key] = k
	}
	k.tokens = refill(k.tokens, k.at, now, every, burst)
	k.at = now
	if k.tokens < 1 {
		return nil, false
	}
	var gr *gateKey
	if group != "" {
		if g.bdGroups == nil {
			g.bdGroups = make(map[string]*gateKey)
		}
		if gr = bucket(g.bdGroups, group, now, every, burst); gr == nil || gr.tokens < 1 {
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
	if g.bdNode.tokens < 1 {
		return nil, false
	}
	g.bdNode.tokens--
	if gr != nil {
		gr.tokens--
	}
	k.tokens--
	g.birthday++
	var once sync.Once
	return func() {
		once.Do(func() {
			g.mu.Lock()
			g.birthday--
			g.mu.Unlock()
		})
	}, true
}
