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
	// Active: requests punching at once (default 16). A requester holding
	// none may take any free slot; one holding some takes another only
	// while more than half are free (and within PerKey and PerSource): a
	// few requesters never hold every slot, it takes as many identities.
	Active int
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
	// ReflectEvery, ReflectBurst: reflector requests (probe_token,
	// probe_result) of one requester: one per ReflectEvery after a burst of
	// ReflectBurst (default 250 ms, 32)
	ReflectEvery time.Duration
	ReflectBurst int

	bdKeys   map[string]*gateKey
	reflKeys map[string]*gateKey
	mu       sync.Mutex
	active   int
	birthday int
	sources  map[string]int
	keys     map[string]*gateKey
	total    float64
	totalAt  time.Time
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
	if g.active >= active || g.total < 1 {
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
	if k != nil && k.active > 0 {
		if k.active >= perKey || active-g.active <= active/2 || g.sources[source] >= perSource {
			return nil, false
		}
	} else if g.sources[source] >= max(perSource, active*3/4) {
		return nil, false
	}
	if k == nil {
		if len(g.keys) >= gateMaxKeys && !g.evictLocked(now, every, burst) {
			return nil, false
		}
		k = &gateKey{tokens: float64(burst), at: now}
		g.keys[key] = k
	}
	k.tokens--
	k.active++
	g.active++
	g.total--
	g.sources[source]++
	var once sync.Once
	return func() {
		once.Do(func() {
			g.mu.Lock()
			defer g.mu.Unlock()
			k.active--
			g.active--
			if g.sources[source]--; g.sources[source] <= 0 {
				delete(g.sources, source)
			}
		})
	}, true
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

// AdmitReflect reports whether a reflector request from source may be
// served (its rate).
func (g *Gate) AdmitReflect(source string) bool {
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
	}
	k := g.reflKeys[source]
	if k == nil {
		if len(g.reflKeys) >= gateMaxKeys {
			for name, other := range g.reflKeys {
				if refill(other.tokens, other.at, now, every, burst) >= float64(burst) {
					delete(g.reflKeys, name)
				}
			}
			if len(g.reflKeys) >= gateMaxKeys {
				return false
			}
		}
		k = &gateKey{tokens: float64(burst), at: now}
		g.reflKeys[source] = k
	}
	k.tokens = refill(k.tokens, k.at, now, every, burst)
	k.at = now
	if k.tokens < 1 {
		return false
	}
	k.tokens--
	return true
}

// AdmitBirthday takes a slot for a birthday attempt of requester key (as
// given to Admit): Birthday at once in all, and per requester one per
// BirthdayEvery after a burst of 2.
func (g *Gate) AdmitBirthday(key string) (release func(), ok bool) {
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
