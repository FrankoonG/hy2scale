package punch

import (
	"sync"
	"time"
)

// Gate bounds the punch requests a target serves: each request opens
// sockets and sends check packets for its window, so how many run at once
// (in all, per source of the signalling stream, per requester), how often
// a requester may ask, and how many birthday attempts (hundreds of sockets,
// random-port sprays) run at once are limited. Zero fields take the
// defaults. Safe for concurrent use; the zero value is usable.
type Gate struct {
	Active    int           // requests punching at once (default 16)
	PerSource int           // ... from one source address (default 8)
	PerKey    int           // ... by one requester (default 4)
	Every     time.Duration // a requester's rate: one request per Every (default 5 s)
	Burst     int           // ... after a burst of this many (default 6)
	Birthday  int           // birthday attempts at once (default 2)

	mu       sync.Mutex
	active   int
	birthday int
	sources  map[string]int
	keys     map[string]*gateKey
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

// Admit takes a slot for a request of requester key arriving from source
// (the signalling stream's address; "" = unknown): release gives it back.
// ok = false: over a limit.
func (g *Gate) Admit(source, key string) (release func(), ok bool) {
	active, perSource, perKey, every, burst, _ := g.limits()
	now := time.Now()
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.keys == nil {
		g.keys = make(map[string]*gateKey)
		g.sources = make(map[string]int)
	}
	if g.active >= active || g.sources[source] >= perSource {
		return nil, false
	}
	k := g.keys[key]
	if k == nil {
		if len(g.keys) >= gateMaxKeys {
			for name, other := range g.keys {
				if other.active == 0 && now.Sub(other.at) > time.Duration(burst)*every {
					delete(g.keys, name)
				}
			}
			if len(g.keys) >= gateMaxKeys {
				return nil, false
			}
		}
		k = &gateKey{tokens: float64(burst), at: now}
		g.keys[key] = k
	}
	k.tokens = min(float64(burst), k.tokens+now.Sub(k.at).Seconds()/every.Seconds())
	k.at = now
	if k.active >= perKey || k.tokens < 1 {
		return nil, false
	}
	k.tokens--
	k.active++
	g.active++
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

// AdmitBirthday takes a slot for a birthday attempt.
func (g *Gate) AdmitBirthday() (release func(), ok bool) {
	_, _, _, _, _, birthday := g.limits()
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.birthday >= birthday {
		return nil, false
	}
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
