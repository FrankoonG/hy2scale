package msess

import (
	"crypto/rand"
	"encoding/binary"
	"hash/fnv"
	"sync"
	"sync/atomic"
	"time"
)

// A gate bounds the data every session of this node has in flight on one
// path (adaptive aggregate: the interactive path). Without it, each
// session's own allowance adds up in the path's send queue: a page load's
// connections fill a narrow path's queue and every PING on it — every
// light session — waits behind them. With it, the data waits in each
// session's own buffer and the path's queue stays within its budget.
//
// Both ends keep one: the ingress for its sends, the exit (keyed by the
// token the ingress sends in fSched) for the downloads.
type gate struct {
	limit    atomic.Int64
	inflight atomic.Int64
	mu       sync.Mutex
	waiters  map[*sync.Cond]struct{}
	refs     int // subflows using it (exit side)
}

func newGate() *gate { return &gate{waiters: map[*sync.Cond]struct{}{}} }

// open: may a subflow put more data in flight now? When not, c is woken
// once the gate frees room.
func (g *gate) open(c *sync.Cond) bool {
	if g.inflight.Load() < g.limit.Load() {
		return true
	}
	g.mu.Lock()
	g.waiters[c] = struct{}{}
	g.mu.Unlock()
	return g.inflight.Load() < g.limit.Load()
}

func (g *gate) add(n int64) {
	if g.inflight.Add(n) < 0 {
		g.inflight.Store(0)
	}
	if n < 0 {
		var ws map[*sync.Cond]struct{}
		g.mu.Lock()
		if len(g.waiters) > 0 { // (an empty one stays g's: others write to it)
			ws, g.waiters = g.waiters, map[*sync.Cond]struct{}{}
		}
		g.mu.Unlock()
		for c := range ws {
			c.Broadcast()
		}
	}
}

// ---------------------------------------------------------------- ingress

var gateSalt = func() [8]byte {
	var b [8]byte
	rand.Read(b[:])
	return b
}()

// gateToken: the path's gate id as the exit knows it (this process only).
func gateToken(path string) uint64 {
	h := fnv.New64a()
	h.Write(gateSalt[:])
	h.Write([]byte(path))
	t := h.Sum64()
	if t == 0 {
		t = 1
	}
	return t
}

// gateFor: the ingress's gate of a path (prober lock not held); inter: it
// guards an interactive path (its RTT under this node's traffic is this
// node's doing).
func (pr *Prober) gateFor(path string, inter bool) *gate {
	pr.mu.Lock()
	defer pr.mu.Unlock()
	if pr.gates == nil {
		pr.gates = map[string]*gate{}
	}
	g := pr.gates[path]
	if g == nil {
		g = newGate()
		pr.gates[path] = g
	}
	if st := pr.paths[path]; st != nil && inter {
		st.gatedUntil = time.Now().Add(2 * time.Second)
	}
	return g
}

// ---------------------------------------------------------------- exit

type gateTable struct {
	mu sync.Mutex
	m  map[uint64]*gate
}

func (t *gateTable) acquire(token uint64) *gate {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.m == nil {
		t.m = map[uint64]*gate{}
	}
	g := t.m[token]
	if g == nil {
		g = newGate()
		t.m[token] = g
	}
	g.refs++
	return g
}

func (t *gateTable) release(token uint64, g *gate) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if g.refs--; g.refs <= 0 && t.m[token] == g {
		delete(t.m, token)
	}
}

// ---------------------------------------------------------------- subflow

// setGateLocked moves sf's in-flight accounting to g (nil = none).
func (sf *subflow) setGateLocked(g *gate, token uint64) {
	if sf.gate == g {
		return
	}
	if sf.gate != nil {
		sf.gate.add(-sf.gateHeld)
		if sf.s.gates != nil {
			sf.s.gates.release(sf.gateToken, sf.gate)
		}
	}
	sf.gate, sf.gateHeld, sf.gateToken = g, 0, token
	sf.s.cond.Broadcast()
}

// gateSentLocked counts n bytes of DATA written on sf.
func (sf *subflow) gateSentLocked(n int) {
	if sf.gate != nil {
		sf.gate.add(int64(n))
		sf.gateHeld += int64(n)
	}
}

// gateDoneLocked releases n bytes proven delivered (or given up).
func (sf *subflow) gateDoneLocked(n int64) {
	if sf.gate == nil || n <= 0 {
		return
	}
	n = min(n, sf.gateHeld)
	sf.gateHeld -= n
	sf.gate.add(-n)
}

// schedGate is the optional tail of fSched: token(8) limit(4).
func schedGate(p []byte) (token uint64, limit int64, ok bool) {
	if len(p) < 17 {
		return 0, 0, false
	}
	return binary.BigEndian.Uint64(p[5:13]), int64(binary.BigEndian.Uint32(p[13:17])), true
}
