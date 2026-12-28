package exit

import (
	"cmp"
	"context"
	"fmt"
	"log"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	relay "github.com/FrankoonG/hy2scale/core/node"
)

// adaptiveDialer implements Happy Eyeballs-style multi-path dialing.
// When exit_via ends with "*" (e.g., "C*"), it finds all available paths
// to the target node and races them, picking the fastest successful connection.

// pathScore tracks quality metrics using exponential moving average.
// Recent results have much higher weight than old ones.
type pathScore struct {
	mu       sync.Mutex
	path     string
	emaRTT   float64 // EMA of successful dial RTT in ms (lower = better)
	emaOK    float64 // EMA of success rate (0.0-1.0, higher = better)
	samples  int     // total samples seen
	lastOK   int64   // unix ms of last success
	lastFail int64   // unix ms of last failure
}

const emaAlpha = 0.4 // Higher = more weight on recent samples (0.4 = last ~3 samples dominate)

func (ps *pathScore) recordSuccess(rtt time.Duration) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	ms := float64(rtt.Milliseconds())
	if ps.samples == 0 {
		ps.emaRTT = ms
		ps.emaOK = 1.0
	} else {
		ps.emaRTT = emaAlpha*ms + (1-emaAlpha)*ps.emaRTT
		ps.emaOK = emaAlpha*1.0 + (1-emaAlpha)*ps.emaOK
	}
	ps.samples++
	ps.lastOK = time.Now().UnixMilli()
}

func (ps *pathScore) recordFailure() {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	if ps.samples == 0 {
		ps.emaOK = 0.0
		ps.emaRTT = 99999
	} else {
		ps.emaOK = emaAlpha*0.0 + (1-emaAlpha)*ps.emaOK
		ps.emaRTT = emaAlpha*99999 + (1-emaAlpha)*ps.emaRTT
	}
	ps.samples++
	ps.lastFail = time.Now().UnixMilli()
}

// score returns a composite quality score (higher = better).
// Considers: success rate (70%) + RTT (30%).
func (ps *pathScore) score() float64 {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	if ps.samples == 0 {
		return 50 // unknown = neutral
	}
	// Success rate component (0-70)
	okScore := ps.emaOK * 70
	// RTT component (0-30): 0ms=30, 500ms=15, 2000ms+=0
	rttScore := 30.0
	if ps.emaRTT > 0 {
		rttScore = 30.0 * (1.0 - min(ps.emaRTT/2000.0, 1.0))
	}
	return okScore + rttScore
}

func (ps *pathScore) isHealthy() bool {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	return ps.emaOK > 0.3 // consider healthy if >30% success rate
}

var adaptiveScores sync.Map // "target:path" → *pathScore

func getPathScore(target, path string) *pathScore {
	key := target + ":" + path
	v, _ := adaptiveScores.LoadOrStore(key, &pathScore{path: path})
	return v.(*pathScore)
}

// dialAdaptive finds all paths to the target node and races them.
func (e *Engine) dialAdaptive(ctx context.Context, target, addr string) (net.Conn, error) {
	paths := e.findPathsTo(target)
	if len(paths) == 0 {
		return nil, fmt.Errorf("adaptive: no paths to %s", target)
	}

	debugLog("[adaptive] %s: %d paths: %v", target, len(paths), paths)

	// Sort paths by score (best first)
	sortPathsByScore(target, paths)

	// Dynamic stagger: if best path has much higher score, others wait longer
	bestScore := getPathScore(target, paths[0]).score()

	type result struct {
		conn net.Conn
		path string
		dur  time.Duration
		err  error
	}

	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	results := make(chan result, len(paths))
	var won int32

	for i, path := range paths {
		// Stagger: best path starts immediately
		// Others get stagger based on score gap
		var stagger time.Duration
		if i > 0 {
			ps := getPathScore(target, path)
			gap := bestScore - ps.score()
			if gap < 5 {
				stagger = 100 * time.Millisecond // scores very close: race almost together
			} else if gap < 20 {
				stagger = 200 * time.Millisecond
			} else {
				stagger = 400 * time.Millisecond // big gap: give best path more time
			}
			stagger *= time.Duration(i) // multiply by position
		}

		go func(p string, delay time.Duration) {
			if delay > 0 {
				select {
				case <-time.After(delay):
				case <-ctx.Done():
					return
				}
			}

			start := time.Now()
			conn, err := e.dialPath(ctx, p, addr)
			dur := time.Since(start)

			ps := getPathScore(target, p)
			if err != nil {
				ps.recordFailure()
				if atomic.LoadInt32(&won) == 0 {
					debugLog("[adaptive] %s path %s failed (%v): %v", target, p, dur, err)
				}
				results <- result{nil, p, dur, err}
			} else {
				ps.recordSuccess(dur)
				atomic.StoreInt32(&won, 1)
				results <- result{conn, p, dur, nil}
			}
		}(path, stagger)
	}

	// Collect results: return first success
	var firstConn net.Conn
	var firstPath string
	var lastErr error
	pending := len(paths)

	for pending > 0 {
		select {
		case r := <-results:
			pending--
			if r.err != nil {
				lastErr = r.err
				continue
			}
			if firstConn == nil {
				firstConn = r.conn
				firstPath = r.path
				debugLog("[adaptive] %s → %s (%v, score=%.0f)", target, r.path, r.dur, getPathScore(target, r.path).score())
				cancel() // cancel remaining
			} else {
				r.conn.Close() // close duplicate
			}
		case <-ctx.Done():
			if firstConn != nil {
				return firstConn, nil
			}
			return nil, fmt.Errorf("adaptive: all paths to %s failed (last: %v)", target, lastErr)
		}
	}

	if firstConn != nil {
		_ = firstPath
		return firstConn, nil
	}
	return nil, fmt.Errorf("adaptive: all %d paths to %s failed", len(paths), target)
}

// dialPath dials through a specific path string.
func (e *Engine) dialPath(ctx context.Context, path, addr string) (net.Conn, error) {
	return e.dialPathIdx(ctx, path, addr, -1)
}

// dialPathIdx dials with a specific QUIC client index (for bond path pinning).
func (e *Engine) dialPathIdx(ctx context.Context, path, addr string, clientIdx int) (net.Conn, error) {
	parts := splitPath(path)
	if len(parts) == 0 {
		return e.dialLocal(ctx, "tcp", addr)
	}
	if len(parts) == 1 {
		return e.node.DialTCPIdx(ctx, parts[0], addr, clientIdx)
	}
	return e.node.DialVia(ctx, parts, addr)
}

// authorised: every qualified prefix of parts before the last segment (the
// exit itself) is nested-enabled here — iron rule 2: one nested=false hop
// makes the path unusable, as in the UI. A direct peer is always authorised.
func (e *Engine) authorised(parts []string) bool {
	for i := 1; i < len(parts); i++ {
		if !e.host.Nested(strings.Join(parts[:i], "/")) {
			return false
		}
	}
	return true
}

// pathCache keeps the paths found to each target.
type pathCache struct {
	find   sync.Mutex // one search at a time
	mu     sync.Mutex
	paths  map[string]foundPaths
	logged map[string]string // target → last logged path set
}

type foundPaths struct {
	at   time.Time
	list []string
}

// A list older than pathsFresh is searched again; one not older than
// pathsKept is still used meanwhile: a search asks every direct peer, and
// one that went silent would hold up each new connection for seconds.
const (
	pathsFresh = 5 * time.Second
	pathsKept  = time.Minute
)

// get returns the paths kept for target and whether they are fresh.
func (c *pathCache) get(target string) (list []string, fresh bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	f, ok := c.paths[target]
	if !ok || time.Since(f.at) >= pathsKept {
		return nil, false
	}
	return slices.Clone(f.list), time.Since(f.at) < pathsFresh // callers sort it
}

// put keeps what a search found (nothing: the next call searches again)
// and logs it when it is another set than before.
func (c *pathCache) put(target string, list []string) {
	set := slices.Clone(list)
	slices.SortFunc(set, func(a, b string) int {
		if n := cmp.Compare(strings.Count(a, "/"), strings.Count(b, "/")); n != 0 {
			return n
		}
		return strings.Compare(a, b)
	})
	set = slices.Compact(set)
	all := strings.Join(set, " ")
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.paths == nil {
		c.paths, c.logged = map[string]foundPaths{}, map[string]string{}
	}
	if len(list) == 0 {
		delete(c.paths, target)
	} else {
		c.paths[target] = foundPaths{time.Now(), slices.Clone(list)}
	}
	if prev, ok := c.logged[target]; ok && prev == all {
		return
	}
	c.logged[target] = all
	more := ""
	if len(set) > 5 {
		set, more = set[:5], " …"
	}
	log.Printf("[findPathsTo] %s: found %d paths: %s%s", target, strings.Count(all, " ")+min(len(all), 1), strings.Join(set, " "), more)
}

// findPathsTo discovers all available paths to a target node; one whose
// first node has several connections is listed once for each.
func (e *Engine) findPathsTo(target string) []string {
	paths, fresh := e.keptPaths(target)
	if len(paths) > 0 {
		if !fresh && e.found.find.TryLock() {
			go func() {
				defer e.found.find.Unlock()
				e.searchPaths(target)
			}()
		}
		return paths
	}
	e.found.find.Lock()
	defer e.found.find.Unlock()
	if paths, fresh := e.keptPaths(target); fresh && len(paths) > 0 {
		return paths // found while this call waited
	}
	return e.searchPaths(target)
}

// keptPaths: the kept paths to target that may still be used (the first
// node connected, every node before the last nested-enabled).
func (e *Engine) keptPaths(target string) ([]string, bool) {
	paths, fresh := e.found.get(target)
	return slices.DeleteFunc(paths, func(p string) bool {
		parts := splitPath(p)
		return !e.node.HasPeer(parts[0]) || !e.authorised(parts)
	}), fresh
}

// searchPaths looks for the paths to target (found.find held).
func (e *Engine) searchPaths(target string) []string {
	var paths []string
	peers := e.node.Peers()
	seen := make(map[string]bool) // avoid duplicate paths

	// Direct path — multiply by number of QUIC connections to target
	for _, p := range peers {
		if p.Name == target {
			k := e.node.PeerConnCount(target)
			if k < 1 {
				k = 1
			}
			for i := 0; i < k; i++ {
				paths = append(paths, target)
			}
			seen[target] = true
			break
		}
	}

	// Via intermediate peers (depth 1): check direct peers' sub-peers.
	// Rule 2: intermediate must have nested=true on our side.
	subs := make([][]relay.PeerInfo, len(peers))
	var asked sync.WaitGroup
	for i, p := range peers {
		if p.Name == target || p.Native || !e.authorised([]string{p.Name, target}) {
			continue
		}
		asked.Add(1)
		go func() {
			defer asked.Done()
			subs[i], _ = e.node.PeersOf(p.Name)
		}()
	}
	asked.Wait()
	for i, p := range peers {
		for _, sp := range subs[i] {
			if sp.Name == target {
				pathStr := p.Name + "/" + target
				if !seen[pathStr] {
					seen[pathStr] = true
					k := e.node.PeerConnCount(p.Name)
					if k < 1 {
						k = 1
					}
					for i := 0; i < k; i++ {
						paths = append(paths, pathStr)
					}
				}
			}
		}
	}

	// Via intermediate peers (depth 2+): BFS over cached peer lists.
	// Rule 2: every intermediate hop along the resulting path needs
	// nested=true on our side. Rule 1: the descent drops any sub-peer
	// whose name already appears on the current chain (no path-local
	// cycles). Seed the queue only with direct peers whose nested is
	// enabled — otherwise nothing beneath them can legitimately count.
	type bfsItem struct {
		chain []string // peer names from hub
	}
	bfsQueue := []bfsItem{}
	for _, p := range peers {
		if p.Name == target || p.Native {
			continue
		}
		if !e.host.Nested(p.Name) {
			continue
		}
		bfsQueue = append(bfsQueue, bfsItem{chain: []string{p.Name}})
	}
	for len(bfsQueue) > 0 {
		item := bfsQueue[0]
		bfsQueue = bfsQueue[1:]
		if len(item.chain) > 4 {
			continue
		}
		lastPeer := item.chain[len(item.chain)-1]
		subPeers, ok := e.node.PeersOfCached(lastPeer)
		if !ok {
			continue
		}
		for _, sp := range subPeers {
			if sp.Name == target {
				// Final admissibility: every ancestor prefix along the
				// full path must be nested-authorised on our side.
				fullPath := append([]string{}, item.chain...)
				fullPath = append(fullPath, target)
				if !e.authorised(fullPath) {
					continue
				}
				pathStr := strings.Join(fullPath, "/")
				if !seen[pathStr] {
					seen[pathStr] = true
					k := e.node.PeerConnCount(item.chain[0])
					if k < 1 {
						k = 1
					}
					for i := 0; i < k; i++ {
						paths = append(paths, pathStr)
					}
				}
			} else if !sp.Native && len(item.chain) < 4 {
				// Rule 1: sub-peer name must not appear anywhere on the
				// chain (including the current node) — nor match our
				// local node_id / display name (self identity). Rule 2:
				// to descend further, the new qualified prefix must
				// also be nested=true on our side — otherwise paths
				// below it are not authorised and we don't need the
				// BFS state.
				// node.Name() is now the same string as cfg.NodeID (the
				// schema merge unified them); the duplicate compare was
				// kept as a belt-and-braces guard pre-merge.
				cycle := sp.Name == e.host.SelfID()
				for _, c := range item.chain {
					if c == sp.Name {
						cycle = true
						break
					}
				}
				if cycle {
					continue
				}
				newChain := make([]string, len(item.chain)+1)
				copy(newChain, item.chain)
				newChain[len(item.chain)] = sp.Name
				if !e.authorised(append(append([]string{}, newChain...), "_sentinel")) {
					// authorised checks every prefix up to but not
					// including the last segment. Using a sentinel final
					// token makes it check every prefix of newChain itself.
					continue
				}
				bfsQueue = append(bfsQueue, bfsItem{chain: newChain})
			}
		}
	}

	e.found.put(target, paths)
	return paths
}

// sortPathsByScore sorts paths best-first.
func sortPathsByScore(target string, paths []string) {
	for i := 1; i < len(paths); i++ {
		for j := i; j > 0; j-- {
			sA := getPathScore(target, paths[j]).score()
			sB := getPathScore(target, paths[j-1]).score()
			if sA > sB {
				paths[j], paths[j-1] = paths[j-1], paths[j]
			}
		}
	}
}

// dialLoadBalance distributes connections across all healthy paths (round-robin).
// Each new TCP connection goes to the next healthy path, maximizing aggregate throughput.
func (e *Engine) dialLoadBalance(ctx context.Context, target, addr string) (net.Conn, error) {
	paths := e.findPathsTo(target)
	if len(paths) == 0 {
		return nil, fmt.Errorf("loadbalance: no paths to %s", target)
	}

	// Filter to healthy paths only
	var healthy []string
	for _, p := range paths {
		ps := getPathScore(target, p)
		if ps.isHealthy() || ps.samples == 0 {
			healthy = append(healthy, p)
		}
	}
	if len(healthy) == 0 {
		healthy = paths // fallback: try all if none healthy
	}

	// Round-robin selection
	idx := lbCounter.Add(1)
	selected := healthy[int(idx)%len(healthy)]

	debugLog("[loadbalance] %s: %d healthy paths, selected %s (rr #%d)", target, len(healthy), selected, idx)

	conn, err := e.dialPath(ctx, selected, addr)
	if err != nil {
		ps := getPathScore(target, selected)
		ps.recordFailure()
		// Fallback: try adaptive (race all paths)
		debugLog("[loadbalance] %s path %s failed, falling back to adaptive", target, selected)
		return e.dialAdaptive(ctx, target, addr)
	}

	ps := getPathScore(target, selected)
	ps.recordSuccess(0) // RTT not measured in round-robin mode
	return conn, nil
}

var lbCounter atomic.Int64
