package exit

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/FrankoonG/hy2scale/core/msess"
	relay "github.com/FrankoonG/hy2scale/core/node"
)

// Direct mode with an exit named alone ("t") that is no direct peer now:
// its flows, TCP and UDP, share one path through other nodes. That is the
// path with the fewest nodes; among equals the one in use, then the one
// with the lowest known latency, then by name. It is kept while it works:
// only a path with fewer nodes, or its own failure, replaces it.

// A dial also waits for its target, so its silence says nothing about the
// path. The exit is asked over the paths instead (bareRound): the next path
// is one it answers on, and when it answers on the first, the target is
// slow and nothing else is dialled. An exit too old to be asked: the paths
// are dialled one after another.

// Tunables (variables so tests can shrink them).
var (
	// BareAsk: with no answer over a path for this long the exit is asked
	// over the path, and over the others when it does not answer there.
	BareAsk = 700 * time.Millisecond
	// BareSettle: once the exit answered on a path, one earlier in the order
	// has this long to answer too.
	BareSettle = 200 * time.Millisecond
	// BareLate: ... and this long before it counts as failed.
	BareLate = 3 * time.Second
	// BareStagger: an exit too old to be asked: the next path is dialled
	// beside a silent one after this.
	BareStagger = 2 * time.Second
	// BareHold: a failed path comes after the others for this long, twice
	// as long with each further failure while another path works, at most
	// BareHoldMax.
	BareHold    = 30 * time.Second
	BareHoldMax = 10 * time.Minute
	// FailNote: a path's failures are logged once in this time.
	FailNote = time.Minute
)

const (
	bareTries = 4  // paths dialled in one round to an exit too old to be asked
	bareWave  = 16 // paths asked at once
	bareAsked = 64 // paths asked in one round
	bareTick  = 50 * time.Millisecond
)

// bareState: the path in use to each exit, and the failed paths.
type bareState struct {
	mu     sync.Mutex
	used   map[string]string // exit → path
	failed map[string]bareFail
	rounds map[string]*bareRound // exit → the last round of asking
	noted  map[string]time.Time  // path → its last failure in the log
}

type bareFail struct {
	n     int // failures in a row while another path worked
	until time.Time
}

// hold puts a failed path behind the others; worked: another path carried
// the same dial (else nothing tells the path from the exit, and the time
// does not grow). A failure during a hold is the same incident.
func (b *bareState) hold(path string, worked bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	for p, f := range b.failed {
		if now.Sub(f.until) > BareHoldMax {
			delete(b.failed, p)
		}
	}
	f := b.failed[path]
	if now.Before(f.until) {
		return
	}
	d := BareHold
	if worked {
		d = min(BareHold<<min(f.n, 10), BareHoldMax)
		f.n++
	}
	f.until = now.Add(d)
	if b.failed == nil {
		b.failed = map[string]bareFail{}
	}
	b.failed[path] = f
}

// note logs that a path failed and why, once per path in FailNote.
func (b *bareState) note(path string, why any) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	if now.Sub(b.noted[path]) < FailNote {
		return
	}
	for p, at := range b.noted {
		if now.Sub(at) >= FailNote {
			delete(b.noted, p)
		}
	}
	if b.noted == nil {
		b.noted = map[string]time.Time{}
	}
	b.noted[path] = now
	log.Printf("[exit] path %s failed: %v", path, why)
}

// use records that a flow to target goes over path; answered: the exit
// answered over it.
func (b *bareState) use(target, path string, answered bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if answered {
		delete(b.failed, path)
	}
	if b.used[target] == path {
		return
	}
	if b.used == nil {
		b.used = map[string]string{}
	}
	b.used[target] = path
	log.Printf("[exit] %s not direct peer, using path: %s", target, path)
}

// barePath: a path through other nodes; down: it comes after the others.
type barePath struct {
	parts []string
	name  string
	down  bool
}

// barePaths: the usable paths to target through other nodes, in the order
// to try them. Failed paths and those with a node known to be offline come
// last, the one whose failure is longest ago first.
func (e *Engine) barePaths(target string) []barePath {
	type cand struct {
		barePath
		until time.Time
		used  bool
		known bool // latency known on every hop
		ms    int
	}
	now := time.Now()
	e.bare.mu.Lock()
	used, failed := e.bare.used[target], make(map[string]bareFail, len(e.bare.failed))
	for p, f := range e.bare.failed {
		failed[p] = f
	}
	e.bare.mu.Unlock()
	var list []cand
	seen := map[string]bool{}
	for _, name := range e.findPathsTo(target) {
		if seen[name] {
			continue
		}
		seen[name] = true
		parts := splitPath(name)
		if len(parts) < 2 || !e.node.HasPeer(parts[0]) || e.isExitPathDisabled(name) || !e.authorised(parts) ||
			slices.Contains(parts, e.node.Name()) || slices.Contains(parts, e.host.SelfID()) {
			continue
		}
		c := cand{barePath: barePath{parts: parts, name: name}, used: name == used, known: true}
		for i := range parts {
			info, ok := e.nodeInfoAt(parts[:i+1])
			switch {
			case i > 0 && ok && info.LatencyMs < 0:
				c.down = true // configured there, but offline
			case !ok || info.LatencyMs <= 0:
				c.known = false
			default:
				c.ms += info.LatencyMs
			}
		}
		if f, ok := failed[name]; ok && now.Before(f.until) {
			c.down, c.until = true, f.until
		}
		c.down = c.down || e.probesFail(parts)
		list = append(list, c)
	}
	first := func(a, b bool) int { // true before false
		if a == b {
			return 0
		}
		if a {
			return -1
		}
		return 1
	}
	slices.SortFunc(list, func(a, b cand) int {
		if a.down != b.down {
			return first(!a.down, !b.down)
		}
		if a.down {
			if c := a.until.Compare(b.until); c != 0 {
				return c
			}
		}
		if c := cmp.Compare(len(a.parts), len(b.parts)); c != 0 {
			return c
		}
		if c := first(a.used, b.used); c != 0 {
			return c
		}
		if c := first(a.known, b.known); c != 0 {
			return c
		}
		if a.known {
			if c := cmp.Compare(a.ms, b.ms); c != 0 {
				return c
			}
		}
		return strings.Compare(a.name, b.name)
	})
	out := make([]barePath, len(list))
	for i, c := range list {
		out[i] = c.barePath
	}
	return out
}

// probesFail: the path is probed and none of its carriers answers.
func (e *Engine) probesFail(parts []string) bool {
	carriers := e.msessCarriers(parts, 0)
	for _, p := range carriers {
		if !e.ms.prober.Failed(p.Name) {
			return false
		}
	}
	return len(carriers) > 0
}

// exitAnswered: err is the exit's own answer (it could not reach the
// target): the path works.
func exitAnswered(err error) bool {
	var de *msess.DialError
	return errors.Is(err, relay.ErrRemoteDial) || errors.As(err, &de)
}

// bareRound asks an exit over its paths, for every flow that waits: over
// the first; when that stays silent or fails, over the others, the first
// ones of the order first, until it answered on one.
type bareRound struct {
	mu     sync.Mutex
	began  time.Time
	asked  []string
	state  map[string]bool // answered (true) or failed
	first  time.Time       // the first answer
	over   bool
	lead   string // the path asked first
	notify chan struct{}
}

// askBare returns the round under way for target, a recent one that found
// a path, or a new one.
func (e *Engine) askBare(target string, paths []barePath) *bareRound {
	b := &e.bare
	b.mu.Lock()
	defer b.mu.Unlock()
	if r := b.rounds[target]; r != nil {
		r.mu.Lock()
		age := time.Since(r.began)
		good := r.lead == paths[0].name && (!r.over || !r.first.IsZero() && (age < BareLate || !r.state[r.lead] && age < 2*BareLate))
		r.mu.Unlock()
		if good {
			return r
		}
	}
	r := &bareRound{began: time.Now(), state: map[string]bool{}, lead: paths[0].name, notify: make(chan struct{}, 1)}
	if b.rounds == nil {
		b.rounds = map[string]*bareRound{}
	}
	b.rounds[target] = r
	go e.runBare(r, slices.Clone(paths[:min(len(paths), bareAsked)]))
	return r
}

func (e *Engine) runBare(r *bareRound, paths []barePath) {
	ctx, cancel := context.WithCancel(e.ctx)
	defer cancel()
	ask := func(p barePath) {
		r.mu.Lock()
		r.asked = append(r.asked, p.name)
		r.mu.Unlock()
		go func() {
			ok := e.asksWell(ctx, p.parts)
			r.mu.Lock()
			if !r.over {
				r.state[p.name] = ok
				if ok && r.first.IsZero() {
					r.first = time.Now()
				}
			}
			r.mu.Unlock()
			select {
			case r.notify <- struct{}{}:
			default:
			}
		}()
	}
	ask(paths[0])
	rest := paths[1:]
	next := time.NewTimer(BareAsk)
	defer next.Stop()
	end := time.NewTimer(BareLate + BareAsk)
	defer end.Stop()
	for {
		due, ended := false, false
		select {
		case <-ctx.Done():
			ended = true
		case <-r.notify:
		case <-next.C:
			due = true
		case <-end.C:
			ended = true
		}
		r.mu.Lock()
		lead, answered := r.state[r.lead]
		found := !r.first.IsZero()
		all := len(r.state) == len(r.asked)
		switch {
		case lead, ended, all && (found || len(rest) == 0):
			r.over = true
			var silent []string
			if !lead { // else the others were not needed
				for _, p := range r.asked {
					if !r.state[p] {
						silent = append(silent, p)
					}
				}
			}
			r.mu.Unlock()
			if len(silent) > 0 && ctx.Err() == nil {
				e.bare.note(silent[0], fmt.Sprintf("the exit does not answer over it, nor over %d of %d other paths", len(silent)-1, len(paths)-1))
			}
			if found {
				for _, p := range silent {
					e.bare.hold(p, true)
				}
			}
			return
		}
		r.mu.Unlock()
		if len(rest) > 0 && !found && (due || answered && len(rest) == len(paths)-1 || all) {
			n := min(len(rest), bareWave)
			for _, p := range rest[:n] {
				ask(p)
			}
			rest = rest[n:]
			next.Reset(BareSettle * 2)
			end.Reset(BareLate)
		}
	}
}

// asksWell: the exit answers over one of the path's carriers.
func (e *Engine) asksWell(ctx context.Context, parts []string) bool {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	carriers := e.msessCarriers(parts, 0)
	ch := make(chan error, len(carriers))
	for _, c := range carriers {
		go func() { ch <- msess.ProbePath(ctx, c, 10*time.Second) }()
	}
	for range carriers {
		if <-ch == nil {
			return true
		}
	}
	return false
}

// pick: the first path of the order the exit answered on, less those in
// skip; over: the round ended.
func (r *bareRound) pick(paths []barePath, skip map[string]bool) (p barePath, ok, over bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	over = r.over
	if !r.state[r.lead] && !over && (r.first.IsZero() || time.Since(r.first) < BareSettle) {
		return p, false, over
	}
	for _, p := range paths {
		if r.state[p.name] && !skip[p.name] {
			return p, true, over
		}
	}
	return p, false, over
}

// answers: the exit answered over the path lately (its probes).
func (e *Engine) answers(parts []string) bool {
	return slices.ContainsFunc(e.msessCarriers(parts, 0), func(p msess.Path) bool {
		_, ok := e.ms.prober.Score(p.Name)
		return ok
	})
}

// dialBare dials target over its paths; the first answer wins. A datagram
// flow gets no answer of its own: its path is one the exit answers on.
// ok=false: there is no path through other nodes.
func (e *Engine) dialBare(ctx context.Context, target string, datagram bool, dial func(ctx context.Context, parts []string) (net.Conn, error)) (conn net.Conn, ok bool, err error) {
	paths := e.barePaths(target)
	if len(paths) == 0 {
		return nil, false, nil
	}
	old := e.msessLegacy(paths[0].parts)
	type result struct {
		path string
		conn net.Conn
		err  error
	}
	run, cancel := context.WithCancel(withBare(ctx, target))
	ch := make(chan result, len(paths))
	tried, faulty := map[string]bool{}, map[string]bool{}
	pending := 0
	last := time.Now()
	start := func(p barePath) {
		tried[p.name] = true
		pending++
		last = time.Now()
		go func() {
			c, err := dial(run, p.parts)
			ch <- result{p.name, c, err}
		}()
	}
	var round *bareRound
	// finish gives up what is still under way; worked: a path carried it.
	finish := func(worked bool) {
		cancel()
		for p := range faulty {
			e.bare.hold(p, worked)
		}
		if n := pending; n > 0 {
			go func() {
				for ; n > 0; n-- {
					if r := <-ch; r.conn != nil {
						r.conn.Close()
					}
				}
			}()
		}
	}
	first := paths[0]
	if !datagram && !first.down || old || e.answers(first.parts) {
		start(first)
	}
	tick := time.NewTicker(bareTick)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			finish(false)
			return nil, true, ctx.Err()
		case r := <-ch:
			pending--
			if r.err == nil || exitAnswered(r.err) {
				_, session := r.conn.(*msess.Conn)
				session = session || r.err != nil
				e.bare.use(target, r.path, session)
				if datagram && !old {
					for _, p := range paths {
						if p.name == r.path {
							e.ms.prober.Track(e.msessCarriers(p.parts, 0)) // for the flows to come
						}
					}
				}
				if round != nil && r.path != first.name {
					round.mu.Lock()
					silent := !round.state[first.name] && round.state[r.path]
					round.mu.Unlock()
					if silent {
						faulty[first.name] = true
					}
				}
				finish(session || round != nil)
				return r.conn, true, r.err
			}
			err = r.err
			if pathFault(r.err) {
				faulty[r.path] = true
				e.bare.note(r.path, r.err)
			}
		case <-tick.C:
		}
		if old {
			if (pending == 0 || time.Since(last) >= BareStagger) && len(tried) < min(len(paths), bareTries) {
				start(paths[len(tried)])
			} else if pending == 0 {
				finish(false)
				return nil, true, err
			}
			continue
		}
		if round == nil {
			if pending > 0 && time.Since(last) < BareAsk {
				continue
			}
			round = e.askBare(target, paths)
		}
		p, found, over := round.pick(paths, faulty)
		switch {
		case found && !tried[p.name]:
			start(p)
		case pending > 0:
			// the target is slow, or no path answers: look again now and then
			if over && time.Since(round.began) >= BareLate {
				round = nil
			}
		case found:
			// offered nowhere, or given up
			finish(true)
			return nil, true, err
		case over && len(tried) == 0 && !first.down:
			start(first) // no answer anywhere: as good as any
		case over && len(tried) == 0:
			finish(false)
			err = fmt.Errorf("exit %s not connected: no answer over %d paths", target, len(paths))
			e.bare.note(target, err)
			return nil, true, err
		case over:
			finish(false)
			return nil, true, err
		}
	}
}

// pathFault: err says the path did not work (not that the exit does not
// offer what the flow asks for, or that the dial was given up).
func pathFault(err error) bool {
	var no notOffered
	return err != nil && !exitAnswered(err) && !errors.As(err, &no) && !errors.Is(err, context.Canceled)
}
