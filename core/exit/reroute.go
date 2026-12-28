package exit

import (
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/FrankoonG/hy2scale/core/msess"
	"github.com/FrankoonG/hy2scale/core/policy"
)

// RerouteResult: what Reroute did with the live sessions.
type RerouteResult struct {
	Moved  int // carried on in a new path group or mode
	Kept   int // of Moved: took the new paths, kept the mode (the exit can't switch)
	Closed int // closed: their exit (or interface) is no longer in their route
}

// Reroute applies the current configuration to the live sessions of
// routed flows: each one's route is decided anew; a session whose exit is
// still in it moves to the exit's new paths and mode without losing a byte
// (msess.Conn.Retarget); one whose exit (or exit interface) is not, or
// whose source is gone, is closed. Flows that are not sessions (legacy
// exits, local dials) are not touched.
func (e *Engine) Reroute() RerouteResult {
	r := &e.ms.live
	r.mu.Lock()
	var list []*liveSession
	for _, ls := range r.sess {
		if ls.again != nil {
			list = append(list, ls)
		}
	}
	r.mu.Unlock()
	var res RerouteResult
	reasons := map[string]int{}
	var mu sync.Mutex // res, reasons
	var wg sync.WaitGroup
	sem := make(chan struct{}, 32) // decisions may resolve names (policy dst_ip)
	for _, ls := range list {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer func() { <-sem; wg.Done() }()
			out, why := e.rerouteOne(ls)
			mu.Lock()
			defer mu.Unlock()
			switch out {
			case rerouteMoved:
				res.Moved++
			case rerouteKept:
				res.Moved++
				res.Kept++
			case rerouteClosed:
				res.Closed++
				reasons[why]++
			}
		}()
	}
	wg.Wait()
	if res.Moved+res.Closed > 0 {
		var why []string
		for k, n := range reasons {
			why = append(why, fmt.Sprintf("%d: %s", n, k))
		}
		log.Printf("[exit] configuration change: %d connections moved to their new route (%d kept their mode: exit too old to switch), %d closed %v",
			res.Moved, res.Kept, res.Closed, why)
	}
	return res
}

const (
	rerouteSame = iota
	rerouteMoved
	rerouteKept // moved, mode unchanged
	rerouteClosed
)

// rerouteOne applies the current route to one session.
func (e *Engine) rerouteOne(ls *liveSession) (int, string) {
	select {
	case <-ls.conn.Done():
		return rerouteSame, ""
	default:
	}
	ls.move.Lock()
	defer ls.move.Unlock()
	rt, ok := ls.again()
	why := ""
	switch {
	case !ok:
		why = "its source was removed"
	case rt.Exit == "":
		why = "its route no longer uses an exit"
	case rt.Iface != ls.iface:
		why = "its exit interface changed"
	}
	kept := false
	mode, msm, paths, via := "", msess.ModeSelector, []string(nil), ""
	if why == "" {
		mode, msm = sessionMode(rt.Mode)
		paths = rt.Paths
		if mode == modeDirect || len(paths) == 0 {
			paths = []string{rt.Exit}
		}
		var carriers []msess.Path
		carriers, via = e.rerouteCarriers(ls, paths, mode, rt.Expand, policy.PreferredOf(rt.Quality))
		switch ls.conn.Retarget(carriers, msm, TuningOf(rt.Quality)) {
		case msess.RetargetNoExit:
			why = "its exit is not in the new path group"
		case msess.RetargetModeKept:
			kept = true
			mode = modeName(ls.conn.Live().Mode, mode)
		}
	}
	if why != "" {
		ls.conn.Abort(fmt.Errorf("route changed: %s", why))
		return rerouteClosed, why
	}
	st := ls.conn.Live()
	r := &e.ms.live
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.sess[ls.conn] != ls {
		return rerouteSame, ""
	}
	o := ls.owner
	if rt.Owner != nil {
		o = *rt.Owner
	}
	ls.iface, ls.via = rt.Iface, via
	ls.expand, ls.preferred = rt.Expand, policy.PreferredOf(rt.Quality)
	key := groupKey(o, mode, paths, rt.Expand)
	if key == ls.key {
		return rerouteSame, ""
	}
	r.addLocked(ls, st, time.Now()) // what it carried so far counts for its old group
	ls.owner, ls.mode, ls.paths, ls.key = o, mode, append([]string(nil), paths...), key
	if kept {
		return rerouteKept, ""
	}
	return rerouteMoved, ""
}

// sessionMode: the live-view mode and session mode of an exit mode.
func sessionMode(exitMode string) (string, msess.Mode) {
	switch exitMode {
	case "quality", "stability":
		return "quality", msess.ModeSelector
	case "aggregate", "speed":
		return "aggregate", msess.ModeAdaptive
	}
	return modeDirect, msess.ModeSelector
}

// modeName: the live-view mode of a session whose mode stayed m.
func modeName(m msess.Mode, want string) string {
	switch m {
	case msess.ModeAdaptive, msess.ModeBond:
		return "aggregate"
	}
	if want == modeDirect {
		return modeDirect
	}
	return "quality"
}

// rerouteCarriers: the carriers of specs that end at the session's exit (as
// msessPaths builds them, without its rule for a legacy first exit — the
// session's exit already speaks msess), and the session's via from now on.
// Direct mode: the one chain; a route naming the exit alone, bareCarriers.
func (e *Engine) rerouteCarriers(ls *liveSession, specs []string, mode string, expand *bool, preferred []string) ([]msess.Path, string) {
	exit := ls.conn.Exit()
	if mode == modeDirect {
		if len(specs) == 0 || specs[0] == "" || e.isExitPathDisabled(specs[0]) {
			return nil, ""
		}
		parts, err := e.exitChain(specs[0])
		if err != nil || len(parts) == 0 || parts[len(parts)-1] != exit {
			return nil, ""
		}
		if len(parts) == 1 {
			return e.bareCarriers(exit, ls)
		}
		if !e.node.HasPeer(parts[0]) {
			return nil, ""
		}
		return e.msessCarriers(parts, ls.restrict), ""
	}
	chains, fromPreferred := e.exitChains(specs, expand, preferred)
	var out []msess.Path
	for _, parts := range chains {
		if parts[len(parts)-1] != exit {
			continue
		}
		carriers := e.msessCarriers(parts, ls.restrict)
		for i := range carriers {
			carriers[i].Preferred = fromPreferred[strings.Join(parts, "/")]
		}
		out = append(out, carriers...)
	}
	return out, ""
}

// bareCarriers: the carriers of a direct-mode session whose route names its
// exit alone: the direct connection first, taken as soon as it is up; then
// the path through other nodes the session runs on or, with no direct
// connection, one found now — it carries on there when the direct
// connection goes. A session opened on the direct connection has no other.
func (e *Engine) bareCarriers(exit string, ls *liveSession) ([]msess.Path, string) {
	var out []msess.Path
	if e.node.HasPeer(exit) {
		out = e.msessCarriers([]string{exit}, ls.restrict)
		for i := range out {
			out[i].Preferred = true
		}
	}
	usable := func(path string) []string {
		if e.isExitPathDisabled(path) {
			return nil
		}
		parts, err := e.exitChain(path)
		if err != nil || len(parts) < 2 || parts[len(parts)-1] != exit || !e.node.HasPeer(parts[0]) {
			return nil
		}
		return parts
	}
	cands := []string{ls.via}
	if len(out) == 0 {
		for _, sf := range ls.conn.Subflows() {
			if sf.Active {
				name, _, _ := strings.Cut(sf.Path, "@") // "x@1" is carrier 1 of path x
				cands = append(cands, name)
			}
		}
		for _, p := range e.barePaths(exit) {
			cands = append(cands, p.name)
		}
	}
	for _, path := range cands {
		if parts := usable(path); parts != nil {
			return append(out, e.msessCarriers(parts, ls.restrict)...), path
		}
	}
	return out, ""
}

// directUp: name is a direct peer now (a punched route that came up is
// one). The open sessions to it whose exit group names it alone, opened
// while it was only reachable through other nodes, get the direct
// connection in its place in their order (first, unless the group lists
// other paths before it) and move to it without losing a byte. Their
// route is not decided again, and none is ever closed here; a path written
// out ("r/name") stays that path.
func (e *Engine) directUp(name string) {
	r := &e.ms.live
	r.mu.Lock()
	var list []*liveSession
	for _, ls := range r.sess {
		if ls.conn.Exit() == name {
			list = append(list, ls)
		}
	}
	r.mu.Unlock()
	n := 0
	for _, ls := range list {
		if e.takeDirect(ls, name) {
			n++
		}
	}
	if n > 0 {
		log.Printf("[exit] %s is directly connected: %d open connections take it", name, n)
	}
}

func (e *Engine) takeDirect(ls *liveSession, name string) bool {
	select {
	case <-ls.conn.Done():
		return false
	default:
	}
	ls.move.Lock()
	defer ls.move.Unlock()
	r := &e.ms.live
	r.mu.Lock()
	mode, specs, expand, preferred, via := ls.mode, ls.paths, ls.expand, ls.preferred, ls.via
	r.mu.Unlock()
	if mode == modeDirect && via == "" {
		return false // already on the direct connection, or on a written path
	}
	bare := false
	for _, sp := range specs {
		if parts, err := e.exitChain(sp); err == nil && len(parts) == 1 && parts[0] == name {
			bare = true
		}
	}
	if !bare {
		return false
	}
	st := ls.conn.Live()
	for _, p := range st.Paths {
		if base, _, _ := strings.Cut(p.Name, "@"); base == name {
			return false // in its group already: the selector returns to it
		}
	}
	carriers, _ := e.rerouteCarriers(ls, specs, mode, expand, preferred)
	direct := false
	for _, p := range carriers {
		base, _, _ := strings.Cut(p.Name, "@")
		direct = direct || base == name
	}
	return direct && ls.conn.Retarget(carriers, st.Mode, st.Tuning) != msess.RetargetNoExit
}
