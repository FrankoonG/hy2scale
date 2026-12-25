package exit

import (
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/FrankoonG/hy2scale/core/msess"
	"github.com/FrankoonG/hy2scale/core/proto"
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
	mode, msm, paths := "", msess.ModeSelector, []string(nil)
	if why == "" {
		mode, msm = sessionMode(rt.Mode)
		paths = rt.Paths
		if mode == modeDirect || len(paths) == 0 {
			paths = []string{rt.Exit}
		}
		carriers := e.rerouteCarriers(paths, mode, ls.conn.Exit(), ls.restrict, rt.Expand)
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
	ls.iface = rt.Iface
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

// rerouteCarriers: the carriers of specs that end at exit (as msessPaths
// builds them, without its rule for a legacy first exit — the session's
// exit already speaks msess). Direct mode: the one chain, no alternatives.
func (e *Engine) rerouteCarriers(specs []string, mode, exit string, r proto.Restrict, expand *bool) []msess.Path {
	alts := mode != modeDirect && expands(expand, specs)
	var out []msess.Path
	seen := map[string]bool{}
	add := func(parts []string) {
		k := strings.Join(parts, "/")
		if seen[k] || parts[len(parts)-1] != exit {
			return
		}
		seen[k] = true
		out = append(out, e.msessCarriers(parts, r)...)
	}
	for _, sp := range specs {
		if sp == "" || e.isExitPathDisabled(sp) {
			continue
		}
		parts, err := e.exitChain(sp)
		if err != nil || len(parts) == 0 || !e.node.HasPeer(parts[0]) {
			continue
		}
		add(parts)
		if alts && len(parts) == 1 {
			for _, alt := range e.msessAltPaths(parts[0]) {
				add(alt)
			}
		}
	}
	return out
}
