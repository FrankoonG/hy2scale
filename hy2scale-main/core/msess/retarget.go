package msess

import (
	"errors"
	"time"
)

// RetargetResult: what Conn.Retarget did.
type RetargetResult int

const (
	// RetargetNoExit: none of the paths reaches the session's exit; the
	// session is left as it was (the caller closes it).
	RetargetNoExit RetargetResult = iota
	// RetargetDone: the session carries on over the new paths, in the new mode.
	RetargetDone
	// RetargetModeKept: the paths took effect, but the exit can't switch
	// modes (an older exit) and the session keeps its mode.
	RetargetModeKept
)

// errRetired: a subflow on a path no longer in the session's group.
var errRetired = errors.New("path left the group")

// Retarget gives a live session a new path group and mode (after a
// configuration change), without losing a byte: paths of other exits are
// ignored; subflows on paths that left the group stop carrying — what they
// hold is sent again on the others — and close after RetireGrace; the path
// manager joins the new paths as the (new) mode does. A mode switch needs an
// exit that takes it (and is never to or from ModeBond).
func (c *Conn) Retarget(paths []Path, mode Mode, tuning Tuning) RetargetResult {
	pm, s := c.pm, c.s
	var group []Path
	for _, p := range paths {
		if p.Exit == pm.exit {
			group = append(group, p)
		}
	}
	if len(group) == 0 {
		return RetargetNoExit
	}
	pm.cfg.Prober.Track(group)
	s.mu.Lock()
	defer s.mu.Unlock()
	pm.mu.Lock()
	defer pm.mu.Unlock()
	if s.dead {
		return RetargetDone
	}
	keep := make(map[string]bool, len(group))
	for _, p := range group {
		keep[p.Name] = true
	}
	moved := !samePathNames(pm.paths, group)
	pm.paths = group
	pm.display = group
	pm.cfg.Paths = group
	pm.cfg.Tuning = tuning
	for name := range pm.backoff {
		if !keep[name] {
			delete(pm.backoff, name)
		}
	}
	retired := 0
	for _, sf := range s.subs {
		if sf.dead || sf.retiring || keep[sf.path] {
			continue
		}
		s.retireLocked(sf)
		retired++
	}
	if a := pm.ad; a != nil {
		a.interAt = time.Time{} // pick the group's interactive path again
		if a.pending != "" && !keep[a.pending] {
			a.pending = ""
		}
	}
	if act := s.active; act != nil && (act.dead || act.retiring) {
		s.active = nil
		if best := s.bestCarrierLocked(); best != nil {
			s.switchKeepLocked(best, true)
		}
	}
	res := RetargetDone
	if mode != s.mode {
		if !s.canSwitch || s.mode == ModeBond || mode == ModeBond || mode != ModeSelector && mode != ModeAdaptive {
			res = RetargetModeKept
		} else {
			pm.wantMode = mode
			pm.applyModeLocked()
		}
	} else {
		pm.wantMode = 0
	}
	if moved || retired > 0 {
		s.logf("[msess] %s: new path group (%d paths, %d subflows retired)", s.sidShort(), len(group), retired)
	}
	pm.lastEval = time.Time{} // join the new paths on the next tick
	s.cond.Broadcast()
	return res
}

// applyModeLocked switches to pm.wantMode once a carrier exists to tell
// the exit on (s.mu and pm.mu held).
func (pm *pathMgr) applyModeLocked() {
	s := pm.s
	m := pm.wantMode
	if m == 0 || m == s.mode {
		pm.wantMode = 0
		return
	}
	act := s.active
	if act == nil || act.dead || act.retiring {
		act = s.bestCarrierLocked()
	}
	if act == nil {
		return // after the next join
	}
	old := s.mode
	act.queueCtrl(fMode, []byte{byte(m)})
	s.switchModeLocked(m, act)
	pm.cfg.Mode = m
	pm.wantMode = 0
	pm.ad = nil // the new mode starts light (adaptive) / settled on act (selector)
	if m == ModeAdaptive {
		s.schedLocked(act, true, 0, false)
	}
	s.logf("[msess] %s: mode %d → %d on %s", s.sidShort(), old, m, act.path)
}

// retireLocked: sf's path left the group — it carries nothing more (its
// in-flight data is sent again on the others), and closes after RetireGrace
// (s.mu held).
func (s *session) retireLocked(sf *subflow) {
	for _, sp := range sf.infl {
		s.requeueLocked(sp)
	}
	sf.infl = nil
	if s.mode == ModeAdaptive && sf.carry {
		s.schedLocked(sf, false, 0, true) // the exit resends its own elsewhere too
	}
	sf.carry = false
	sf.retiring = true
	if s.finOn == sf {
		s.finOn = nil
	}
	go func() {
		time.Sleep(RetireGrace)
		s.kill(sf, errRetired)
	}()
}

// bestCarrierLocked: the live subflow with the lowest RTT (nil: none).
func (s *session) bestCarrierLocked() *subflow {
	var best *subflow
	for _, sf := range s.subs {
		if sf.dead || sf.retiring {
			continue
		}
		if best == nil || sf.srtt > 0 && (best.srtt == 0 || sf.srtt < best.srtt) {
			best = sf
		}
	}
	return best
}

func samePathNames(a, b []Path) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Name != b[i].Name {
			return false
		}
	}
	return true
}
