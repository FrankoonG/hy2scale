package msess

import (
	"errors"
	"math"
	"math/rand/v2"
	"sync/atomic"
	"time"
)

// The selector (quality, and direct mode over a multi-address chain) keeps
// a session on the first usable path in configuration order:
//
//   - the active path unusable (data stalled on it, or the prober finds it
//     Bad) → the first usable path, in order, one losing packets only when
//     none is clean (then the one losing least); none usable → stay;
//   - left for its loss alone, only for a path that loses clearly less:
//     between paths losing alike a move gains nothing and sends what is
//     under way again;
//   - a path left as unusable or stalled is not taken again for a while,
//     longer each time it lasts short, unless the active one failed; one
//     losing packets then, only once HealthWindow showed no loss at all
//     (or after LossyRetry): two retransmissions make a path unusable
//     before its loss is known;
//   - an earlier path usable long enough and not losing packets → move up to
//     the earliest such; a path that fails again soon after is given a longer
//     window next time. One that keeps losing a little (never unusable for
//     long) is tried again after LossyRetry.
//
// Sessions worth protecting keep warm standbys (idle subflows) on the paths
// ahead of the active one and the next one down, so most switches need no
// handshake. Their number is capped per session and per process.

// Selector tunables (variables so tests can shrink the time scales).
var (
	UpWindow      = 2 * time.Second        // usable this long before moving up to a path
	StuckWindow   = 5 * time.Second        // ...when it was left because data stalled on it
	MaxUpWindow   = 32 * time.Second       // flap damping ceiling
	FlapTime      = 30 * time.Second       // unusable this soon after moving up: double its window (above HealthWindow, or loss just past its window escapes it)
	LossyRetry    = 3 * time.Minute        // a session off a lossy earlier path this long moves up to it all the same
	MinSwitchGap  = 500 * time.Millisecond // between two switches of one session
	UpJitter      = time.Second            // per session: spreads returns of many sessions
	StuckMin      = 400 * time.Millisecond // floor of the stalled-carrier test
	BusyRate      = float64(1 << 20)       // bytes/s: a session moving this much may queue its own path
	LoadedWindow  = 10 * time.Second       // a busy session's reference RTT: the lowest over this long...
	LoadedSettle  = 2 * time.Second        // ...from this long into its busy spell
	StandbyAfter  = 3 * time.Second        // a session gets standbys from this age...
	StandbyBytes  = uint64(256 << 10)      // ...or once it moved this much
	StandbyIdle   = 30 * time.Second       // no data this long: standbys are dropped
	MaxStandby    = 3                      // standbys per session
	MaxStandbyAll = int64(256)             // standbys per process
)

var standbyLive, clientLive atomic.Int64

// StandbyCount: standby subflows alive (or joining) in this process.
func StandbyCount() int64 { return standbyLive.Load() }

// ClientCount: client (ingress) sessions not yet torn down in this process.
func ClientCount() int64 { return clientLive.Load() }

var errStandbyDrop = errors.New("standby no longer needed")

// stuckLocked: the carrier's oldest PING has waited too long — data cannot
// be moving on it. Caller holds s.mu.
func stuckLocked(sf *subflow, now time.Time, floor time.Duration) bool {
	var oldest time.Time
	for _, r := range sf.pings {
		if oldest.IsZero() || r.at.Before(oldest) {
			oldest = r.at
		}
	}
	if oldest.IsZero() {
		return false
	}
	lim := 4 * sf.minRTT
	if lim < floor {
		lim = floor
	}
	return now.Sub(oldest) > lim
}

// switchKeepLocked makes sf the data carrier; the old carrier stays
// attached (a standby, dropped later if not wanted). requeue: resend the
// old carrier's unacked data on sf (the receiver drops duplicates) — for
// a carrier left because it is unusable; a usable one delivers its own.
func (s *session) switchKeepLocked(sf *subflow, requeue bool) {
	old := s.active
	s.active = sf
	if s.mode == ModeAdaptive {
		s.schedLocked(sf, true, 0, false)
		if old != nil && old != sf && !old.dead {
			s.schedLocked(old, false, 0, requeue)
		}
		return
	}
	sf.queueCtrl(fRole, []byte{1})
	if old != nil && old != sf && !old.dead {
		old.idleSince = time.Now()
		if requeue {
			for _, sp := range old.infl {
				s.requeueLocked(sp)
			}
			old.infl = nil
		}
	}
	s.cond.Broadcast()
}

// evalSelectorLocked is the selector's path manager step. Caller holds
// pm.mu and s.mu.
func (pm *pathMgr) evalSelectorLocked(now time.Time) {
	s := pm.s
	pr := pm.cfg.Prober
	tn := &pm.cfg.Tuning
	order := pm.paths
	if len(order) == 0 {
		return
	}
	live := pm.livePathsLocked()
	idx := make(map[string]int, len(order))
	for i, p := range order {
		idx[p.Name] = i
	}
	if pm.win == nil {
		pm.win = map[string]time.Duration{}
		pm.upAt = map[string]time.Time{}
		pm.leftStuck = map[string]bool{}
		pm.leftAt = map[string]time.Time{}
		pm.lastDecay = now
		pm.jitter = time.Duration(rand.Int64N(int64(UpJitter) + 1))
	}
	last := s.lastData
	if s.packet && s.lastDgram.After(last) {
		last = s.lastDgram
	}
	if now.Sub(last) < HotFor && now.Sub(pm.lastHot) > 5*time.Second {
		pm.lastHot = now
		pr.Hot(order)
	}
	// the session's recent rate: one moving a lot may itself fill its path's
	// queues, so its RTT inflation is not taken as degradation (a real
	// stall still shows as stalled)
	if moved := s.sBase + s.rRead; now.Sub(pm.rateAt) >= 250*time.Millisecond {
		if s.active != nil && !s.active.dead && !pm.rateAt.IsZero() && s.mode != ModeAdaptive {
			pr.Load(s.active.path, moved-pm.rateBytes) // adaptive: per path (adaptive.go)
		}
		if !pm.rateAt.IsZero() && float64(moved-pm.rateBytes)/now.Sub(pm.rateAt).Seconds() >= BusyRate {
			if !now.Before(pm.busyUntil) {
				pm.busySince = now
			}
			pm.busyUntil = now.Add(2 * time.Second) // rides out its own queueing dips
		}
		pm.rateBytes, pm.rateAt = moved, now
	}
	busy := now.Before(pm.busyUntil)
	if now.Sub(pm.lastDecay) > 60*time.Second {
		pm.lastDecay = now
		for k, w := range pm.win {
			floor := tn.upWindow()
			if pathByName(pm.paths, k).Preferred {
				floor /= 2 // a preferred path's damping halves on to 0
			}
			if w /= 2; w <= floor {
				delete(pm.win, k)
			} else {
				pm.win[k] = w
			}
		}
	}
	window := func(name string) time.Duration {
		w := tn.upWindow()
		if pathByName(pm.paths, name).Preferred && !pm.leftStuck[name] {
			if pm.win[name] == 0 {
				return 0 // a preferred path, not flapping: taken back at once
			}
			w = 0
		}
		if pm.leftStuck[name] {
			w = tn.stuckWindow()
		}
		if pm.win[name] > w {
			w = pm.win[name]
		}
		return w + pm.jitter
	}
	// losing: known to lose packets, or it was left and lost one since
	losing := func(name string, h PathHealth) bool {
		t, ok := pm.leftAt[name]
		return h.Lossy || h.events > 0 && ok && now.Sub(t) < LossyRetry
	}
	ready := func(p Path) bool { return pm.readyLocked(p.Name, now) }
	usable := func(p Path) bool { return ready(p) && pr.HealthFor(p.Name, tn).State.Usable() }

	act := s.active
	if act != nil && act.dead {
		act = nil
	}
	cur, ci := "", len(order)
	if act != nil {
		cur = act.path
		if i, ok := idx[cur]; ok {
			ci = i
		}
	}
	target, why, requeue := -1, "", true
	var bad PathHealth // the active path's, when it is unusable
	switch {
	case act == nil:
		target, why = pm.failoverTargetLocked(now, live, ready, usable)
	case stuckLocked(act, now, tn.stuckMin()):
		why = "stalled"
	default:
		h := pr.HealthFor(cur, tn)
		// while the session itself moves data, RTT inflation may be its own
		// load: then a path is unusable only when it failed, or its RTT jumped
		// far above what it was under this load (an outside delay step)
		ref := pm.loadedRefLocked(now, busy, cur, h.Cur)
		// (aggregate: on the protected interactive path its gate bounds the
		// queue this node builds; a session that does not fit turns bulk)
		gated := pm.ad != nil && pm.ad.protect && cur == pm.ad.inter
		switch {
		case h.State != HealthBad && !h.Masked:
		case h.Failed || !busy && !h.Masked:
			why, bad = "unusable", h
		case !gated && ref > 0 && float64(h.Cur) > tn.badRatio()*float64(ref)+float64(tn.badExtra()):
			why = "slower under load"
		}
	}
	if act != nil {
		if why != "" {
			// Stalled again where it stalled before (a bandwidth collapse the
			// idle probes do not see): the bottleneck is likely shared (this
			// node's own link) — stay rather than move back and forth,
			// resending what is in flight each time.
			unstuck := func(p Path) bool {
				t, ok := pm.leftAt[p.Name]
				return usable(p) && !(ok && pm.leftStuck[p.Name] && now.Sub(t) < tn.stuckWindow())
			}
			rested := func(p Path) bool {
				t, ok := pm.leftAt[p.Name]
				return unstuck(p) && !(ok && now.Sub(t) < window(p.Name))
			}
			picks := []func(Path) bool{rested}
			switch {
			case why == "stalled":
				picks = append(picks, unstuck)
			case bad.Failed && !bad.ByLoss:
				picks = append(picks, unstuck, usable)
			}
			// one losing too is worth a move for loss only when it loses
			// clearly less, by samples taken since the last move
			worth := func(h PathHealth) bool {
				return !bad.ByLoss || now.Sub(pm.lastSwitch) >= HealthWindow && h.clearlyBelow(bad)
			}
			for _, ok := range picks {
				least := math.Inf(1)
				for i, p := range order {
					if i == ci || !ok(p) {
						continue
					}
					h := pr.HealthFor(p.Name, tn)
					if !losing(p.Name, h) {
						target = i
						break
					}
					if h.Spike < least && worth(h) {
						target, least = i, h.Spike
					}
				}
				if target >= 0 {
					break
				}
			}
		} else {
			for i := 0; i < ci; i++ {
				h := pr.HealthFor(order[i].Name, tn)
				usableFor := h.Usable
				if t, ok := pm.leftAt[order[i].Name]; ok && now.Sub(t) < usableFor {
					usableFor = now.Sub(t) // left for a stall the probes may not see
				}
				away := pm.opened
				if t, ok := pm.leftAt[order[i].Name]; ok {
					away = t
				}
				// usable but still losing packets is where it was left, or
				// close to it: moving up would only move back down
				lossy := losing(order[i].Name, h) && now.Sub(away) < LossyRetry
				if ready(order[i]) && h.State != HealthBad && h.State != HealthUnknown && !lossy && usableFor >= window(order[i].Name) {
					target, why, requeue = i, "recovered", false
					break
				}
			}
		}
	}
	if target >= 0 && target != ci && (act == nil || now.Sub(pm.lastSwitch) >= MinSwitchGap) {
		tp := order[target]
		if act != nil && why != "recovered" {
			// leaving: damp a path that failed soon after we moved to it (once
			// for a stay: a move that waits for its join comes by here again)
			if t, ok := pm.upAt[cur]; ok && now.Sub(t) < FlapTime {
				delete(pm.upAt, cur)
				if pathByName(pm.paths, cur).Preferred && pm.win[cur] == 0 {
					pm.win[cur] = tn.upWindow() // a preferred path's damping starts at the up window
				} else {
					pm.win[cur] = min(2*max(window(cur)-pm.jitter, tn.upWindow()), tn.maxUpWindow())
				}
			}
			pm.leftStuck[cur] = why == "stalled"
			if why == "stalled" {
				pr.MarkStalled(cur)
			}
			pm.leftAt[cur] = now
		}
		pm.upAt[tp.Name] = now
		if sf := live[tp.Name]; sf != nil {
			pm.noteLocked(LiveEvent{At: now, Kind: "switch", From: cur, To: tp.Name, Why: why})
			pm.cfg.Logf("[msess] %s: quality %s → %s (%s)", s.sidShort(), orDash(cur), tp.Name, why)
			pm.lastSwitch = now
			s.switchKeepLocked(sf, requeue)
			ci = target
		} else if pm.dialing[tp.Name] == 0 || (why != "recovered" && pm.dialing[tp.Name] < MaxPathJoins && now.Sub(pm.lastJoin) >= JoinStagger) {
			// an urgent move races another join after JoinStagger (the first
			// may be stuck on a dead connection); moving up never races
			pm.noteLocked(LiveEvent{At: now, Kind: "switch", From: cur, To: tp.Name, Why: why})
			pm.cfg.Logf("[msess] %s: quality %s → %s (%s, joining)", s.sidShort(), orDash(cur), tp.Name, why)
			pm.lastSwitch = now
			pm.lastJoin = now
			kind := joinSwitch
			if act == nil {
				kind = joinFailover
			}
			pm.startJoinLocked(tp, kind)
		}
	}
	pm.standbyLocked(now, live, ci, last, usable)
}

// loadedRefLocked: the lowest RTT the active path showed over the last
// LoadedWindow while the session was busy, counted from LoadedSettle into
// the busy spell (its own queue has built up by then); 0 until it has a
// second of such history.
func (pm *pathMgr) loadedRefLocked(now time.Time, busy bool, path string, cur time.Duration) time.Duration {
	if !busy || path != pm.loadPath || cur <= 0 || now.Sub(pm.busySince) < LoadedSettle {
		pm.loaded = pm.loaded[:0]
		pm.loadPath = path
		if !busy || cur <= 0 || now.Sub(pm.busySince) < LoadedSettle {
			return 0
		}
	}
	if n := len(pm.loaded); n == 0 || now.Sub(pm.loaded[n-1].at) >= 200*time.Millisecond {
		pm.loaded = append(pm.loaded, rttSample{at: now, rtt: cur})
	}
	k := 0
	for k < len(pm.loaded) && now.Sub(pm.loaded[k].at) > LoadedWindow {
		k++
	}
	if k > 0 {
		pm.loaded = append(pm.loaded[:0], pm.loaded[k:]...)
	}
	if len(pm.loaded) == 0 || now.Sub(pm.loaded[0].at) < time.Second {
		return 0
	}
	ref := pm.loaded[0].rtt
	for _, s := range pm.loaded {
		ref = min(ref, s.rtt)
	}
	return ref
}

// failoverTargetLocked: no carrier — the first usable path in order
// (racing a stalled join after JoinStagger), else the one whose backoff
// ends first.
func (pm *pathMgr) failoverTargetLocked(now time.Time, live map[string]*subflow,
	ready, usable func(Path) bool) (int, string) {
	for i, p := range pm.paths {
		if live[p.Name] != nil {
			return i, "no carrier"
		}
	}
	if len(pm.dialing) > 0 && now.Sub(pm.lastJoin) < JoinStagger {
		return -1, ""
	}
	for i, p := range pm.paths {
		if usable(p) && pm.dialing[p.Name] < MaxPathJoins && (pm.dialing[p.Name] == 0 || now.Sub(pm.lastJoin) >= JoinStagger) {
			return i, "no carrier"
		}
	}
	for i, p := range pm.paths {
		if ready(p) && pm.dialing[p.Name] == 0 {
			return i, "no carrier"
		}
	}
	if len(pm.dialing) == 0 {
		pick := -1
		for i, p := range pm.paths {
			if pick < 0 || pm.backoff[p.Name].Before(pm.backoff[pm.paths[pick].Name]) {
				pick = i
			}
		}
		if pick >= 0 && pm.backoff[pm.paths[pick].Name].Sub(now) < 500*time.Millisecond && (pm.cfg.Prober.joinOpen(pm.paths[pick].Name, now) || pm.lastChanceLocked(now)) {
			return pick, "no carrier"
		}
	}
	return -1, ""
}

// standbyLocked keeps warm standbys on the paths ahead of the active one
// and the next one down, for a session that has lived or moved enough and
// is not idle; drops the ones not wanted.
func (pm *pathMgr) standbyLocked(now time.Time, live map[string]*subflow, ci int, last time.Time, usable func(Path) bool) {
	s := pm.s
	order := pm.paths
	want := map[string]bool{}
	eligible := len(order) > 1 && !s.closed && now.Sub(last) < StandbyIdle &&
		(now.Sub(pm.opened) >= StandbyAfter || s.sBase+s.rRead >= StandbyBytes)
	if eligible {
		pick := func(i int) {
			if i >= 0 && i < len(order) && i != ci && len(want) < pm.cfg.Tuning.standby() && usable(order[i]) {
				want[order[i].Name] = true
			}
		}
		pick(ci + 1)
		for i := 0; i < ci && i < len(order); i++ {
			pick(i)
		}
	}
	for name := range want {
		if live[name] == nil && pm.dialing[name] == 0 && standbyLive.Load() < MaxStandbyAll {
			standbyLive.Add(1)
			pm.startJoinLocked(order[indexOf(order, name)], joinStandby)
		}
	}
	for _, sf := range s.subs {
		if sf == s.active || sf.dead || sf.retiring || want[sf.path] {
			continue
		}
		if now.Sub(sf.idleSince) < RetireGrace {
			continue // just switched away: let it deliver what it carries
		}
		sf.retiring = true
		go s.kill(sf, errStandbyDrop)
	}
}

func indexOf(paths []Path, name string) int {
	for i, p := range paths {
		if p.Name == name {
			return i
		}
	}
	return -1
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
