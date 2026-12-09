package msess

import (
	"encoding/binary"
	"errors"
	"math"
	"sort"
	"strings"
	"time"
)

// Adaptive aggregate (ModeAdaptive). The ingress decides, per session and
// per subflow, what carries data; the exit follows (fSched).
//
//   - Every session starts light: one carrier on the group's interactive
//     path — the path with the best experience (lowest usual RTT, healthy)
//     — handled like quality (selector.go), with that path first.
//   - A session that keeps moving a lot (bulk) moves, without loss, to a
//     bulk path: the least used healthy path other than the interactive one
//     (stage 1, one carrier, nothing reordered).
//   - A bulk session whose carrier fills up (its queueing delay rises) is
//     spread over every healthy bulk path (stage 2), and over the
//     interactive path too, capped so that the interactive path's queueing
//     delay stays within a small budget: light sessions keep their latency.
//   - A bulk session that goes quiet returns to the interactive path.
//
// Every figure is passive: the probes' RTT against each path's baseline,
// and the bytes this node's sessions move over each path.

// Adaptive tunables (variables so tests can shrink the time scales).
var (
	BulkRate   = float64(256 << 10)     // bytes/s: a session moving this much is busy...
	BulkAfter  = 2 * time.Second        // ...and bulk once busy this long
	BulkFast   = 500 * time.Millisecond // ...or, moving WarmRate, this long while the interactive path is over its budget
	WarmRate   = float64(128 << 10)
	IdleRate   = float64(64 << 10)      // bytes/s: below this a bulk session is quiet...
	IdleAfter  = 4 * time.Second        // ...and light again once quiet this long
	SatAfter   = time.Second            // a stage-1 carrier over SatDelay this long: spread...
	SpreadAfter = 3 * time.Second       // ...or a session bulk this long while another path has room
	// StallGap: a bulk session that left a carrier for a stall leaves the
	// next one for a stall only after this long (paths filled by this
	// node's other bulk sessions all queue; moving among them helps none)
	StallGap = 3 * time.Second
	// The interactive path's queueing budget: max(BudgetMin, BudgetShare ×
	// its baseline). A carrier is saturated above max(SatMin, SatShare ×
	// baseline).
	BudgetMin   = 15 * time.Millisecond
	BudgetShare = 0.25
	SatMin      = 25 * time.Millisecond
	SatShare    = 0.2
	// ICapStep: the interactive path's bulk cap grows by this share of its
	// peak rate (at least ICapMinStep) per CapEvery while within budget.
	ICapStep    = 0.05
	ICapMinStep = float64(32 << 10)
	ICapMin     = float64(32 << 10) // below this the interactive path takes no bulk
	CapEvery    = 500 * time.Millisecond
	// PressureShare: the interactive path is under pressure when this node
	// moves this share of the most it carried over it (or it is over its
	// queueing budget); then warm light sessions leave it, and bulk gets
	// at most PressureShare of its peak minus the light traffic.
	PressureShare = 0.6
	// NoAdaptiveFor: an exit that refused ModeAdaptive is sent ModeBond for
	// this long.
	NoAdaptiveFor = 10 * time.Minute
	// ProtectRatio / ProtectGap: the interactive path is protected when its
	// baseline is below this share of the others' and this much lower
	ProtectRatio = 0.7
	ProtectGap   = 10 * time.Millisecond
)

// errNoAdaptive: the exit predates ModeAdaptive.
var errNoAdaptive = errors.New("msess: exit does not support adaptive sessions")

const refusedBadMode = "bad mode"

// ---------------------------------------------------------------- planner

// adaptivePath: per-path state of the planner (prober lock).
type adaptivePath struct {
	bulkBytes uint64 // bulk-session bytes in the running load window
	bulkRate  float64
	reserved  float64 // bytes/s promised to sessions just moved here...
	resUntil  time.Time
	// the bulk cap of the path as an interactive path
	icap    float64
	icapAt  time.Time
	icapSet bool
	// bulk sessions spread onto it as an interactive path (last seen)
	spread map[*pathMgr]time.Time
	// a session wanted more than its share of icap lately
	wantAt time.Time
}

func (st *probeState) adaptive() *adaptivePath {
	if st.ad == nil {
		st.ad = &adaptivePath{spread: map[*pathMgr]time.Time{}}
	}
	return st.ad
}

// budget: the interactive path's queueing budget for a baseline.
func budget(base time.Duration) time.Duration {
	return max(BudgetMin, time.Duration(BudgetShare*float64(base)))
}

// satDelay: queueing delay above which a carrier counts as full.
func satDelay(base time.Duration) time.Duration {
	return max(SatMin, time.Duration(SatShare*float64(base)))
}

func groupKey(paths []Path) string {
	n := make([]string, len(paths))
	for i, p := range paths {
		n[i] = p.Name
	}
	sort.Strings(n)
	return strings.Join(n, "\x00")
}

// Interactive returns the name of the group's interactive path: the
// usable path with the lowest baseline RTT. The choice sticks until another
// path is clearly better (15% and 5 ms lower) or it stops being usable;
// paths not measured yet keep configuration order.
func (pr *Prober) Interactive(paths []Path, t *Tuning) string {
	if len(paths) == 0 {
		return ""
	}
	pr.mu.Lock()
	defer pr.mu.Unlock()
	now := time.Now()
	key := groupKey(paths)
	if pr.inter == nil {
		pr.inter = map[string]string{}
	}
	prev := pr.inter[key]
	best, bestBase := "", time.Duration(0)
	var prevH PathHealth
	prevOK := false
	for _, p := range paths {
		st := pr.paths[p.Name]
		h := st.healthLocked(now, t)
		if st != nil {
			h.Base = st.recentBaseLocked(now)
		}
		if p.Name == prev {
			prevH, prevOK = h, h.State.Usable() && h.State != HealthUnknown
		}
		if !h.State.Usable() || h.State == HealthUnknown || h.Base <= 0 {
			continue
		}
		if best == "" || h.Base < bestBase {
			best, bestBase = p.Name, h.Base
		}
	}
	pick := prev
	switch {
	case best == "":
		if prev == "" || pr.paths[prev] == nil {
			pick = paths[0].Name
		}
	case !prevOK:
		pick = best
	case best != prev && float64(bestBase) < 0.85*float64(prevH.Base) && prevH.Base-bestBase >= 5*time.Millisecond:
		pick = best
	}
	if len(pr.inter) > 4096 {
		clear(pr.inter)
	}
	pr.inter[key] = pick
	return pick
}

// protected: the interactive path's baseline is clearly below every other
// usable path's (ProtectRatio, and ProtectGap lower) — worth keeping for
// light sessions. Paths about as fast as each other all carry bulk.
func (pr *Prober) protected(inter string, paths []Path, t *Tuning) bool {
	pr.mu.Lock()
	defer pr.mu.Unlock()
	now := time.Now()
	st := pr.paths[inter]
	if st == nil {
		return false
	}
	ib := st.recentBaseLocked(now)
	if ib <= 0 {
		return false
	}
	other := time.Duration(0)
	for _, p := range paths {
		o := pr.paths[p.Name]
		if p.Name == inter || o == nil {
			continue
		}
		b := o.recentBaseLocked(now)
		if b > 0 && !o.healthLocked(now, t).Failed && (other == 0 || b < other) {
			other = b
		}
	}
	return other > 0 && float64(ib) < ProtectRatio*float64(other) && other-ib >= ProtectGap
}

// The RTT that picks and protects the interactive path, and judges bulk
// paths, is the recent usual RTT: the lowest of the health window (a path
// that turned slower for good is judged by what it is now; the health
// baseline remembers half an hour). RecentBase: the fallback window.
var RecentBase = 2 * time.Minute

func (st *probeState) recentBaseLocked(now time.Time) time.Duration {
	// the lowest sample of the health window; older history only when
	// there is none
	var b time.Duration
	for _, s := range st.short {
		if b == 0 || s.rtt < b {
			b = s.rtt
		}
	}
	if b > 0 {
		return b
	}
	return st.baselineLocked(now, RecentBase)
}

// Queue: a path's queueing delay now (its current RTT over its baseline,
// ≥ 0) and its baseline; ok=false without enough samples.
func (pr *Prober) Queue(name string) (q, base time.Duration, ok bool) {
	pr.mu.Lock()
	defer pr.mu.Unlock()
	st := pr.paths[name]
	now := time.Now()
	h := st.healthLocked(now, nil)
	if st != nil {
		h.Base = st.recentBaseLocked(now)
	}
	if h.State == HealthUnknown || h.Base <= 0 || h.Cur <= 0 {
		return 0, h.Base, false
	}
	return max(0, h.Cur-h.Base), h.Base, true
}

// pickBulk: the bulk path for a session moving rate bytes/s — the usable
// candidate (not in skip) with the most room: least of this node's
// traffic (plus what other sessions were just promised) against the most
// it has carried, Good before Slow, then configuration order.
func (pr *Prober) pickBulk(cands []Path, skip map[string]bool, rate float64, t *Tuning, ok func(Path) bool) string {
	// ok takes the prober's lock itself: ask it first
	allowed := map[string]bool{}
	for _, p := range cands {
		if !skip[p.Name] && ok(p) {
			allowed[p.Name] = true
		}
	}
	pr.mu.Lock()
	defer pr.mu.Unlock()
	now := time.Now()
	best, bestScore := "", math.Inf(1)
	for _, p := range cands {
		if !allowed[p.Name] {
			continue
		}
		st := pr.paths[p.Name]
		if st == nil {
			continue
		}
		h := st.healthLocked(now, t)
		if h.Failed {
			continue
		}
		ad := st.adaptive()
		load := st.loadRateLocked(now)
		if now.Before(ad.resUntil) {
			load += ad.reserved
		}
		peak := max(st.peakRate, float64(1<<20))
		score := load / peak
		switch h.State {
		case HealthSlow:
			score += 0.5
		case HealthBad: // loaded by this node (ok let it through)
			score += 1
		}
		if score < bestScore-0.05 {
			best, bestScore = p.Name, score
		}
	}
	if best != "" {
		ad := pr.paths[best].adaptive()
		if !now.Before(ad.resUntil) {
			ad.reserved = 0
		}
		ad.reserved += max(rate, BulkRate)
		ad.resUntil = now.Add(3 * time.Second)
	}
	return best
}

// iCap: the bulk rate one spread session may put on the interactive path
// name (bytes/s; 0 = none). share is the user's limit in percent of the
// path's peak (0 = automatic: the queueing budget alone, <0 = none). The
// path's cap follows its queueing delay: halved above the budget, grown
// while well within it and some session wants more; it is divided among
// the sessions spread onto the path.
func (pr *Prober) iCap(name string, pm *pathMgr, share int, wantMore bool) float64 {
	if share < 0 {
		return 0
	}
	pr.mu.Lock()
	defer pr.mu.Unlock()
	st := pr.paths[name]
	if st == nil {
		return 0
	}
	now := time.Now()
	ad := st.adaptive()
	ad.spread[pm] = now
	n := 0
	for k, at := range ad.spread {
		if now.Sub(at) > 2*time.Second {
			delete(ad.spread, k)
			continue
		}
		n++
	}
	if wantMore {
		ad.wantAt = now
	}
	peak := st.peakRate
	limit := math.Inf(1)
	if share > 0 {
		limit = max(peak, float64(256<<10)) * float64(share) / 100
	}
	if !ad.icapSet {
		ad.icap, ad.icapSet, ad.icapAt = min(limit, max(0.25*peak, 4*ICapMinStep)), true, now
	}
	if now.Sub(ad.icapAt) >= CapEvery {
		ad.icapAt = now
		h := st.healthLocked(now, nil)
		h.Base = st.recentBaseLocked(now)
		q := h.Cur - h.Base
		switch b := budget(h.Base); {
		case h.State == HealthUnknown || h.Base <= 0:
		case !h.State.Usable() || h.Failed || q > b:
			ad.icap /= 2
		case q < b/2 && now.Sub(ad.wantAt) < 2*time.Second:
			ad.icap += max(ICapMinStep, ICapStep*peak)
		}
		ad.icap = min(ad.icap, limit)
	}
	// never more than what the light traffic leaves below the pressure mark
	light := max(0, st.loadRateLocked(now)-ad.bulkRate)
	room := PressureShare*peak - light
	if ad.icap > room {
		ad.icap = max(0, room)
	}
	if ad.icap < ICapMin || n == 0 {
		return 0
	}
	return ad.icap / float64(n)
}

// pressure: the interactive path is over its queueing budget, or this
// node moves PressureShare of the most it carried over it.
func (pr *Prober) pressure(name string) bool {
	pr.mu.Lock()
	defer pr.mu.Unlock()
	st := pr.paths[name]
	if st == nil {
		return false
	}
	now := time.Now()
	h := st.healthLocked(now, nil)
	h.Base = st.recentBaseLocked(now)
	if h.State != HealthUnknown && h.Base > 0 && h.Cur-h.Base > budget(h.Base) {
		return true
	}
	return st.peakRate >= float64(256<<10) && st.loadRateLocked(now) >= PressureShare*st.peakRate
}

// noAdaptive: exit refused ModeAdaptive within NoAdaptiveFor.
func (pr *Prober) noAdaptive(exit string) bool {
	pr.mu.Lock()
	defer pr.mu.Unlock()
	at, ok := pr.legacyAdaptive[exit]
	return ok && time.Since(at) < NoAdaptiveFor
}

func (pr *Prober) markNoAdaptive(exit string) {
	pr.mu.Lock()
	defer pr.mu.Unlock()
	if pr.legacyAdaptive == nil {
		pr.legacyAdaptive = map[string]time.Time{}
	}
	pr.legacyAdaptive[exit] = time.Now()
}

// ---------------------------------------------------------------- session

// adaptState: one client session's adaptive state (pm.mu).
type adaptState struct {
	stage    int    // 0 light, 1 one bulk carrier, 2 spread
	inter    string // the group's interactive path
	interAt  time.Time
	moved    uint64 // payload bytes moved (both directions) at movedAt
	movedAt  time.Time
	rate     float64 // bytes/s, smoothed
	busyFrom time.Time
	warmFrom time.Time // moving WarmRate since
	idleFrom time.Time
	stageAt  time.Time
	satFrom  time.Time
	snap     map[string]uint64 // pathBytes at the last load report
	hotAt    time.Time
	stallAt  time.Time // last move for a stall
	// protect: the interactive path is clearly faster than the others
	// (Protected); otherwise it is just one more bulk path
	protect bool
	// stage 1 carrier being joined, and whether the old one's in-flight
	// data is to be resent on it
	pending        string
	pendingRequeue bool
	escalate       int // times the session went bulk (diagnostics)
}

// Stage names for the live view.
const (
	StageLight  = "light"
	StageBulk   = "bulk"
	StageSpread = "spread"
)

func (a *adaptState) stageName() string {
	return [...]string{StageLight, StageBulk, StageSpread}[a.stage]
}

// schedLocked sets what sf carries and tells the exit (client side).
// requeue: resend what sf has in flight on the other carriers.
func (s *session) schedLocked(sf *subflow, carry bool, capRate float64, requeue bool) {
	sf.carry = carry
	if capRate <= 0 {
		capRate = 0
	}
	capRate = math.Min(capRate, math.MaxUint32)
	sf.capRate = capRate
	if !carry && requeue {
		for _, sp := range sf.infl {
			s.requeueLocked(sp)
		}
		sf.infl = nil
	}
	if !carry {
		sf.idleSince = time.Now()
	}
	var limit int64
	if sf.gate != nil {
		limit = sf.gate.limit.Load()
	}
	changed := !sf.told || sf.toldCarry != carry || requeue && !carry ||
		math.Abs(sf.toldCap-capRate) > 0.1*math.Max(sf.toldCap, capRate) ||
		sf.toldGate != sf.gateToken || math.Abs(float64(sf.toldLimit-limit)) > 0.1*float64(max(sf.toldLimit, limit))
	if changed && !sf.dead {
		var p [17]byte
		if carry {
			p[0] |= schedCarry
		}
		if requeue && !carry {
			p[0] |= schedRequeue
		}
		binary.BigEndian.PutUint32(p[1:], uint32(capRate))
		binary.BigEndian.PutUint64(p[5:], sf.gateToken)
		binary.BigEndian.PutUint32(p[13:], uint32(min(limit, math.MaxUint32)))
		sf.queueCtrl(fSched, p[:])
		sf.toldCarry, sf.toldCap, sf.told = carry, capRate, true
		sf.toldGate, sf.toldLimit = sf.gateToken, limit
	}
	s.cond.Broadcast()
}

// adaptiveOrder: the group with its interactive path first, the others
// in configuration order.
func adaptiveOrder(group []Path, inter string) []Path {
	out := make([]Path, 0, len(group))
	for _, p := range group {
		if p.Name == inter {
			out = append(out, p)
		}
	}
	for _, p := range group {
		if p.Name != inter {
			out = append(out, p)
		}
	}
	return out
}

// evalAdaptiveLocked is the adaptive path manager step (pm.mu and s.mu).
func (pm *pathMgr) evalAdaptiveLocked(now time.Time) {
	s := pm.s
	pr := pm.cfg.Prober
	tn := &pm.cfg.Tuning
	a := pm.ad
	if a == nil {
		a = &adaptState{stageAt: now, movedAt: now, snap: map[string]uint64{}}
		pm.ad = a
	}
	// the interactive path, re-checked now and then (light sessions follow)
	if now.Sub(a.interAt) >= 5*time.Second || a.inter == "" {
		a.interAt = now
		if in := pr.Interactive(pm.paths, tn); in != "" && in != a.inter {
			a.inter = in
			pm.paths = adaptiveOrder(pm.paths, in)
		}
		a.protect = pr.protected(a.inter, pm.paths, tn)
	}
	// the session's rate and its bytes per path (the paths' load)
	moved := s.sBase + s.rRead
	if s.packet {
		moved = 0
		for _, v := range s.pathBytes {
			moved += v
		}
	}
	if d := now.Sub(a.movedAt); d >= 250*time.Millisecond {
		inst := float64(moved-a.moved) / d.Seconds()
		a.rate = 0.5*a.rate + 0.5*inst
		a.moved, a.movedAt = moved, now
		if a.rate >= BulkRate {
			if a.busyFrom.IsZero() {
				a.busyFrom = now
			}
		} else if inst < BulkRate/2 {
			a.busyFrom = time.Time{}
		}
		if a.rate >= WarmRate {
			if a.warmFrom.IsZero() {
				a.warmFrom = now
			}
		} else if inst < WarmRate/2 {
			a.warmFrom = time.Time{}
		}
		if a.rate < IdleRate {
			if a.idleFrom.IsZero() {
				a.idleFrom = now
			}
		} else {
			a.idleFrom = time.Time{}
		}
		for k, v := range s.pathBytes {
			if dv := v - a.snap[k]; dv > 0 {
				pr.Load(k, dv)
				if a.stage > 0 {
					pr.loadBulk(k, dv)
				}
			}
			a.snap[k] = v
		}
	}
	last := s.lastData
	if s.packet && s.lastDgram.After(last) {
		last = s.lastDgram
	}
	if now.Sub(last) < HotFor && now.Sub(a.hotAt) > 5*time.Second {
		a.hotAt = now
		pr.Hot(pm.paths)
	}
	pm.gatesLocked()
	busyFor := time.Duration(0)
	if !a.busyFrom.IsZero() {
		busyFor = now.Sub(a.busyFrom)
	}
	quiet := !a.idleFrom.IsZero() && now.Sub(a.idleFrom) >= IdleAfter
	live := pm.livePathsLocked()
	ready := func(p Path) bool { return pm.readyLocked(p.Name, now) }
	// a bulk path's RTT and loss under this node's own traffic say little:
	// a path it carries over is unusable only once it failed (a stall shows
	// on the carrier)
	healthy := func(p Path) bool {
		h := pr.HealthFor(p.Name, tn)
		return ready(p) && !h.Failed && (h.State.Usable() || pr.carrying(p.Name) || pr.recentOK(p.Name, tn))
	}
	bulkCands := func() bool {
		for _, p := range pm.paths {
			if p.Name != a.inter && healthy(p) {
				return true
			}
		}
		return false
	}

	switch a.stage {
	case 0:
		pm.evalSelectorLocked(now)
		if len(pm.paths) < 2 || s.closed {
			return
		}
		warm := !a.warmFrom.IsZero() && now.Sub(a.warmFrom) >= BulkFast
		if busyFor >= BulkAfter || a.protect && warm && pr.pressure(a.inter) {
			if bulkCands() {
				pm.toBulkLocked(now, live, healthy, "bulk")
			}
		}
	case 1:
		act := s.active
		if act != nil && act.dead {
			act = nil
		}
		if quiet || s.closed {
			pm.toLightLocked(now, live, "quiet")
			return
		}
		bad := act == nil
		why := "no carrier"
		if act != nil {
			h := pr.HealthFor(act.path, tn)
			switch {
			case now.Sub(a.stallAt) >= StallGap && bulkStuckLocked(act, now, tn.stuckMin(), h.Cur),
				now.Sub(a.stallAt) >= time.Second && act.overdueLocked(now):
				// the only carrier stopped answering: move now, not at its
				// death seconds later
				bad, why = true, "stalled"
				a.stallAt = now
				pr.MarkStalled(act.path)
			case h.Failed || h.State == HealthBad && !h.Masked && !pr.carrying(act.path):
				bad, why = true, "unusable"
			}
		}
		if bad {
			if act != nil {
				pm.backoff[act.path] = now.Add(time.Second)
			}
			// another bulk path; with none, a live carrier keeps the
			// session (the interactive path is not a bulk fallback)
			if !pm.toBulkLocked(now, live, healthy, why) && (act == nil || why == "stalled") {
				pm.toLightLocked(now, live, why)
			}
			return
		}
		if act.path == a.inter && a.protect {
			// the carrier was still joining when this was decided, or the
			// interactive path is the only healthy one: try again
			if now.Sub(a.stageAt) > 2*time.Second && bulkCands() {
				pm.toBulkLocked(now, live, healthy, "bulk")
			}
			return
		}
		q, base, ok := pr.Queue(act.path)
		if ok && q > satDelay(base) {
			if a.satFrom.IsZero() {
				a.satFrom = now
			}
		} else {
			a.satFrom = time.Time{}
		}
		// datagram flows are never spread (no reordering of a UDP flow)
		full := !a.satFrom.IsZero() && now.Sub(a.satFrom) >= SatAfter ||
			now.Sub(a.stageAt) >= SpreadAfter && busyFor >= SpreadAfter
		if !s.packet && full && pm.spareLocked(act.path, healthy) {
			a.stage, a.stageAt, a.satFrom = 2, now, time.Time{}
			pm.noteLocked(LiveEvent{At: now, Kind: "spread", From: act.path, Why: "full"})
			pm.cfg.Logf("[msess] %s: aggregate spread from %s (%.1f MB/s)", s.sidShort(), act.path, a.rate/1e6)
			pm.spreadLocked(now, live, healthy)
		}
		pm.retireIdleLocked(now)
	case 2:
		if quiet || s.closed {
			pm.toLightLocked(now, live, "quiet")
			return
		}
		pm.spreadLocked(now, live, healthy)
		pm.retireIdleLocked(now)
	}
}

// spareLocked: a healthy bulk path other than cur has room — it is not
// queueing and carries well below the most it has carried.
func (pm *pathMgr) spareLocked(cur string, healthy func(Path) bool) bool {
	pr := pm.cfg.Prober
	for _, p := range pm.paths {
		if p.Name == cur || p.Name == pm.ad.inter && pm.ad.protect || !healthy(p) {
			continue
		}
		if q, base, ok := pr.Queue(p.Name); ok && q >= satDelay(base) {
			continue
		}
		if pr.roomy(p.Name) {
			return true
		}
	}
	return false
}

// recentOK: the path's RTT now is within the latency limit of its recent
// usual RTT (RecentBase) — usable for bulk although the half-hour
// baseline remembers it faster.
func (pr *Prober) recentOK(name string, t *Tuning) bool {
	pr.mu.Lock()
	defer pr.mu.Unlock()
	st := pr.paths[name]
	if st == nil {
		return false
	}
	now := time.Now()
	h := st.healthLocked(now, t)
	rb := st.recentBaseLocked(now)
	return !h.Failed && rb > 0 && h.Cur > 0 && float64(h.Cur) <= t.badRatio()*float64(rb)+float64(t.badExtra())
}

// carrying: this node moves traffic over the path now.
func (pr *Prober) carrying(name string) bool {
	pr.mu.Lock()
	defer pr.mu.Unlock()
	st := pr.paths[name]
	return st != nil && st.loadRateLocked(time.Now()) >= PathCarryRate
}

// roomy: this node moves less than half of the most the path carried
// lately (a path never loaded counts as roomy).
func (pr *Prober) roomy(name string) bool {
	pr.mu.Lock()
	defer pr.mu.Unlock()
	st := pr.paths[name]
	if st == nil {
		return false
	}
	return st.peakRate < float64(256<<10) || st.loadRateLocked(time.Now()) < 0.5*st.peakRate
}

// toBulkLocked moves the session onto the best bulk path (stage 1): at
// once when a subflow is up there, else after its join. false: no bulk
// path to go to.
func (pm *pathMgr) toBulkLocked(now time.Time, live map[string]*subflow, healthy func(Path) bool, why string) bool {
	s, a := pm.s, pm.ad
	skip := map[string]bool{}
	if a.protect {
		skip[a.inter] = true
	}
	if s.active != nil && a.stage > 0 && why != "bulk" {
		skip[s.active.path] = true
	}
	target := pm.cfg.Prober.pickBulk(pm.paths, skip, a.rate, &pm.cfg.Tuning, healthy)
	if target == "" {
		return false
	}
	cur := ""
	if s.active != nil {
		cur = s.active.path
	}
	if a.stage == 0 {
		a.escalate++
	}
	a.stage, a.stageAt, a.satFrom = 1, now, time.Time{}
	// one carrier from now on: the others stop (a carrier left for a fault
	// resends what it has in flight)
	requeue := why != "bulk"
	sf := live[target]
	for _, o := range s.subs {
		if o.dead || o.path == target || !o.carry || sf == nil && o == s.active {
			continue
		}
		s.schedLocked(o, false, 0, requeue && (o == s.active || !pm.cfg.Prober.HealthFor(o.path, &pm.cfg.Tuning).State.Usable()))
	}
	if sf != nil {
		pm.noteLocked(LiveEvent{At: now, Kind: "switch", From: cur, To: target, Why: why})
		pm.cfg.Logf("[msess] %s: aggregate %s → %s (%s)", s.sidShort(), orDash(cur), target, why)
		pm.lastSwitch = now
		s.switchKeepLocked(sf, requeue)
		return true
	}
	if pm.dialing[target] == 0 {
		pm.noteLocked(LiveEvent{At: now, Kind: "switch", From: cur, To: target, Why: why})
		pm.cfg.Logf("[msess] %s: aggregate %s → %s (%s, joining)", s.sidShort(), orDash(cur), target, why)
		pm.lastSwitch, pm.lastJoin = now, now
		a.pending, a.pendingRequeue = target, requeue
		pm.startJoinLocked(pathByName(pm.paths, target), joinSwitch)
	}
	return true
}

// toLightLocked returns the session to its interactive path (stage 0).
func (pm *pathMgr) toLightLocked(now time.Time, live map[string]*subflow, why string) {
	s, a := pm.s, pm.ad
	if a.stage == 0 {
		return
	}
	requeue := why != "quiet"
	a.pending = ""
	from := a.stageName()
	a.stage, a.stageAt, a.satFrom = 0, now, time.Time{}
	a.busyFrom = time.Time{}
	pm.cfg.Logf("[msess] %s: aggregate %s → light (%s)", s.sidShort(), from, why)
	pm.noteLocked(LiveEvent{At: now, Kind: "light", Why: why})
	target := live[a.inter]
	if target != nil && !pm.cfg.Prober.HealthFor(a.inter, &pm.cfg.Tuning).State.Usable() {
		target = nil
	}
	if target == nil {
		// stay on the current carrier; the selector moves up once the
		// interactive path is usable (and joins it)
		for _, sf := range s.subs {
			if sf.carry && sf != s.active && !sf.dead {
				s.schedLocked(sf, false, 0, false)
			}
		}
		if s.active != nil && !s.active.dead {
			s.schedLocked(s.active, true, 0, false)
		}
		pm.lastEval = time.Time{}
		return
	}
	for _, sf := range s.subs {
		if sf.carry && sf != target && sf != s.active && !sf.dead {
			s.schedLocked(sf, false, 0, requeue)
		}
	}
	pm.lastSwitch = now
	s.switchKeepLocked(target, requeue)
}

// spreadLocked keeps a spread session on every healthy bulk path and on
// the interactive path within its cap (stage 2).
func (pm *pathMgr) spreadLocked(now time.Time, live map[string]*subflow, healthy func(Path) bool) {
	s, a := pm.s, pm.ad
	pr := pm.cfg.Prober
	tn := &pm.cfg.Tuning
	want := map[string]float64{} // path → cap (0 = none)
	for _, p := range pm.paths {
		if p.Name == a.inter && a.protect || !healthy(p) {
			continue
		}
		if sf := live[p.Name]; sf != nil && bulkStuckLocked(sf, now, tn.stuckMin(), pr.HealthFor(p.Name, tn).Cur) {
			continue
		}
		want[p.Name] = 0
	}
	if len(want) == 0 {
		// no bulk path left: back to one carrier (the interactive path, or
		// whatever stage 1 finds)
		if !pm.toBulkLocked(now, live, healthy, "unusable") {
			pm.toLightLocked(now, live, "unusable")
		}
		return
	}
	// the interactive path within its cap: offered when it is healthy and
	// the session would use more than it gets elsewhere
	if in := pathByName(pm.paths, a.inter); a.protect && in.Name != "" && healthy(in) {
		sf := live[a.inter]
		_ = sf
		if c := pr.iCap(a.inter, pm, tn.interactiveShare(), true); c > 0 {
			want[a.inter] = c
		}
	}
	var carriers []*subflow
	for _, sf := range s.subs {
		if sf.dead {
			continue
		}
		c, ok := want[sf.path]
		switch {
		case !ok && sf.carry:
			stuck := bulkStuckLocked(sf, now, tn.stuckMin(), pr.HealthFor(sf.path, tn).Cur)
			s.schedLocked(sf, false, 0, stuck || !healthy(pathByName(pm.paths, sf.path)))
		case ok:
			if !sf.carry || sf.capRate != c {
				s.schedLocked(sf, true, c, false)
			}
			carriers = append(carriers, sf)
		}
	}
	for name := range want {
		if live[name] == nil && pm.dialing[name] == 0 && pm.readyLocked(name, now) && now.Sub(pm.lastJoin) >= 200*time.Millisecond {
			pm.lastJoin = now
			pm.startJoinLocked(pathByName(pm.paths, name), joinSpare)
		}
	}
	// the ACK carrier: the uncapped carrier with the lowest RTT
	var best *subflow
	for _, sf := range carriers {
		if sf.capRate > 0 {
			continue
		}
		if best == nil || sf.srtt > 0 && (best.srtt == 0 || sf.srtt < best.srtt) {
			best = sf
		}
	}
	if best != nil {
		s.active = best
	}
	if len(carriers) == 0 && s.active != nil && !s.active.dead {
		s.schedLocked(s.active, true, 0, false) // never leave the session without a carrier
	}
}

// retireIdleLocked drops subflows that carry nothing and are not wanted:
// the interactive path's subflow stays (the way back), one more at most.
func (pm *pathMgr) retireIdleLocked(now time.Time) {
	s, a := pm.s, pm.ad
	kept := 0
	for _, sf := range s.subs {
		if sf.dead || sf.retiring || sf.carry || sf == s.active {
			continue
		}
		if sf.path == a.inter && kept == 0 {
			kept++
			continue
		}
		if now.Sub(sf.idleSince) < RetireGrace || len(sf.infl) > 0 {
			continue
		}
		sf.retiring = true
		go s.kill(sf, errStandbyDrop)
	}
}

// gatesLocked puts every subflow behind its path's gate, telling the exit
// of changes: the protected interactive path's within its queueing budget,
// the others' within a bulk queue (BulkQueue) — so this node's sessions
// together never queue seconds of data on a path; what waits, waits in
// each session's buffer, for whichever path has room.
func (pm *pathMgr) gatesLocked() {
	s, a := pm.s, pm.ad
	pr := pm.cfg.Prober
	type gt struct {
		g     *gate
		token uint64
	}
	got := map[string]gt{}
	for _, sf := range s.subs {
		if sf.dead {
			continue
		}
		if s.packet {
			if sf.gate != nil {
				sf.setGateLocked(nil, 0)
				s.schedLocked(sf, sf.carry, sf.capRate, false)
			}
			continue
		}
		x, ok := got[sf.path]
		if !ok {
			inter := a.protect && sf.path == a.inter
			x = gt{pr.gateFor(sf.path, inter), gateToken(sf.path)}
			x.g.limit.Store(pr.gateLimit(sf.path, inter))
			got[sf.path] = x
		}
		sf.setGateLocked(x.g, x.token)
		s.schedLocked(sf, sf.carry, sf.capRate, false) // sends only what changed
	}
}

// BulkQueue: the queue a bulk path's gate allows (at least; or half its
// baseline).
var BulkQueue = 100 * time.Millisecond

// gateLimit: a path's in-flight bound — its peak rate over its baseline
// plus the queueing budget (interactive) or the bulk queue.
func (pr *Prober) gateLimit(name string, inter bool) int64 {
	pr.mu.Lock()
	defer pr.mu.Unlock()
	st := pr.paths[name]
	if st == nil {
		return 256 << 10
	}
	h := st.healthLocked(time.Now(), nil)
	h.Base = st.recentBaseLocked(time.Now())
	if h.Base <= 0 {
		return 256 << 10
	}
	rate := max(st.peakRate, float64(256<<10))
	q := budget(h.Base)
	if !inter {
		rate = max(st.peakRate, float64(1<<20))
		q = max(BulkQueue, h.Base/2)
	}
	return max(int64(48<<10), int64(rate*(h.Base+q).Seconds()))
}

// bulkStuckLocked: like stuckLocked, but a bulk carrier's PINGs queue
// behind its own data in flight and behind the path's queue (other bulk
// sessions; cur: the path's probe RTT now): those waits are allowed for.
func bulkStuckLocked(sf *subflow, now time.Time, floor, cur time.Duration) bool {
	lim := max(floor, 4*sf.minRTT, 2*cur)
	if sf.rate > 0 {
		lim += time.Duration(2 * float64(sf.inflight()) / sf.rate * float64(time.Second))
	}
	var oldest time.Time
	for _, r := range sf.pings {
		if oldest.IsZero() || r.at.Before(oldest) {
			oldest = r.at
		}
	}
	return !oldest.IsZero() && now.Sub(oldest) > lim
}

func pathByName(paths []Path, name string) Path {
	for _, p := range paths {
		if p.Name == name {
			return p
		}
	}
	return Path{}
}

// loadBulk records bytes a bulk session moved over the path.
func (pr *Prober) loadBulk(name string, n uint64) {
	pr.mu.Lock()
	defer pr.mu.Unlock()
	if st := pr.paths[name]; st != nil {
		st.adaptive().bulkBytes += n
	}
}
