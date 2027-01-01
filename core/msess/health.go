package msess

import (
	"math"
	"slices"
	"sort"
	"time"
)

// Path health: the selector keeps a
// session on the first usable path in configuration order. Each path is
// judged against its own long-term baseline only, never against the other
// paths, and in two levels: Slow ("worse than usual" — evening congestion)
// keeps carrying; only Bad ("unusable": stalled, lossy, or several times
// slower than usual) makes the selector move down the list. So a congested
// evening does not push every session onto the last path.

// Health is a path's state as the prober sees it.
type Health uint8

const (
	HealthUnknown Health = iota // too few samples yet (usable)
	HealthGood
	HealthSlow // worse than usual, still usable
	HealthBad  // unusable: failed, stalled or far off its baseline
)

func (h Health) String() string {
	return [...]string{"unknown", "good", "slow", "bad"}[h]
}

// While this node's sessions load a path heavily (PathLoadRate), its RTT
// rises and its probes are delayed and dropped by the queue they fill
// themselves: then RTT and loss make the path at most Slow (Masked) — only
// failed probes, stalled data, or a delay step under the load (selector)
// count. A lossy path that carries little is still told apart.

// Usable: the selector may put data on the path.
func (h Health) Usable() bool { return h != HealthBad }

// Health tunables (variables so tests can shrink them).
var (
	ProbeHot        = 300 * time.Millisecond // probe interval of paths a live session uses
	ProbeHotTimeout = time.Second            // a hot probe PING unanswered this long (or 3 × its RTT) fails the path
	HotFor          = 30 * time.Second       // a session's paths stay hot this long after it moved data
	HealthWindow    = 20 * time.Second       // samples judged for the current state
	BaselineWindow  = 30 * time.Minute       // the baseline: lowest of per-minute low percentiles
	// Bad: median RTT above BadRatio × baseline + BadExtra, or this share
	// of samples delayed like a retransmission (a lost PING or PONG; at
	// least two such events). Only part of a path's packet loss hits a
	// probe, so the share is well below the loss rate.
	BadRatio  = 2.0
	BadExtra  = 50 * time.Millisecond
	BadSpikes = 0.10
	// Slow: above SlowRatio × baseline + SlowExtra, or SlowSpikes.
	SlowRatio  = 1.3
	SlowExtra  = 20 * time.Millisecond
	SlowSpikes = 0.04
	// SettleSpikes: a new session avoids a path losing this much (at least
	// two events), and for HealthWindow after; a live one, whose transfer
	// the retransmissions cover, stays up to BadSpikes.
	SettleSpikes = 0.03
	// PathLoadRate: bytes/s this node moves over a path that make it loaded.
	PathLoadRate = float64(1 << 20)
	// PathCarryRate: from this rate, and CarryShare of the highest rate the
	// path carried lately (PeakDecay), the path carries this node's traffic
	// near its capacity — its probe samples may queue behind it and are
	// not judged for loss. A small flow on a fast path is still judged.
	PathCarryRate = float64(64 << 10)
	CarryShare    = 0.25
	PeakDecay     = 10 * time.Minute
)

type rttSample struct {
	at    time.Time
	rtt   time.Duration
	carry bool // taken while the path carried this node's traffic
}

// minuteLow is one minute's low RTT (its 10th percentile).
type minuteLow struct {
	minute int64
	low    time.Duration
}

// PathHealth is a path's state and the figures behind it.
type PathHealth struct {
	State Health
	Base  time.Duration // long-term baseline
	Cur   time.Duration // median of the last three samples
	Spike float64       // share of retransmission-like samples in HealthWindow
	// Usable: how long the path has been continuously usable (0 if not).
	Usable time.Duration
	// Failed: Bad because probes fail or stopped answering (not merely slow).
	Failed bool
	// ByLoss: Bad while it answers as fast as usual in between. Two
	// retransmissions close together also raise Cur, and one lost again
	// fails a probe; a path that got slower stays up, one that failed stays
	// silent.
	ByLoss bool
	// Lossy: losing at least SettleSpikes now or within HealthWindow.
	Lossy bool
	// Loaded: this node moves PathLoadRate over the path; Masked: it would
	// be Bad by RTT or loss alone, which the load may explain.
	Loaded, Masked bool
	events         int
}

// Settled: a path for a new session — usable continuously for at least d
// and not losing much (or not measured yet). A path that keeps turning Bad
// never settles.
func (h PathHealth) Settled(d time.Duration) bool {
	return h.State == HealthUnknown || h.State.Usable() && h.Usable >= d && !h.Lossy
}

// gapLimit: no sample for this long after one taken at last is a stall
// (the hot limit only once the path was probed hot by then).
func (st *probeState) gapLimit(now, last time.Time) time.Duration {
	if st.hot(now) && !last.Before(st.hotSince) {
		return st.hotTimeout() + ProbeHot + 200*time.Millisecond
	}
	return 2*ProbeEvery + DeadMin
}

func (st *probeState) hot(now time.Time) bool { return now.Before(st.hotUntil) }

// hotTimeout: a hot PING unanswered this long fails the path — room for
// a retransmission on a long path.
func (st *probeState) hotTimeout() time.Duration {
	t := max(ProbeHotTimeout, 3*st.srtt)
	if st.carrying(time.Now()) {
		t *= 2 // behind the queue its own traffic fills
	}
	return t
}

func (st *probeState) loaded(now time.Time) bool   { return now.Before(st.loadedUntil) }
func (st *probeState) carrying(now time.Time) bool { return now.Before(st.carryUntil) }

// Load records bytes a session moved over the path.
func (pr *Prober) Load(name string, n uint64) {
	if n == 0 {
		return
	}
	pr.mu.Lock()
	defer pr.mu.Unlock()
	st := pr.paths[name]
	if st == nil {
		return
	}
	now := time.Now()
	if st.loadAt.IsZero() {
		st.loadAt = now
	}
	st.loadBytes += n
	if d := now.Sub(st.loadAt); d >= 500*time.Millisecond {
		rate := float64(st.loadBytes) / d.Seconds()
		st.loadRate = rate
		if st.ad != nil {
			st.ad.bulkRate = float64(st.ad.bulkBytes) / d.Seconds()
			st.ad.bulkBytes = 0
		}
		st.peakRate = max(rate, st.peakRate*math.Exp(-d.Seconds()/PeakDecay.Seconds()))
		if rate >= PathLoadRate {
			st.loadedUntil = now.Add(2 * time.Second)
		}
		if rate >= PathCarryRate && rate >= CarryShare*st.peakRate {
			st.carryUntil = now.Add(2 * time.Second)
		}
		st.loadBytes, st.loadAt = 0, now
	}
}

// loadRateLocked: this node's bytes/s over the path lately (0 once nothing
// was reported for a while).
func (st *probeState) loadRateLocked(now time.Time) float64 {
	if now.Sub(st.loadAt) > 1500*time.Millisecond {
		return 0
	}
	return st.loadRate
}

// addSampleLocked records one RTT sample (prober lock held).
func (st *probeState) addSampleLocked(now time.Time, rtt time.Duration) {
	if n := len(st.short); n > 0 && now.Sub(st.short[n-1].at) > st.gapLimit(now, st.short[n-1].at) {
		st.lastBad = now // samples stopped for a while: usable from now on
	}
	if st.firstAt.IsZero() {
		st.firstAt = now
	}
	st.short = append(st.short, rttSample{now, rtt, st.carrying(now)})
	k := 0
	for k < len(st.short) && now.Sub(st.short[k].at) > HealthWindow {
		k++
	}
	if k > 0 {
		st.short = append(st.short[:0], st.short[k:]...)
	}
	// per-minute low percentile for the baseline
	m := now.Unix() / 60
	if m != st.minute && len(st.minuteRTT) > 0 {
		st.mins = append(st.mins, minuteLow{st.minute, lowPct(st.minuteRTT)})
		st.minuteRTT = st.minuteRTT[:0]
		keep := now.Add(-MaxBaselineWindow).Unix() / 60
		j := 0
		for j < len(st.mins) && st.mins[j].minute < keep {
			j++
		}
		if j > 0 {
			st.mins = append(st.mins[:0], st.mins[j:]...)
		}
	}
	st.minute = m
	st.minuteRTT = append(st.minuteRTT, rtt)
	// each Tuning's view of the path (the default one always)
	st.viewLocked(Tuning{}, now)
	for k, v := range st.views {
		if k != (Tuning{}) && now.Sub(v.used) > viewIdle {
			delete(st.views, k)
			continue
		}
		h := st.judgeLocked(now, &k, v)
		if h.State == HealthBad {
			v.lastBad = now
		}
		if h.events >= 2 && h.Spike >= k.settleSpikes() && !h.Loaded {
			v.lossyAt = now
		}
	}
}

func lowPct(v []time.Duration) time.Duration {
	c := append([]time.Duration(nil), v...)
	sort.Slice(c, func(i, j int) bool { return c[i] < c[j] })
	return c[len(c)/10]
}

func median(v []time.Duration) time.Duration {
	c := append([]time.Duration(nil), v...)
	sort.Slice(c, func(i, j int) bool { return c[i] < c[j] })
	return c[len(c)/2]
}

// baselineLocked: the lowest per-minute low over window, including the
// running minute (enough history: congestion that lasts the whole window
// still counts as slow; less: the running samples only).
func (st *probeState) baselineLocked(now time.Time, window time.Duration) time.Duration {
	var b time.Duration
	from := now.Add(-window).Unix() / 60
	for _, m := range st.mins {
		if m.minute < from {
			continue
		}
		if b == 0 || m.low < b {
			b = m.low
		}
	}
	if len(st.minuteRTT) > 0 {
		if l := lowPct(st.minuteRTT); b == 0 || l < b {
			b = l
		}
	}
	for _, s := range st.short {
		if b == 0 || s.rtt < b {
			b = s.rtt
		}
	}
	return b
}

// healthLocked computes the path's state as Tuning t judges it (prober
// lock held; nil t = defaults).
func (st *probeState) healthLocked(now time.Time, t *Tuning) PathHealth {
	if st == nil {
		return PathHealth{State: HealthBad, Failed: true}
	}
	return st.judgeLocked(now, t, st.viewLocked(t.key(), now))
}

func (st *probeState) judgeLocked(now time.Time, t *Tuning, v *healthView) PathHealth {
	if st == nil {
		return PathHealth{State: HealthBad, Failed: true}
	}
	if st.fails > 0 {
		return st.failedLocked(now, t, v)
	}
	n := len(st.short)
	if n == 0 {
		return PathHealth{State: HealthUnknown}
	}
	if now.Sub(st.short[n-1].at) > st.gapLimit(now, st.short[n-1].at) && !now.Before(st.pingDue) {
		// no sample for long, and no PING still waiting within its timeout
		return st.failedLocked(now, t, v)
	}
	// a gated path (adaptive.go) queues only what this node's gate lets
	// through: its RTT under this node's traffic is this node's doing
	gated := now.Before(st.gatedUntil) && st.loadRateLocked(now) >= PathCarryRate
	h := PathHealth{Base: st.baselineLocked(now, t.baselineWindow()), Loaded: st.loaded(now) || gated}
	var last []time.Duration
	for _, s := range st.short[max(0, n-3):] {
		last = append(last, s.rtt)
	}
	h.Cur = median(last)
	h.Spike, h.events = st.lossLocked()
	far := t.badRatio()*float64(h.Base) + float64(t.badExtra())
	switch {
	case n < 3:
		h.State = HealthUnknown
	case float64(h.Cur) > far || h.events >= 2 && h.Spike >= t.badSpikes():
		h.State = HealthBad
	case float64(h.Cur) > SlowRatio*float64(h.Base)+float64(SlowExtra) || h.Spike >= SlowSpikes:
		h.State = HealthSlow
	default:
		h.State = HealthGood
	}
	if h.State == HealthBad && h.Loaded {
		h.State, h.Masked = HealthSlow, true
	}
	if h.State != HealthBad {
		from := st.firstAt
		for _, b := range []time.Time{st.lastBad, v.lastBad} {
			if b.After(from) {
				from = b
			}
		}
		h.Usable = now.Sub(from)
	}
	h.Lossy = h.events >= 2 && h.Spike >= t.settleSpikes() && !h.Loaded || v.lately(now)
	h.ByLoss = h.State == HealthBad &&
		slices.ContainsFunc(st.short[max(0, n-4):], func(s rttSample) bool { return float64(s.rtt) <= far })
	return h
}

// lossLocked: the share of retransmission-like samples in HealthWindow and
// their number (prober lock held).
func (st *probeState) lossLocked() (spike float64, _ int) {
	n := len(st.short)
	if n < 10 {
		return 0, 0
	}
	// a lost PING or PONG shows as one sample far above its neighbours
	// that the next sample comes back from (the retransmission); a level
	// shift (the path got slower) stays up and is not a spike
	lim := func(i int) time.Duration {
		ref := make([]time.Duration, 0, 5)
		for j := max(0, i-5); j < i; j++ {
			ref = append(ref, st.short[j].rtt)
		}
		m := median(ref)
		if l := m + m*7/10; l > m+40*time.Millisecond {
			return l
		}
		return m + 40*time.Millisecond
	}
	// a retransmission holds back the next sample or two as well (one
	// stream): a run of up to three high samples that comes back down
	// is one loss event; a longer run is a slower path, not loss, and
	// the level the next samples are held against. A run is held
	// against the level it left: its own samples soon make up the
	// reference, which would end a lasting rise as if it came back.
	// Samples taken while the path carried this node's traffic are not
	// judged (they queue behind it).
	events, judged, run := 0, 0, 0
	var left time.Duration // the limit where the run began
	for i := 3; i < n; i++ {
		if st.short[i].carry {
			run = 0
			continue
		}
		judged++
		if run == 0 {
			left = lim(i)
		}
		if st.short[i].rtt > left {
			if run++; run > 3 {
				run = 0 // slower now
			}
			continue
		}
		if run > 0 {
			events++
		}
		run = 0
	}
	if judged > 0 {
		spike = float64(events) / float64(judged)
	}
	return spike, events
}

// clearlyBelow: the path loses less than o by more than chance explains
// (two standard deviations of the events counted on both).
func (h PathHealth) clearlyBelow(o PathHealth) bool {
	return h.Spike < o.Spike && float64(o.events-h.events) >= 2*math.Sqrt(float64(o.events+h.events))
}

// failedLocked: the path's probes fail or stopped answering. One that was
// losing packets until then may have lost a retransmission too: it counts as
// failed for good once silent for another timeout.
func (st *probeState) failedLocked(now time.Time, t *Tuning, v *healthView) PathHealth {
	h := PathHealth{State: HealthBad, Failed: true}
	if n := len(st.short); n > 0 && now.Sub(st.short[n-1].at) < 2*st.hotTimeout() {
		h.Spike, h.events = st.lossLocked()
		h.Lossy = h.events >= 2 && h.Spike >= t.settleSpikes() || v.lately(now)
		h.ByLoss = h.Lossy
	}
	return h
}

// MarkStalled records that a session's data stalled on the path: it counts
// as unusable now for every session (a new one prefers a settled path).
func (pr *Prober) MarkStalled(name string) {
	pr.mu.Lock()
	defer pr.mu.Unlock()
	if st := pr.paths[name]; st != nil {
		st.lastBad = time.Now()
	}
}

// Tracked: the path is being probed.
func (pr *Prober) Tracked(name string) bool {
	pr.mu.Lock()
	defer pr.mu.Unlock()
	return pr.paths[name] != nil
}

// Health returns a path's current state (default settings).
func (pr *Prober) Health(name string) PathHealth { return pr.HealthFor(name, nil) }

// HealthFor returns a path's current state as Tuning t judges it.
func (pr *Prober) HealthFor(name string, t *Tuning) PathHealth {
	pr.mu.Lock()
	defer pr.mu.Unlock()
	return pr.paths[name].healthLocked(time.Now(), t)
}

// Hot marks paths used by a live session: they are probed every ProbeHot
// for the next HotFor, the others every ProbeEvery.
func (pr *Prober) Hot(paths []Path) {
	pr.mu.Lock()
	defer pr.mu.Unlock()
	now := time.Now()
	for _, p := range paths {
		if st := pr.paths[p.Name]; st != nil {
			if !st.hot(now) {
				st.hotSince = now
			}
			st.hotUntil = now.Add(HotFor)
		}
	}
}
