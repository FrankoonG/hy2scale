package mesh

import (
	"slices"
	"time"
)

// Route health: a route that still answers can be far worse than usual —
// several times its usual round trip, or losing probes. Its verdict comes
// from its own long-term baseline, as the node judges its exit paths:
// degraded above BadRatio × baseline + BadExtra (the median of the last three
// answers), or when at least healthLossMin and healthBadLoss of the probes in
// healthWindow went unanswered. Whether that verdict takes the route out is
// then weighed against the other routes measured in the window (a carrier
// degraded by its own load is not left for one no better); a route silent now
// is never spared by one answering after it. A degraded route is left like an
// unusable one and taken back by the same rules once it recovers; while it
// carries this device's traffic heavily, its own queue explains its round
// trips and it is not judged.
const (
	healthWindow    = 20 * time.Second
	healthBaseline  = 30 * time.Minute
	healthBadRatio  = 2.0
	healthBadExtra  = 50 * time.Millisecond
	healthBadLoss   = 0.10
	healthLossMin   = 2  // lost probes at least
	healthLossJudge = 10 // probes in the window before loss is judged
	healthLoadRate  = 1 << 20
	healthLoadHold  = 2 * time.Second
	// a route answered this recently is one to compare others with (a
	// degraded one is probed seldom; one never answering is no route)
	healthAnswering = 2 * healthWindow
	// a route silent this much longer than another is worse than it (an
	// outage), whatever their shares
	healthQuieter = 2 * time.Second
)

type healthSample struct {
	at   time.Time
	rtt  time.Duration
	lost bool
}

type minuteLowRTT struct {
	minute int64
	low    time.Duration
}

// healthTrack is one route's (or direct path's) recent probe record.
type healthTrack struct {
	samples   []healthSample
	mins      []minuteLowRTT
	minute    int64
	minuteRTT []time.Duration
	degraded  bool
	// lateNotSound: late answers do not clear a sparsely probed degraded
	// track (route states of rooms and relays, whose operator may hold
	// answers back; a direct path keeps the plain rule, its back-off must not
	// wait on a full verdict)
	lateNotSound bool
	// the last verdict from a window with enough samples (judge): when, its
	// lost share, and whether it was lossy or slow (routeDegradedLocked
	// compares a route's with the others')
	judgedAt    time.Time
	lossShare   float64
	lossy, slow bool
	loadAt      time.Time
	loadBytes   int
	loadedTo    time.Time
}

func (h *healthTrack) trim(now time.Time) {
	k := 0
	for k < len(h.samples) && now.Sub(h.samples[k].at) > healthWindow {
		k++
	}
	if k > 0 {
		h.samples = append(h.samples[:0], h.samples[k:]...)
	}
}

// answered records a probe answered after rtt.
func (h *healthTrack) answered(now time.Time, rtt time.Duration) {
	if rtt <= 0 {
		rtt = time.Microsecond
	}
	h.trim(now)
	h.samples = append(h.samples, healthSample{at: now, rtt: rtt})
	m := now.Unix() / 60
	if m != h.minute && len(h.minuteRTT) > 0 {
		h.mins = append(h.mins, minuteLowRTT{h.minute, lowRTT(h.minuteRTT)})
		h.minuteRTT = h.minuteRTT[:0]
		keep := now.Add(-healthBaseline).Unix() / 60
		j := 0
		for j < len(h.mins) && h.mins[j].minute < keep {
			j++
		}
		if j > 0 {
			h.mins = append(h.mins[:0], h.mins[j:]...)
		}
	}
	h.minute = m
	if len(h.minuteRTT) < 1024 {
		h.minuteRTT = append(h.minuteRTT, rtt)
	}
	h.judge(now)
}

// lost records a probe that went unanswered.
func (h *healthTrack) lost(now time.Time) {
	h.trim(now)
	h.samples = append(h.samples, healthSample{at: now, lost: true})
	h.judge(now)
}

// load records bytes of this device's traffic sent over the route.
func (h *healthTrack) load(now time.Time, n int) {
	if h.loadAt.IsZero() {
		h.loadAt = now
	}
	h.loadBytes += n
	if d := now.Sub(h.loadAt); d >= 500*time.Millisecond {
		if float64(h.loadBytes)/d.Seconds() >= healthLoadRate {
			h.loadedTo = now.Add(healthLoadHold)
		}
		h.loadAt, h.loadBytes = now, 0
	}
}

// judge updates degraded from the samples in the window: bad sets it, a
// window with enough answers and nothing bad clears it, too few keep it.
func (h *healthTrack) judge(now time.Time) {
	var answers []time.Duration
	lost := 0
	for _, s := range h.samples {
		if s.lost {
			lost++
		} else {
			answers = append(answers, s.rtt)
		}
	}
	slow, lossy, judged := false, false, false
	if len(answers) >= 3 {
		judged = true
		cur := medianRTT(answers[len(answers)-3:])
		base := h.baseline(now)
		slow = float64(cur) > healthBadRatio*float64(base)+float64(healthBadExtra)
	}
	if total := len(h.samples); total >= healthLossJudge {
		judged = true
		lossy = lost >= healthLossMin && float64(lost) >= healthBadLoss*float64(total)
	}
	if judged {
		h.judgedAt, h.lossy, h.slow = now, lossy, slow
		h.lossShare = float64(lost) / float64(len(h.samples))
	}
	switch {
	case !judged:
		// a sparsely probed path (a degraded one backing off) gets two
		// answers and no loss in the window at most: that clears it, when
		// they came back in its usual time (a line holding answers back
		// answers every sparse probe, late)
		if h.degraded && len(answers) >= 2 && lost == 0 && (!h.lateNotSound ||
			float64(medianRTT(answers)) <= healthBadRatio*float64(h.baseline(now))+float64(healthBadExtra)) {
			h.degraded = false
		}
	case lossy:
		// lost probes count under load too: a line dropping a share of the
		// packets keeps the route loaded enough to be excused otherwise
		h.degraded = true
	case slow && now.Before(h.loadedTo):
		// its own traffic queues the probes: their round trips are not judged
	default:
		h.degraded = slow
	}
}

// baseline: the lowest per-minute low over healthBaseline, the running
// minute and the window included.
func (h *healthTrack) baseline(now time.Time) time.Duration {
	var b time.Duration
	from := now.Add(-healthBaseline).Unix() / 60
	for _, m := range h.mins {
		if m.minute >= from && (b == 0 || m.low < b) {
			b = m.low
		}
	}
	if len(h.minuteRTT) > 0 {
		if l := lowRTT(h.minuteRTT); b == 0 || l < b {
			b = l
		}
	}
	for _, s := range h.samples {
		if !s.lost && (b == 0 || s.rtt < b) {
			b = s.rtt
		}
	}
	return b
}

func lowRTT(v []time.Duration) time.Duration {
	c := slices.Clone(v)
	slices.Sort(c)
	return c[len(c)/10]
}

func medianRTT(v []time.Duration) time.Duration {
	c := slices.Clone(v)
	slices.Sort(c)
	return c[len(c)/2]
}

// directDegraded: the direct path to device that writes would use is
// degraded. It is kept on the idle probe cadence so its recovery is seen.
func (link *memberLink) directDegraded(device DeviceID) bool {
	path, _, _ := link.direct(device)
	if path == nil {
		return false
	}
	path.mu.Lock()
	defer path.mu.Unlock()
	if !path.health.degraded {
		return false
	}
	path.picked = time.Now()
	return true
}

// routeDegradedLocked: route answers but is far worse than usual (current.mu
// held; it takes no steering lock: st and others, the destination's route
// states, are held under steer.mu by the caller, or copies).
func (link *memberLink) routeDegradedLocked(device DeviceID, route linkRoute, st *routeState, others map[string]*routeState) bool {
	now := time.Now()
	if st != nil && st.stalled(now) {
		return true // its data goes unacknowledged (member_stall.go)
	}
	if route.kind == RouteDirect {
		return link.directDegraded(device)
	}
	if st == nil || !st.health.degraded {
		return false
	}
	// what every measured route shows is not this one's fault: a route
	// whose probes are lost or slow because the device's own traffic fills
	// it (a busy CPU, a full queue at the room) while the other routes
	// measured are worse still is not left for them. The verdict stands when
	// no other route was measured in the window, or one measured is sound,
	// or one degraded too lost under half this one's share or answered
	// lately while this one is silent.
	// silent now (an outage): judged on current evidence, never spared by a
	// route that answered after it fell silent and is not silent itself,
	// whatever verdict that route still carries from earlier (another room's
	// outage a moment ago leaves it degraded for its window)
	if st.silentNow(now) {
		for id, other := range others {
			if id != route.id && other != nil && other.ack.After(st.ack) && now.Sub(other.ack) <= healthAnswering && !other.silentNow(now) {
				return true
			}
		}
	}
	compared := false
	for id, other := range others {
		if id == route.id || other == nil || other.health.judgedAt.IsZero() || now.Sub(other.health.judgedAt) > healthWindow ||
			now.Sub(other.ack) > healthAnswering {
			continue // not measured lately, or not answering at all (not a route to compare with)
		}
		compared = true
		if !other.health.degraded || st.health.lossy && other.health.lossShare < st.health.lossShare/2 ||
			other.ack.Sub(st.ack) > healthQuieter {
			return true
		}
	}
	return !compared
}

// silentNow: the route's last healthLossMin probes went unanswered (a late
// answer resets the count: a line holding answers back is not silent) and,
// when it carries, no packet came back over it for a second or more of its
// current window (a carrier lossy under its own load still gets packets).
func (st *routeState) silentNow(now time.Time) bool {
	if st.missed < healthLossMin {
		return false
	}
	window := st.stall.silent
	if window.from.IsZero() {
		// no packet window (not carrying, or just chosen): its probes alone,
		// one more of them
		return st.missed > healthLossMin
	}
	return window.received == 0 && now.Sub(window.from) >= time.Second
}

// ReasonDegraded: the path answers but is far worse than its usual round trip
// or loses probes; it carries packets only when every other path is down too.
const ReasonDegraded = "degraded"
