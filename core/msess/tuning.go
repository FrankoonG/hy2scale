package msess

import "time"

// Tuning is a quality session's own settings; a zero field takes the
// package default (the automatic behaviour). The prober's samples are
// shared by every session; each Tuning judges them by its own thresholds.
type Tuning struct {
	BadRatio       float64       // unusable above BadRatio × baseline + BadExtra
	BadExtra       time.Duration // (<0: none)
	BadSpikes      float64       // a live session leaves above this share of loss events (0..1)
	SettleSpikes   float64       // a new session avoids a path above this share (0..1)
	StuckMin       time.Duration // data held on the active path this long = stalled
	BaselineWindow time.Duration // the baseline: lowest per-minute low over this long
	UpWindow       time.Duration // usable this long before moving up to a path
	StuckWindow    time.Duration // ...when left because data stalled on it
	MaxUpWindow    time.Duration // flap damping ceiling
	Standby        int           // warm standbys per session; 0 = default, <0 = none
	// InteractiveShare (aggregate): the most bulk traffic may take of the
	// interactive path, in percent of its peak rate; 0 = automatic (its
	// queueing budget alone), <0 = none.
	InteractiveShare int
	// FarAfter (aggregate): bulk first only on the paths near the
	// interactive one, every path after this long saturated; 0 = every path
	// at once.
	FarAfter time.Duration
}

func (t *Tuning) farAfter() time.Duration {
	if t == nil {
		return 0
	}
	return t.FarAfter
}

func (t *Tuning) interactiveShare() int {
	if t == nil {
		return 0
	}
	return t.InteractiveShare
}

// MaxBaselineWindow bounds Tuning.BaselineWindow (the per-minute lows kept).
const MaxBaselineWindow = time.Hour

func (t *Tuning) badRatio() float64 {
	if t != nil && t.BadRatio > 0 {
		return t.BadRatio
	}
	return BadRatio
}

func (t *Tuning) badExtra() time.Duration {
	switch {
	case t == nil || t.BadExtra == 0:
		return BadExtra
	case t.BadExtra < 0:
		return 0
	}
	return t.BadExtra
}

func (t *Tuning) badSpikes() float64 {
	if t != nil && t.BadSpikes > 0 {
		return t.BadSpikes
	}
	return BadSpikes
}

func (t *Tuning) settleSpikes() float64 {
	if t != nil && t.SettleSpikes > 0 {
		return t.SettleSpikes
	}
	return SettleSpikes
}

func (t *Tuning) stuckMin() time.Duration {
	if t != nil && t.StuckMin > 0 {
		return t.StuckMin
	}
	return StuckMin
}

func (t *Tuning) baselineWindow() time.Duration {
	if t != nil && t.BaselineWindow > 0 {
		return min(t.BaselineWindow, MaxBaselineWindow)
	}
	return BaselineWindow
}

func (t *Tuning) upWindow() time.Duration {
	if t != nil && t.UpWindow > 0 {
		return t.UpWindow
	}
	return UpWindow
}

func (t *Tuning) stuckWindow() time.Duration {
	if t != nil && t.StuckWindow > 0 {
		return t.StuckWindow
	}
	return StuckWindow
}

func (t *Tuning) maxUpWindow() time.Duration {
	if t != nil && t.MaxUpWindow > 0 {
		return max(t.MaxUpWindow, t.upWindow())
	}
	return MaxUpWindow
}

func (t *Tuning) standby() int {
	switch {
	case t == nil || t.Standby == 0:
		return MaxStandby
	case t.Standby < 0:
		return 0
	}
	return t.Standby
}

// key: the settings that judge path health (a view's identity).
func (t *Tuning) key() Tuning {
	if t == nil {
		return Tuning{}
	}
	return Tuning{BadRatio: t.BadRatio, BadExtra: t.BadExtra, BadSpikes: t.BadSpikes,
		SettleSpikes: t.SettleSpikes, BaselineWindow: t.BaselineWindow}
}

// healthView: what one Tuning concluded about a path over time.
type healthView struct {
	lastBad time.Time // last time it judged the path unusable
	lossyAt time.Time // last time it judged it lossy
	used    time.Time
}

// lately: judged lossy within HealthWindow.
func (v *healthView) lately(now time.Time) bool {
	return !v.lossyAt.IsZero() && now.Sub(v.lossyAt) < HealthWindow
}

// viewIdle: a non-default view not asked for this long is dropped.
const viewIdle = 10 * time.Minute

func (st *probeState) viewLocked(k Tuning, now time.Time) *healthView {
	v := st.views[k]
	if v == nil {
		if st.views == nil {
			st.views = map[Tuning]*healthView{}
		}
		v = &healthView{}
		st.views[k] = v
	}
	v.used = now
	return v
}
