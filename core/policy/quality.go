package policy

import (
	"fmt"
	"net/netip"
	"strings"
)

// Quality: a quality or aggregate exit's own settings (aggregate keeps
// light connections on one path the quality way). Every field is optional;
// an absent one keeps the automatic behaviour.
type Quality struct {
	// unusable above BadRatio × the path's usual RTT + BadExtraMS
	BadRatio   float64 `yaml:"bad_ratio,omitempty" json:"bad_ratio,omitempty"`
	BadExtraMS *int    `yaml:"bad_extra_ms,omitempty" json:"bad_extra_ms,omitempty"`
	// loss-event share (%) above which a live connection leaves a path /
	// a new connection avoids it
	LossLive float64 `yaml:"loss_live,omitempty" json:"loss_live,omitempty"`
	LossNew  float64 `yaml:"loss_new,omitempty" json:"loss_new,omitempty"`
	// data held on the active path this long = stalled
	StuckMS int `yaml:"stuck_ms,omitempty" json:"stuck_ms,omitempty"`
	// the path's usual RTT: the lowest over this many minutes
	BaselineMin int `yaml:"baseline_min,omitempty" json:"baseline_min,omitempty"`
	// an earlier path usable this long before moving back up to it; after
	// leaving it for a stall; flap damping ceiling
	UpS      float64 `yaml:"up_s,omitempty" json:"up_s,omitempty"`
	StuckUpS float64 `yaml:"stuck_up_s,omitempty" json:"stuck_up_s,omitempty"`
	MaxUpS   float64 `yaml:"max_up_s,omitempty" json:"max_up_s,omitempty"`
	// warm standby connections per connection (0 = none)
	Standby *int `yaml:"standby,omitempty" json:"standby,omitempty"`
	// aggregate: the most bulk traffic may take of the interactive path, in
	// percent of its peak rate (0 = none; absent = automatic, by its delay)
	InteractiveShare *int `yaml:"interactive_share,omitempty" json:"interactive_share,omitempty"`
	// aggregate: bulk first only on paths near the interactive one, the far
	// ones after this many seconds of saturation (0 = every path at once)
	FarAfterS int `yaml:"far_after_s,omitempty" json:"far_after_s,omitempty"`
	// Preferred: the exit paths (as listed) used first — quality fails over
	// within them in list order before the others, aggregate spreads over
	// the usable ones; the others only when none of them is usable
	// (core/pathorder). Empty = all paths in list order.
	Preferred []string `yaml:"preferred,omitempty" json:"preferred,omitempty"`
}

// Empty: nothing set.
func (q *Quality) Empty() bool {
	if q == nil {
		return true
	}
	return q.BadRatio == 0 && q.BadExtraMS == nil && q.LossLive == 0 && q.LossNew == 0 && q.StuckMS == 0 &&
		q.BaselineMin == 0 && q.UpS == 0 && q.StuckUpS == 0 && q.MaxUpS == 0 && q.Standby == nil &&
		q.InteractiveShare == nil && q.FarAfterS == 0 && len(q.Preferred) == 0
}

// PreferredOf: the preferred exit paths of q (nil-safe).
func PreferredOf(q *Quality) []string {
	if q == nil {
		return nil
	}
	return q.Preferred
}

func isAggregate(mode string) bool { return mode == "aggregate" || mode == "speed" }

// QualityLimits: the accepted range of each field.
var QualityLimits = struct {
	BadRatio, LossLive, LossNew, UpS, StuckUpS, MaxUpS [2]float64
	BadExtraMS, StuckMS, BaselineMin, Standby          [2]int
	InteractiveShare, FarAfterS                        [2]int
}{
	BadRatio: [2]float64{1.2, 10}, BadExtraMS: [2]int{0, 5000},
	LossLive: [2]float64{1, 50}, LossNew: [2]float64{0.5, 50},
	StuckMS: [2]int{100, 10000}, BaselineMin: [2]int{1, 60},
	UpS: [2]float64{0.5, 600}, StuckUpS: [2]float64{0.5, 600}, MaxUpS: [2]float64{1, 3600},
	Standby: [2]int{0, 6}, InteractiveShare: [2]int{0, 100}, FarAfterS: [2]int{1, 120},
}

// Check validates q (nil = fine); the error names the field.
func (q *Quality) Check() (field string, err error) {
	if q == nil {
		return "", nil
	}
	L := QualityLimits
	f := func(name string, v float64, r [2]float64) error {
		if v != 0 && (v < r[0] || v > r[1]) {
			return fmt.Errorf("%s: %g out of %g–%g", name, v, r[0], r[1])
		}
		return nil
	}
	i := func(name string, v *int, r [2]int) error {
		if v != nil && (*v < r[0] || *v > r[1]) {
			return fmt.Errorf("%s: %d out of %d–%d", name, *v, r[0], r[1])
		}
		return nil
	}
	ip := func(v int) *int {
		if v == 0 {
			return nil
		}
		return &v
	}
	for _, c := range []struct {
		name string
		err  error
	}{
		{"bad_ratio", f("bad_ratio", q.BadRatio, L.BadRatio)},
		{"bad_extra_ms", i("bad_extra_ms", q.BadExtraMS, L.BadExtraMS)},
		{"loss_live", f("loss_live", q.LossLive, L.LossLive)},
		{"loss_new", f("loss_new", q.LossNew, L.LossNew)},
		{"stuck_ms", i("stuck_ms", ip(q.StuckMS), L.StuckMS)},
		{"baseline_min", i("baseline_min", ip(q.BaselineMin), L.BaselineMin)},
		{"up_s", f("up_s", q.UpS, L.UpS)},
		{"stuck_up_s", f("stuck_up_s", q.StuckUpS, L.StuckUpS)},
		{"max_up_s", f("max_up_s", q.MaxUpS, L.MaxUpS)},
		{"standby", i("standby", q.Standby, L.Standby)},
		{"interactive_share", i("interactive_share", q.InteractiveShare, L.InteractiveShare)},
		{"far_after_s", i("far_after_s", ip(q.FarAfterS), L.FarAfterS)},
	} {
		if c.err != nil {
			return c.name, c.err
		}
	}
	if q.MaxUpS != 0 && q.UpS != 0 && q.MaxUpS < q.UpS {
		return "max_up_s", fmt.Errorf("max_up_s below up_s")
	}
	return "", nil
}

// ForMode: q kept only for quality and aggregate mode (interactive_share
// and far_after_s only for aggregate), and only when something is set.
func (q *Quality) ForMode(mode string) *Quality {
	if mode != "quality" && mode != "stability" && !isAggregate(mode) || q.Empty() {
		return nil
	}
	if !isAggregate(mode) && (q.InteractiveShare != nil || q.FarAfterS != 0) {
		c := *q
		c.InteractiveShare, c.FarAfterS = nil, 0
		if c.Empty() {
			return nil
		}
		return &c
	}
	return q
}

// CheckExitIface: an exit interface ("eth0" or "eth0/<address>") needs
// every path to end at the same node (sel "" = none: always fine).
func CheckExitIface(paths []string, sel string) error {
	if sel == "" {
		return nil
	}
	name, src, _ := strings.Cut(sel, "/")
	if name == "" || strings.ContainsAny(name, " #/") {
		return fmt.Errorf("invalid interface %q", sel)
	}
	if src != "" {
		if _, err := netip.ParseAddr(src); err != nil {
			return fmt.Errorf("invalid source address %q", src)
		}
	}
	end := ""
	n := 0
	for _, p := range paths {
		p = strings.Trim(strings.TrimSpace(p), "/")
		if p == "" {
			continue
		}
		n++
		last := p[strings.LastIndex(p, "/")+1:]
		if end != "" && last != end {
			return fmt.Errorf("an exit interface needs every path to end at the same node")
		}
		end = last
	}
	if n == 0 {
		return fmt.Errorf("an exit interface needs an exit path")
	}
	return nil
}
