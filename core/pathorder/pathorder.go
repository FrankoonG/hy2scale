// Package pathorder is the one path-preference rule shared by node exits and
// member paths: the list order is the preference, the preferred group goes
// first (keeping its order), and quality is an ordered failover — the first
// usable path; an earlier path is taken back only after it has stayed usable
// for the up window, doubled (to a ceiling) when it failed soon after the
// last move up to it. A preferred path is taken back as soon as it is usable
// (base window 0); one that failed soon after a move up to it waits the up
// window, doubled on each repeat, halved back to 0 once it holds. The
// up windows are those of core/msess.
package pathorder

import (
	"math/rand/v2"
	"slices"
	"time"
)

const (
	UpWindow     = 2 * time.Second        // usable this long before moving up to a path
	MaxUpWindow  = 32 * time.Second       // flap damping ceiling
	FlapTime     = 15 * time.Second       // unusable this soon after moving up: double its window
	MinSwitchGap = 500 * time.Millisecond // between two switches
	UpJitter     = time.Second            // spreads the returns of many selectors
)

// Order is the effective order: the preferred paths first in their list
// order, then the rest in theirs. Preferred entries not in paths are ignored.
func Order(paths, preferred []string) []string {
	if len(preferred) == 0 {
		return slices.Clone(paths)
	}
	out := make([]string, 0, len(paths))
	for _, path := range paths {
		if slices.Contains(preferred, path) {
			out = append(out, path)
		}
	}
	for _, path := range paths {
		if !slices.Contains(preferred, path) {
			out = append(out, path)
		}
	}
	return out
}

// Tier is the paths to use together (aggregate): the usable preferred paths,
// or, when none of them is usable, the other usable paths.
func Tier(order, preferred []string, usable func(string) bool) []string {
	var first, rest []string
	for _, path := range order {
		if !usable(path) {
			continue
		}
		if slices.Contains(preferred, path) {
			first = append(first, path)
		} else {
			rest = append(rest, path)
		}
	}
	if len(first) != 0 {
		return first
	}
	return rest
}

// Failover chooses one path among an ordered list (quality). Not safe for
// concurrent use.
type Failover struct {
	// Preferred: paths taken back without the base up window.
	Preferred  []string
	current    string
	lastSwitch time.Time
	since      map[string]time.Time // usable continuously since
	window     map[string]time.Duration
	upAt       map[string]time.Time
	lastDecay  time.Time
	jitter     time.Duration
}

// Current is the path chosen last ("" = none).
func (f *Failover) Current() string { return f.current }

// Pick returns the path to use now. order is the effective order, usable
// reports a path's state now; it should be called regularly (each use or
// each probe round) so usable spells are measured.
func (f *Failover) Pick(now time.Time, order []string, usable func(string) bool) string {
	if f.since == nil {
		f.since, f.window, f.upAt = map[string]time.Time{}, map[string]time.Duration{}, map[string]time.Time{}
		f.lastDecay = now
		f.jitter = time.Duration(rand.Int64N(int64(UpJitter) + 1))
	}
	if now.Sub(f.lastDecay) > time.Minute {
		f.lastDecay = now
		for path, window := range f.window {
			floor := UpWindow
			if slices.Contains(f.Preferred, path) {
				floor = UpWindow / 2 // a preferred path's damping halves on to 0
			}
			if window /= 2; window <= floor {
				delete(f.window, path)
			} else {
				f.window[path] = window
			}
		}
	}
	state := make(map[string]bool, len(order))
	for _, path := range order {
		ok := usable(path)
		state[path] = ok
		if !ok {
			delete(f.since, path)
		} else if _, seen := f.since[path]; !seen {
			f.since[path] = now
		}
	}
	windowOf := func(path string) time.Duration {
		if slices.Contains(f.Preferred, path) {
			if f.window[path] == 0 {
				return 0 // a preferred path, not flapping: at once
			}
			return f.window[path] + f.jitter
		}
		return max(UpWindow, f.window[path]) + f.jitter
	}
	ci := slices.Index(order, f.current)
	if ci < 0 || !state[f.current] {
		// the current path is gone or unusable: the first usable one, now
		for _, path := range order {
			if state[path] {
				f.move(now, ci, order, path)
				return path
			}
		}
		if ci < 0 {
			f.current = ""
		}
		return f.current
	}
	if now.Sub(f.lastSwitch) < MinSwitchGap && !slices.ContainsFunc(order[:ci], func(path string) bool {
		return state[path] && windowOf(path) == 0 // an immediate preferred return is not held back
	}) {
		return f.current
	}
	// an earlier path usable for its window: move back up to it
	for _, path := range order[:ci] {
		if state[path] && now.Sub(f.since[path]) >= windowOf(path) {
			f.move(now, ci, order, path)
			return path
		}
	}
	return f.current
}

func (f *Failover) move(now time.Time, ci int, order []string, path string) {
	if path == f.current {
		return
	}
	ti := slices.Index(order, path)
	if f.current != "" && ci >= 0 && ti > ci {
		// leaving downwards: damp a path that failed soon after moving up to it
		if at, ok := f.upAt[f.current]; ok && now.Sub(at) < FlapTime {
			if slices.Contains(f.Preferred, f.current) && f.window[f.current] == 0 {
				f.window[f.current] = UpWindow // a preferred path's damping starts at the up window
			} else {
				f.window[f.current] = min(2*max(f.window[f.current], UpWindow), MaxUpWindow)
			}
		}
	}
	if ci >= 0 && ti < ci { // a move up (the first choice is not one)
		f.upAt[path] = now
	}
	f.current, f.lastSwitch = path, now
}
