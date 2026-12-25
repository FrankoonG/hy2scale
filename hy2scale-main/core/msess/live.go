package msess

import "time"

// Live view of a client session: which of its paths carry data now, how
// fast, and its recent carrier changes. Bytes are counted per path as the
// session sends and receives DATA / DGRAM payload.

// LiveEvent is one recent change of a session's carriers.
type LiveEvent struct {
	At   time.Time
	Kind string // "switch" (quality, aggregate), "down", "join", "spread", "light" (aggregate)
	From string // switch: the carrier left
	To   string // switch: the carrier taken; down / join: the carrier
	// switch: stalled, unusable, recovered, slower under load, no carrier;
	// aggregate turning bulk: bulk, near (paths near the interactive one
	// only), far (every path); spread: full, far; light: quiet, eased (well
	// below its rate when it turned bulk), unusable
	Why string
}

// LiveEvents: recent events kept per session.
const LiveEvents = 6

// LivePath is one candidate path of a session (configuration order).
type LivePath struct {
	Name    string
	Rate    float64 // bytes/s, both directions, over the last second
	Bytes   uint64  // both directions since the session opened
	Live    bool    // a subflow is up on it
	Active  bool    // quality: the data carrier; aggregate: a data carrier
	Standby bool    // quality, aggregate: up, carrying nothing
	// aggregate: the group's interactive path (light connections' path)
	Interactive bool
	Backoff     bool // no subflow, waiting before the next join
}

// LiveState is a session's live view.
type LiveState struct {
	Mode     Mode
	Exit     string
	Tuning   Tuning
	Paths    []LivePath
	Events   []LiveEvent // oldest first
	Switches int         // quality: carrier changes since the session opened
	Stage    string      // aggregate: light, bulk or spread
}

// noteLocked records an event (pm.mu held).
func (pm *pathMgr) noteLocked(ev LiveEvent) {
	if ev.Kind == "switch" {
		pm.switches++
	}
	pm.events = append(pm.events, ev)
	if n := len(pm.events); n > LiveEvents {
		pm.events = append(pm.events[:0], pm.events[n-LiveEvents:]...)
	}
}

// liveRateLocked refreshes the per-path rates once a second (pm.mu and
// s.mu held).
func (pm *pathMgr) liveRateLocked(now time.Time) {
	s := pm.s
	d := now.Sub(pm.liveAt)
	if d < time.Second {
		return
	}
	if pm.liveSnap == nil {
		pm.liveSnap = map[string]uint64{}
		pm.liveRate = map[string]float64{}
	}
	for k, v := range s.pathBytes {
		if !pm.liveAt.IsZero() {
			pm.liveRate[k] = float64(v-pm.liveSnap[k]) / d.Seconds()
		}
		pm.liveSnap[k] = v
	}
	pm.liveAt = now
}

// Live returns the session's live view.
func (c *Conn) Live() LiveState {
	pm, s := c.pm, c.s
	// s.mu before pm.mu, as everywhere (a session's tick holds s.mu when it
	// calls its path manager)
	s.mu.Lock()
	defer s.mu.Unlock()
	pm.mu.Lock()
	defer pm.mu.Unlock()
	now := time.Now()
	st := LiveState{Mode: s.mode, Exit: pm.exit, Tuning: pm.cfg.Tuning,
		Events: append([]LiveEvent(nil), pm.events...), Switches: pm.switches}
	if pm.ad != nil {
		st.Stage = pm.ad.stageName()
	} else if s.mode == ModeAdaptive {
		st.Stage = StageLight
	}
	fresh := now.Sub(pm.liveAt) < 2*time.Second && !s.dead
	for _, p := range pm.display {
		lp := LivePath{Name: p.Name, Bytes: s.pathBytes[p.Name]}
		if fresh {
			lp.Rate = pm.liveRate[p.Name]
		}
		for _, sf := range s.subs {
			if sf.path != p.Name || sf.dead {
				continue
			}
			lp.Live = true
			switch s.mode {
			case ModeSelector:
				if sf == s.active {
					lp.Active = true
				} else if !sf.retiring {
					lp.Standby = true
				}
			case ModeAdaptive:
				if sf.carry {
					lp.Active = true
				} else if !sf.retiring {
					lp.Standby = true
				}
			}
		}
		lp.Interactive = pm.ad != nil && pm.ad.protect && pm.ad.inter == p.Name
		lp.Backoff = !lp.Live && now.Before(pm.backoff[p.Name])
		st.Paths = append(st.Paths, lp)
	}
	return st
}
