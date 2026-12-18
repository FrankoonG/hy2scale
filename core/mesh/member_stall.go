package mesh

import (
	"time"

	"github.com/FrankoonG/hy2scale/core/congestion"
)

// End-to-end health. A route's probes say only that probes pass: a line (a
// relay, a room's operator, an on-path box) that drops some or all of the
// data and keeps the probes would keep a route chosen while little gets
// through. So the member link's QUIC connections are watched too, per route
// (the packets an aggregate connection sends take its own route; the others
// the route chosen at the time):
//
//   - fast: at least half of 20 or more packets sent in 2 s were declared
//     lost, or a fifth when its probes pass and the loss is the route's own
//     (as the sustained rule judges it below: a line dropping a share of
//     the full-size packets is left in seconds, not after 10 s, and again
//     in seconds each time it is tried after its penalty), or, over two
//     3 s windows in a row, 3 or more packets were sent (some in the
//     later) and none came back (not even an acknowledgement:
//     a line dropping everything one way, or everything of the sizes a
//     slow interactive flow sends; one window alone could be a short
//     blackout of the route the peer replies on);
//   - sustained: over 10 s, more than 15 % of 100 or more packets were
//     declared lost, or half of 8 or more (a slow flow). Loss every route
//     shares (a lossy last hop) is not the route's fault: the route is
//     judged only when another route of the destination measured clearly
//     less (under half its share) in the last 5 minutes, or none measured.
//
// A route judged so is degraded for a while, longer each time it happens
// again, and the steering leaves it as any degraded route (when there is
// none better it still carries).
const (
	stallFastWindow   = 2 * time.Second
	stallFastSent     = 20
	stallFastShare    = 0.5
	stallFastLossy    = 0.2 // each lost packet counted once (congestion.LossCounter)
	stallSilentWindow = 3 * time.Second
	stallSilentSent   = 3
	stallWindow       = 10 * time.Second
	stallBulkSent     = 100
	stallBulkShare    = 0.15
	stallSlowSent     = 8
	stallSlowShare    = 0.5
	stallCompare      = 5 * time.Minute
	stallFirst        = 15 * time.Second
	stallSettle       = time.Second // after a route change, received packets are not counted
	stallMax          = 5 * time.Minute
	stallForget       = 10 * time.Minute // a route clean this long starts over
	stallAgain        = stallFirst       // judged again this soon after its penalty: the next one grows faster
	stallOutageQuiet  = 3 * time.Second  // no answer at all this long: an outage, not penalised
)

type stallWindowCount struct {
	from                 time.Time
	sent, lost, received uint64
}

type stallTrack struct {
	fast, silent, slow stallWindowCount
	silentBefore       bool      // nothing came back in the previous silent window
	outage             bool      // silent now, probes too (sampleStalls): not penalised
	silentSent         uint64    // packets it sent
	until              time.Time // degraded until
	count              int       // stalls in a row
	last               time.Time
	share              float64   // lost share of its last measured slow window
	measured           time.Time // when (zero: never carried enough)
}

func (st *routeState) stalled(now time.Time) bool { return now.Before(st.stall.until) }

func (window *stallWindowCount) add(now time.Time, sent, lost, received uint64) {
	if window.from.IsZero() {
		window.from = now
	}
	window.sent += sent
	window.lost += lost
	window.received += received
}

func (window *stallWindowCount) reset() { *window = stallWindowCount{} }

func (window stallWindowCount) share() float64 {
	if window.sent == 0 {
		return 0
	}
	return float64(window.lost) / float64(window.sent)
}

// stallCounters: a connection's QUIC counters at the last sample.
type stallCounters struct{ sent, lost, received uint64 }

// sampleStalls charges each of device's connections' packets sent, lost and
// received since the last sample to the route each took, and judges the
// routes' windows (steer.mu taken).
func (link *memberLink) sampleStalls(device DeviceID, now time.Time) {
	link.mu.Lock()
	conns := make([]*linkConn, 0, len(link.conns[device]))
	for _, conn := range link.conns[device] {
		if conn.conn.Context().Err() == nil {
			conns = append(conns, conn)
		}
	}
	link.mu.Unlock()
	// the direct path's verdict comes from its own probes, not its route
	// state (routeDegradedLocked)
	var direct directVerdict
	if path, _, _ := link.direct(device); path != nil {
		path.mu.Lock()
		direct = directVerdict{path.health.degraded, path.ack}
		path.mu.Unlock()
	}
	deltas := make(map[string]stallCounters)
	link.steer.mu.Lock()
	defer link.steer.mu.Unlock()
	dest := link.steer.dests[device]
	if dest == nil {
		return
	}
	if dest.stallCounts == nil {
		dest.stallCounts = make(map[*linkConn]stallCounters)
	}
	// the chosen route changed: every window starts over, the replies
	// counted again after stallSettle (losses are charged to the route each
	// packet was sent on, whenever declared)
	if dest.chosen != dest.stallChosen {
		dest.stallChosen, dest.stallSince = dest.chosen, now
		for _, st := range dest.routes {
			st.stall.fast.reset()
			st.stall.silent.reset()
			st.stall.slow.reset()
		}
	}
	settling := now.Sub(dest.stallSince) < stallSettle
	if dest.stallTags == nil {
		dest.stallTags = make(map[*linkConn]map[uint32]congestion.TagCount)
	}
	live := make(map[*linkConn]bool, len(conns))
	for _, conn := range conns {
		live[conn] = true
		route := conn.route
		if route == "" {
			route = dest.chosen
		}
		// received as quic counts them, charged to the route in use now
		received := conn.conn.ConnectionStats().PacketsReceived
		previous, known := dest.stallCounts[conn]
		dest.stallCounts[conn] = stallCounters{received: received}
		if known && !settling && route != "" {
			d := deltas[route]
			d.received += countUp(received, previous.received)
			deltas[route] = d
		}
		// sent and lost as the controller saw them (quic counts losses only
		// for its own controller), each packet charged to the route it was
		// sent on (its tag, refreshCongestion), however late its loss is
		// declared
		tags := conn.loss.Tags()
		before, knownTags := dest.stallTags[conn]
		dest.stallTags[conn] = tags
		if !knownTags {
			continue
		}
		for tag, count := range tags {
			sentOn := link.steer.routeNameLocked(tag)
			if sentOn == "" {
				sentOn = route
			}
			if sentOn == "" {
				continue
			}
			d := deltas[sentOn]
			d.sent += countUp(count.Sent, before[tag].Sent)
			d.lost += countUp(count.Lost, before[tag].Lost)
			deltas[sentOn] = d
		}
	}
	for conn := range dest.stallCounts {
		if !live[conn] {
			delete(dest.stallCounts, conn)
			delete(dest.stallTags, conn)
		}
	}
	for route, d := range deltas {
		track := &dest.state(route).stall
		track.fast.add(now, d.sent, d.lost, d.received)
		track.silent.add(now, d.sent, d.lost, d.received)
		track.slow.add(now, d.sent, d.lost, d.received)
	}
	for id, st := range dest.routes {
		track := &st.stall
		// a route silent now (its probes unanswered too) is left by its probe
		// verdict, which clears as soon as it answers again: no penalty on top,
		// which would keep it out after it is back (a room's outage: no answer
		// at all for stallOutageQuiet; a room holding answers back answers,
		// late, and is penalised as before); a line dropping data while
		// passing probes is not silent and is penalised
		track.outage = st.silentNow(now) && now.Sub(st.ack) > stallOutageQuiet
		if !track.fast.from.IsZero() && now.Sub(track.fast.from) >= stallFastWindow {
			if track.fast.sent >= stallFastSent {
				share := track.fast.share()
				// half or more is left whatever the others show; a fifth when
				// its probes pass (one losing probes too is judged by them,
				// against the other routes: a carrier losing a share of
				// everything by its own load is not taken out on top) and
				// the others do not lose as much (sharedLossLocked)
				probesLost := st.health.degraded
				if id == RouteDirect {
					probesLost = direct.degraded
				}
				if share >= stallFastShare || share >= stallFastLossy && !probesLost && !dest.sharedLossLocked(id, share, now, direct) {
					track.stall(now)
				}
			}
			track.fast.reset()
		}
		if !track.silent.from.IsZero() && now.Sub(track.silent.from) >= stallSilentWindow {
			// the replies come over the route the peer chose, not this one:
			// silence counts after two windows in a row only (a short one-way
			// blackout on the peer's route moves nothing here; a longer one
			// the peer leaves itself, its own data going unacknowledged)
			// (counted over both windows: a line dropping everything one way
			// leaves quic sending ever sparser probes, under 3 a window)
			quiet := track.silent.received == 0
			if quiet && track.silentBefore && track.silent.sent > 0 && track.silent.sent+track.silentSent >= stallSilentSent {
				track.stall(now)
			}
			track.silentBefore, track.silentSent = quiet, track.silent.sent
			track.silent.reset()
		}
		if !track.slow.from.IsZero() && now.Sub(track.slow.from) >= stallWindow {
			window := track.slow
			track.slow.reset()
			share := window.share()
			if window.sent >= stallSlowSent {
				track.share, track.measured = share, now
			}
			if !(window.sent >= stallBulkSent && share > stallBulkShare || window.sent >= stallSlowSent && share >= stallSlowShare) {
				continue
			}
			if !dest.sharedLossLocked(id, share, now, direct) {
				track.stall(now)
			}
		}
	}
}

// sharedLossLocked: route id's lost share is what the destination's other
// routes show too (a lossy last hop), not its own fault: another route was
// measured lately and none clearly less (under half the share). One
// answering but degraded now (its probes lost or slow, its data stalled) is
// measured and no better, whatever it measured before: the loss this route
// carries is no reason to move to it (a direct path: its own probes'
// verdict, direct).
func (dest *destState) sharedLossLocked(id string, share float64, now time.Time, direct directVerdict) bool {
	compared := false
	if id != RouteDirect && direct.degraded && now.Sub(direct.ack) <= healthAnswering {
		compared = true
	}
	for other, ost := range dest.routes {
		if other == id {
			continue
		}
		degraded, ack := ost.health.degraded, ost.ack
		if other == RouteDirect {
			degraded, ack = direct.degraded, direct.ack
		}
		if (ost.stalled(now) || degraded) && now.Sub(ack) <= healthAnswering {
			compared = true
			continue
		}
		if ost.stall.measured.IsZero() || now.Sub(ost.stall.measured) > stallCompare {
			continue
		}
		if ost.stall.share < share/2 {
			return false
		}
		compared = true
	}
	return compared
}

// directVerdict: a direct path's probe verdict and last answer.
type directVerdict struct {
	degraded bool
	ack      time.Time
}

func countUp(now, before uint64) uint64 {
	if now > before {
		return now - before
	}
	return 0
}

func (track *stallTrack) stall(now time.Time) {
	if track.outage || now.Before(track.until) {
		return // already
	}
	if now.Sub(track.last) > stallForget {
		track.count = 0
	} else if now.Sub(track.until) < stallAgain {
		// judged again as soon as it was taken back: a line that loses
		// whenever it carries, kept out four times as long each time (not
		// twice), so the steering does not keep returning to it
		track.count++
	}
	penalty := min(stallMax, stallFirst<<min(track.count, 8))
	track.until, track.last = now.Add(penalty), now
	track.count++
}

// routeIDLocked: the loss counters' tag for route (steer.mu held; 0: none).
func (s *steering) routeIDLocked(route string) uint32 {
	if route == "" {
		return 0
	}
	if id, ok := s.routeIDs[route]; ok {
		return id
	}
	if s.routeIDs == nil {
		s.routeIDs = make(map[string]uint32)
	}
	s.routeNames = append(s.routeNames, route)
	id := uint32(len(s.routeNames))
	s.routeIDs[route] = id
	return id
}

// routeNameLocked: the route of a loss counters' tag ("" for none).
func (s *steering) routeNameLocked(id uint32) string {
	if id == 0 || int(id) > len(s.routeNames) {
		return ""
	}
	return s.routeNames[id-1]
}
