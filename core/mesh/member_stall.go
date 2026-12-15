package mesh

import (
	"time"
)

// End-to-end health. A route's probes say only that probes pass: a line (a
// relay, a room's operator, an on-path box) that drops the data and keeps
// the probes would keep a route chosen while nothing gets through. So the
// member link's QUIC connections are watched too: a route over which most of
// the packets sent in a window were declared lost (its QUIC peer never
// acknowledged them) while it was carrying them is degraded for a while,
// longer each time it happens again, and the steering leaves it for another
// route as for any degraded one (when there is none it still carries).
const (
	stallWindow    = 2 * time.Second
	stallMinSent   = 20  // packets sent in the window at least
	stallLossShare = 0.5 // lost of those sent
	stallFirst     = 15 * time.Second
	stallMax       = 5 * time.Minute
	stallForget    = 10 * time.Minute // a route clean this long starts over
)

type stallTrack struct {
	from       time.Time // the window's start
	sent, lost uint64
	until      time.Time // degraded until
	count      int       // stalls in a row
	last       time.Time
}

func (st *routeState) stalled(now time.Time) bool { return now.Before(st.stall.until) }

// sampleStalls charges each of device's connections' packets sent and lost
// since the last sample to the route each took (an aggregate connection's
// own, else the route chosen now), and marks a route stalled at the end of
// a window in which most were lost.
func (link *memberLink) sampleStalls(device DeviceID, now time.Time) {
	link.mu.Lock()
	conns := make([]*linkConn, 0, len(link.conns[device]))
	for _, conn := range link.conns[device] {
		if conn.conn.Context().Err() == nil {
			conns = append(conns, conn)
		}
	}
	link.mu.Unlock()
	type delta struct{ sent, lost uint64 }
	deltas := make(map[string]delta)
	link.steer.mu.Lock()
	defer link.steer.mu.Unlock()
	dest := link.steer.dests[device]
	if dest == nil {
		return
	}
	if dest.stallSent == nil {
		dest.stallSent, dest.stallLost = make(map[*linkConn]uint64), make(map[*linkConn]uint64)
	}
	// the chosen route changed: losses of packets the previous one carried
	// are still being declared; every window starts over after a second
	if dest.chosen != dest.stallChosen {
		dest.stallChosen, dest.stallSince = dest.chosen, now
		for _, st := range dest.routes {
			st.stall.from, st.stall.sent, st.stall.lost = time.Time{}, 0, 0
		}
	}
	settling := now.Sub(dest.stallSince) < time.Second
	live := make(map[*linkConn]bool, len(conns))
	for _, conn := range conns {
		live[conn] = true
		stats := conn.conn.ConnectionStats()
		previousSent, known := dest.stallSent[conn]
		previousLost := dest.stallLost[conn]
		dest.stallSent[conn], dest.stallLost[conn] = stats.PacketsSent, stats.PacketsLost
		if !known || settling {
			continue
		}
		route := conn.route
		if route == "" {
			route = dest.chosen
		}
		if route == "" {
			continue
		}
		d := deltas[route]
		if stats.PacketsSent > previousSent {
			d.sent += stats.PacketsSent - previousSent
		}
		if stats.PacketsLost > previousLost {
			d.lost += stats.PacketsLost - previousLost
		}
		deltas[route] = d
	}
	for conn := range dest.stallSent {
		if !live[conn] {
			delete(dest.stallSent, conn)
			delete(dest.stallLost, conn)
		}
	}
	for route, d := range deltas {
		st := dest.state(route)
		track := &st.stall
		if track.from.IsZero() {
			track.from = now
		}
		track.sent += d.sent
		track.lost += d.lost
	}
	for _, st := range dest.routes {
		track := &st.stall
		if track.from.IsZero() || now.Sub(track.from) < stallWindow {
			continue
		}
		if track.sent >= stallMinSent && float64(track.lost) >= stallLossShare*float64(track.sent) {
			if now.Sub(track.last) > stallForget {
				track.count = 0
			}
			penalty := min(stallMax, stallFirst<<min(track.count, 8))
			track.until, track.last = now.Add(penalty), now
			track.count++
		}
		track.from, track.sent, track.lost = time.Time{}, 0, 0
	}
}
