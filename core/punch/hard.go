package punch

import (
	"math/rand/v2"
	"net"
	"time"
)

// Birthday is the birthday method between a hard NAT (a new random port
// per destination) and an easy one. The hard side opens Sockets sockets,
// each sending to the easy side (so each has a mapping whose filter lets
// the easy side in); the easy side sends to random ports of the hard
// side's address at up to Rate packets per second for up to Duration
// (SprayRandom). A packet that hits one of the hard side's mappings opens
// both ways: n sprayed ports hit one of s sockets' mappings with
// 1 - (1 - s/64512)^n, so the 256 sockets are what the spray's 1200–2000
// ports need for 99 % (32 sockets: 45–63 %). Each socket keeps a mapping
// towards each of the easy side's (at most 2) addresses at its observed
// IP: up to 512 mappings on the hard side's NAT, one per sprayed port on
// the easy side's (Gate.BirthdayEntries bounds both).
//
// Both sides must take part; two hard sides never try (the odds are
// negligible). A side behind a carrier-grade NAT does not open many
// sockets: the mappings may eat its port quota. To network equipment the
// random ports look like a port scan.
type Birthday struct {
	Disable  bool
	Sockets  int           // hard side (default 256, at most 1024)
	Rate     int           // easy side, packets per second (default 100, at most 1000)
	Duration time.Duration // default 20 s, at most 60 s
}

// Limits: the effective sockets, rate and duration (defaults and bounds
// applied).
func (b Birthday) Limits() (sockets, rate int, d time.Duration) {
	return b.sockets(), b.rate(), b.duration()
}

func (b Birthday) sockets() int { return clamp(b.Sockets, 256, 1, 1024) }
func (b Birthday) rate() int    { return clamp(b.Rate, 100, 1, 1000) }

func (b Birthday) duration() time.Duration {
	switch {
	case b.Duration <= 0:
		return 20 * time.Second
	case b.Duration > time.Minute:
		return time.Minute
	}
	return b.Duration
}

func clamp(v, def, lo, hi int) int {
	switch {
	case v <= 0:
		return def
	case v < lo:
		return lo
	case v > hi:
		return hi
	}
	return v
}

// sprayPorts: the most ports a spray at rate for d sends (SprayRandom).
func sprayPorts(rate int, d time.Duration) int {
	return min(int(float64(rate)*d.Seconds()+0.5), 65536-1024)
}

// SprayRandom sends pkt from sock to random ports (each once, 1024–65535)
// of ip, at most rate packets per second for at most d, or until stop
// closes. It returns the number sent.
//
// Each spray takes its own pace, between 80 % and all of rate, and its own
// length, between 75 % and all of d (so 60–100 % of rate × d ports: with
// the hard side's 256 sockets at least 1200 of 64512 ports hit one of its
// mappings with 99 %, 98 % with 15 % loss), and every gap between two
// packets is drawn anew around the mean (half to one and a half of it): a
// spray is neither a fixed count nor a fixed beat.
func SprayRandom(sock net.PacketConn, ip net.IP, pkt Packets, rate int, d time.Duration, stop <-chan struct{}) int {
	ports := rand.Perm(65536 - 1024)
	pace := float64(rate) * (0.8 + 0.2*rand.Float64())
	d = time.Duration(float64(d) * (0.75 + 0.25*rand.Float64()))
	n := min(int(pace*d.Seconds()), len(ports))
	mean := time.Duration(float64(time.Second) / pace)
	start := time.Now()
	end := start.Add(d)
	next := start
	timer := time.NewTimer(0)
	defer timer.Stop()
	<-timer.C
	sent := 0
	for sent < n {
		select {
		case <-stop:
			return sent
		default:
		}
		now := time.Now()
		if !now.Before(end) {
			break
		}
		if behind := now.Sub(next); behind > 50*time.Millisecond {
			next = now.Add(-50 * time.Millisecond) // never more than 50 ms owed at once
		}
		// due packets go out at once (a late timer sends what it owes,
		// never faster than the pace on average)
		if wait := next.Sub(now); wait > time.Millisecond {
			timer.Reset(wait)
			select {
			case <-stop:
				return sent
			case <-timer.C:
			}
			continue
		}
		dst := &net.UDPAddr{IP: ip, Port: 1024 + ports[sent]}
		sock.WriteTo(pkt(dst), dst)
		sent++
		next = next.Add(mean/2 + time.Duration(rand.Int64N(int64(mean)+1)))
	}
	return sent
}

// openHard opens n sockets of network (the hard side's); fewer when the
// system refuses more.
func openHard(listen ListenFunc, network string, n int) []net.PacketConn {
	var out []net.PacketConn
	for i := 0; i < n; i++ {
		s, err := listen(network, nil, 0)
		if err != nil {
			break
		}
		out = append(out, s)
	}
	return out
}

// keepHard sends pkt from every hard socket to every address in to — at
// once (paced over half a second), then every 10 s — so each socket's
// mapping lets those addresses in, for d or until stop.
func keepHard(socks []net.PacketConn, to []*net.UDPAddr, pkt Packets, d time.Duration, stop <-chan struct{}) {
	if len(socks) == 0 || len(to) == 0 {
		return
	}
	end := time.Now().Add(d)
	gap := 500 * time.Millisecond / time.Duration(len(socks))
	for {
		for _, s := range socks {
			for _, a := range to {
				s.WriteTo(pkt(a), a)
			}
			select {
			case <-stop:
				return
			case <-time.After(jitter(gap)):
			}
		}
		select {
		case <-stop:
			return
		case <-time.After(jitter(10 * time.Second)):
		}
		if time.Now().After(end) {
			return
		}
	}
}

func closeAllConns(socks []net.PacketConn, keep net.PacketConn) {
	for _, s := range socks {
		if s != keep {
			s.Close()
		}
	}
}
