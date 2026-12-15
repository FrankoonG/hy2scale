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
// side's address at Rate packets per second for Duration. A packet that
// hits one of the hard side's mappings opens both ways: with 256 sockets
// and 100 packets per second about 99.9 % within 20 s.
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

// SprayRandom sends pkt from sock to random ports (each once, 1024–65535)
// of ip at rate packets per second for d, or until stop closes. It
// returns the number sent.
func SprayRandom(sock net.PacketConn, ip net.IP, pkt Packets, rate int, d time.Duration, stop <-chan struct{}) int {
	ports := rand.Perm(65536 - 1024)
	every := time.Second / time.Duration(rate)
	burst := 1
	if every < 10*time.Millisecond { // tickers below 10 ms are not kept: send in bursts
		burst = int(10*time.Millisecond/every) + 1
		every = time.Duration(burst) * time.Second / time.Duration(rate)
	}
	t := time.NewTicker(every)
	defer t.Stop()
	end := time.Now().Add(d)
	sent := 0
	for sent < len(ports) && time.Now().Before(end) {
		for i := 0; i < burst && sent < len(ports); i++ {
			dst := &net.UDPAddr{IP: ip, Port: 1024 + ports[sent]}
			sock.WriteTo(pkt(dst), dst)
			sent++
		}
		select {
		case <-stop:
			return sent
		case <-t.C:
		}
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
