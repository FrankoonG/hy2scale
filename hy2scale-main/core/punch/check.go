package punch

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"sync"
	"time"
)

// legacyCheck is the check packet of the one-mapping protocol (no nonce).
var legacyCheck = []byte{0, 'h', '2', 's', 'p'}

// CheckPacket is the check packet carrying nonce (hex, 16 bytes).
func CheckPacket(nonce string) []byte {
	n, _ := hex.DecodeString(nonce)
	return append(append(append([]byte(nil), legacyCheck...), 2), n...)
}

// isCheck reports whether b is a check packet with nonce.
func isCheck(b []byte, nonce []byte) bool {
	return len(b) == len(legacyCheck)+1+len(nonce) && bytes.HasPrefix(b, legacyCheck) &&
		b[len(legacyCheck)] == 2 && bytes.Equal(b[len(legacyCheck)+1:], nonce)
}

// Spray sends pkt from sock to every address in to every 100 ms for
// window, or until stop closes.
func Spray(sock net.PacketConn, to []*net.UDPAddr, pkt []byte, window time.Duration, stop <-chan struct{}) {
	if len(to) == 0 {
		return
	}
	t := time.NewTicker(100 * time.Millisecond)
	defer t.Stop()
	end := time.Now().Add(window)
	for time.Now().Before(end) {
		for _, a := range to {
			sock.WriteTo(pkt, a)
		}
		select {
		case <-stop:
			return
		case <-t.C:
		}
	}
}

// Await reads socks until a check packet with nonce arrives on one of
// them, and returns that socket's index and the packet's source: the
// address the other side's packets come from, which is open both ways.
// Other packets are ignored. When it returns, nothing reads the sockets
// any more and their deadlines are cleared.
func Await(ctx context.Context, socks []net.PacketConn, nonce string, window time.Duration) (int, *net.UDPAddr, error) {
	nb, err := hex.DecodeString(nonce)
	if err != nil || len(nb) == 0 {
		return -1, nil, errors.New("punch: bad nonce")
	}
	ctx, cancel := context.WithTimeout(ctx, window)
	defer cancel()
	type hit struct {
		i    int
		from *net.UDPAddr
	}
	won := make(chan hit, len(socks))
	var wg sync.WaitGroup
	for i, s := range socks {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 64)
			for ctx.Err() == nil {
				s.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
				n, from, err := s.ReadFrom(buf)
				if err != nil {
					if errors.Is(err, os.ErrDeadlineExceeded) {
						continue
					}
					var ne net.Error
					if errors.As(err, &ne) && ne.Timeout() {
						continue
					}
					return
				}
				if ua, ok := from.(*net.UDPAddr); ok && isCheck(buf[:n], nb) {
					won <- hit{i, ua}
					cancel()
					return
				}
			}
		}()
	}
	wg.Wait()
	for _, s := range socks {
		s.SetReadDeadline(time.Time{})
	}
	select {
	case h := <-won:
		return h.i, h.from, nil
	default:
		return -1, nil, ErrNoRoute
	}
}

// candAddrs resolves the candidates of family.
func candAddrs(cands []Cand, family string) []*net.UDPAddr {
	var out []*net.UDPAddr
	for _, c := range cands {
		ua, err := net.ResolveUDPAddr(Network(family), c.Addr)
		if err == nil && inFamily(ua.IP, family) && ua.Port > 0 {
			out = append(out, ua)
		}
	}
	return out
}

// kindOf is the kind of the candidate at addr (""= none: a mapping the
// other side did not know, e.g. a NAT that rewrote the port).
func kindOf(cands []Cand, addr *net.UDPAddr) string {
	for _, c := range cands {
		ua, err := net.ResolveUDPAddr("udp", c.Addr)
		if err == nil && ua.IP.Equal(addr.IP) && ua.Port == addr.Port {
			return c.Kind
		}
	}
	return ""
}
