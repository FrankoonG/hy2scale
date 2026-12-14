package pnat

import (
	"errors"
	"net"
	"os"
	"sync"
	"time"
)

// Session carries one owner's packets: a Write is one IPv4 packet from the
// owner's side (translated and sent out of the link), a Read the next
// packet for it (a translated reply). Writes never fail for a packet that is
// dropped (as on a network); only a closed session fails.
type Session struct {
	n *NAT
	o *owner
	q chan []byte

	closeOnce sync.Once
	done      chan struct{}

	dlMu sync.Mutex
	rdl  time.Time
	kick chan struct{}
}

// queueLen: packets waiting for the session's reader before more are
// dropped (a router's queue).
const queueLen = 4096

var errClosedSession = errors.New("pnat: session closed")

func newSession(n *NAT) *Session {
	return &Session{n: n, q: make(chan []byte, queueLen), done: make(chan struct{}), kick: make(chan struct{})}
}

// deliver queues p (owned by the session from now on) for the reader.
func (s *Session) deliver(p []byte) {
	select {
	case s.q <- p:
	default:
		s.n.drop()
	}
}

func (s *Session) Read(b []byte) (int, error) {
	for {
		s.dlMu.Lock()
		dl, kick := s.rdl, s.kick
		s.dlMu.Unlock()
		var timeout <-chan time.Time
		if !dl.IsZero() {
			d := time.Until(dl)
			if d <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			t := time.NewTimer(d)
			timeout = t.C
			defer t.Stop()
		}
		select {
		case p := <-s.q:
			return copy(b, p), nil
		case <-s.done:
			return 0, errClosedSession
		case <-timeout:
			return 0, os.ErrDeadlineExceeded
		case <-kick:
		}
	}
}

func (s *Session) Write(b []byte) (int, error) {
	select {
	case <-s.done:
		return 0, errClosedSession
	default:
	}
	if len(b) < 20 {
		// shorter than any IP header: a client opening its session
		// (core/node DialPacket), not a packet
		return len(b), nil
	}
	p := make([]byte, len(b))
	copy(p, b)
	s.n.outbound(s, p)
	return len(b), nil
}

// Close ends the session; the owner's entries stay until they time out (a
// new session with the same key picks them up).
func (s *Session) Close() error {
	s.closeOnce.Do(func() {
		close(s.done)
		s.n.detach(s)
	})
	return nil
}

type sessAddr struct{}

func (sessAddr) Network() string { return "ip" }
func (sessAddr) String() string  { return "packet" }

func (s *Session) LocalAddr() net.Addr  { return sessAddr{} }
func (s *Session) RemoteAddr() net.Addr { return sessAddr{} }

func (s *Session) SetDeadline(t time.Time) error { return s.SetReadDeadline(t) }

func (s *Session) SetReadDeadline(t time.Time) error {
	s.dlMu.Lock()
	s.rdl = t
	close(s.kick)
	s.kick = make(chan struct{})
	s.dlMu.Unlock()
	return nil
}

func (s *Session) SetWriteDeadline(time.Time) error { return nil }
