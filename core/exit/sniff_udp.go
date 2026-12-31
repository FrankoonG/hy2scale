package exit

import (
	"context"
	"net"
	"os"
	"sync"
	"time"

	"github.com/FrankoonG/hy2scale/core/audit"
	"github.com/FrankoonG/hy2scale/core/sniff"
)

// Host-name recovery for datagram flows: a QUIC client names the site in
// its first packets as a TLS one does (core/sniff QUIC), and the name is
// used under the same rules (sniff.go). Other datagrams are known by the
// flow's first one, so only QUIC flows whose hello takes several datagrams
// wait at all.

// WantSniffUDP reports whether a datagram flow to dst is looked into: dst
// is a public IP (as WantSniff).
func WantSniffUDP(dst string) bool { return publicIP(dst) }

// PeekQUIC reads the first datagrams of a client's flow (one Read = one
// datagram) until they hold the whole QUIC hello, turn out not to be QUIC,
// or the window ends. It returns them as they came, for the caller to send
// on once the flow is dialled (DialSniffedUDP), and the usable host name, ""
// for none.
func PeekQUIC(conn net.Conn) (datagrams [][]byte, name string) {
	_ = conn.SetReadDeadline(time.Now().Add(SniffWindow))
	defer conn.SetReadDeadline(time.Time{})
	var hello sniff.QUIC
	buf := make([]byte, 65535)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			break
		}
		d := append([]byte(nil), buf[:n]...)
		datagrams = append(datagrams, d)
		if hello.Add(d) {
			break
		}
	}
	return datagrams, usableName(hello.Host())
}

// DialSniffedUDP is DialSniffed for a datagram flow to the IP destination
// dst whose client named the host name ("" = none, dst is dialled).
func (e *Engine) DialSniffedUDP(ctx context.Context, route RouteFunc, here func(context.Context, string) (net.Conn, error),
	dst, name string, localClient bool) (net.Conn, error) {
	c, err := e.dialNamed(ctx, "udp", route, here, dst, usableName(name), localClient)
	if err != nil {
		audit.FromContext(ctx).Fail(audit.ResultError, err)
	}
	return c, err
}

const (
	// deferredUDPQueue: datagrams kept while a flow is dialled.
	deferredUDPQueue = 64
	deferredUDPDial  = 35 * time.Second
)

// deferredUDPConn is the datagram flow handed out before it is dialled:
// what the client sends is kept until it names the host, or shows it will
// not, and then goes out first, in order.
type deferredUDPConn struct {
	dial   func(ctx context.Context, name string) (net.Conn, error)
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{} // closed once actual or err is set

	mu        sync.Mutex
	hello     sniff.QUIC
	queue     [][]byte
	timer     *time.Timer
	started   bool // the dial has begun
	finished  bool // done is closed
	closed    bool
	actual    net.Conn
	err       error
	rDeadline time.Time
	wDeadline time.Time
	moved     chan struct{} // closed when rDeadline changes
}

// NewDeferredUDP returns a datagram flow that is dialled once its first
// datagrams were looked into: at the first one unless that starts a QUIC
// hello continued in another, then at the end of the hello or of the window.
// The dial gets ctx's values; it is ended by Close, not by ctx.
func NewDeferredUDP(ctx context.Context, dial func(ctx context.Context, name string) (net.Conn, error)) net.Conn {
	c := &deferredUDPConn{dial: dial, done: make(chan struct{}), moved: make(chan struct{})}
	c.ctx, c.cancel = context.WithCancel(context.WithoutCancel(ctx))
	return c
}

func (c *deferredUDPConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	if c.finished {
		conn, err := c.actual, c.err
		c.mu.Unlock()
		if err != nil {
			return 0, err
		}
		return conn.Write(b)
	}
	if len(c.queue) < deferredUDPQueue {
		c.queue = append(c.queue, append([]byte(nil), b...))
	}
	if c.started {
		c.mu.Unlock()
		return len(b), nil
	}
	if !c.hello.Add(b) {
		if c.timer == nil {
			c.timer = time.AfterFunc(SniffWindow, func() { c.commit() })
		}
		c.mu.Unlock()
		return len(b), nil
	}
	c.mu.Unlock()
	if err := c.commit(); err != nil {
		return 0, err
	}
	return len(b), nil
}

// commit dials once and sends what was kept.
func (c *deferredUDPConn) commit() error {
	c.mu.Lock()
	if c.started {
		c.mu.Unlock()
		return nil
	}
	c.started = true
	if c.timer != nil {
		c.timer.Stop()
	}
	name := usableName(c.hello.Host())
	c.hello = sniff.QUIC{}
	c.mu.Unlock()

	ctx, cancel := context.WithTimeout(c.ctx, deferredUDPDial)
	conn, err := c.dial(ctx, name)
	cancel()

	c.mu.Lock()
	for err == nil && len(c.queue) > 0 && !c.closed {
		q := c.queue
		c.queue = nil
		c.mu.Unlock()
		for _, d := range q {
			conn.Write(d)
		}
		c.mu.Lock()
	}
	defer c.mu.Unlock()
	c.queue = nil
	if c.closed {
		if conn != nil {
			conn.Close()
		}
		return net.ErrClosed
	}
	c.actual, c.err = conn, err
	if conn != nil {
		if !c.rDeadline.IsZero() {
			_ = conn.SetReadDeadline(c.rDeadline)
		}
		if !c.wDeadline.IsZero() {
			_ = conn.SetWriteDeadline(c.wDeadline)
		}
	}
	c.finished = true
	close(c.done)
	return err
}

func (c *deferredUDPConn) Read(b []byte) (int, error) {
	for {
		c.mu.Lock()
		if c.finished {
			conn, err := c.actual, c.err
			c.mu.Unlock()
			if err != nil {
				return 0, err
			}
			return conn.Read(b)
		}
		until, moved := c.rDeadline, c.moved
		c.mu.Unlock()
		if until.IsZero() {
			select {
			case <-c.done:
			case <-moved:
			}
			continue
		}
		left := time.Until(until)
		if left <= 0 {
			return 0, os.ErrDeadlineExceeded
		}
		t := time.NewTimer(left)
		select {
		case <-c.done:
		case <-moved:
		case <-t.C:
		}
		t.Stop()
	}
}

func (c *deferredUDPConn) Close() error {
	c.cancel()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed, c.started = true, true
	if c.timer != nil {
		c.timer.Stop()
	}
	c.queue = nil
	if !c.finished {
		c.err, c.finished = net.ErrClosed, true
		close(c.done)
	}
	if c.actual != nil {
		return c.actual.Close()
	}
	return nil
}

func (c *deferredUDPConn) dialled() net.Conn {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.actual
}

func (c *deferredUDPConn) LocalAddr() net.Addr {
	if conn := c.dialled(); conn != nil {
		return conn.LocalAddr()
	}
	return &net.UDPAddr{}
}

func (c *deferredUDPConn) RemoteAddr() net.Addr {
	if conn := c.dialled(); conn != nil {
		return conn.RemoteAddr()
	}
	return &net.UDPAddr{}
}

func (c *deferredUDPConn) SetDeadline(t time.Time) error {
	c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}

func (c *deferredUDPConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.rDeadline = t
	conn := c.actual
	if conn == nil {
		close(c.moved)
		c.moved = make(chan struct{})
	}
	c.mu.Unlock()
	if conn != nil {
		return conn.SetReadDeadline(t)
	}
	return nil
}

func (c *deferredUDPConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.wDeadline = t
	conn := c.actual
	c.mu.Unlock()
	if conn != nil {
		return conn.SetWriteDeadline(t)
	}
	return nil
}
