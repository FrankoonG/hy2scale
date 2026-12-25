// Package sockmark marks hy2scale's own sockets (SO_MARK) so the system
// traffic capture (core/policy/capture) never takes them over: every
// outbound socket the node opens — peer (QUIC) sockets, relay and exit
// dials, direct dials, resolvers, HTTP clients, VPN listeners — goes
// through one of these helpers. The mark is Linux only; without
// CAP_NET_ADMIN it cannot be set and the helpers dial unmarked (the
// capture is unavailable there anyway).
//
// On every platform an application may also inject its own Control hook
// (SetControl), run on each of these sockets after the mark: e.g. a client
// that captures the system's traffic binds its own sockets to the physical
// interface so they never loop back into its tunnel.
package sockmark

import (
	"context"
	"net"
	"sync/atomic"
	"syscall"
	"time"
)

// ControlFunc is a net.Dialer / net.ListenConfig Control hook.
type ControlFunc = func(network, address string, c syscall.RawConn) error

var hook atomic.Pointer[ControlFunc]

// SetControl installs fn as the application's hook, run on every socket
// these helpers open (after the mark, on every platform); nil removes it.
// An error from fn fails the dial or listen. Set it before the node starts:
// sockets opened earlier are not revisited.
func SetControl(fn ControlFunc) {
	if fn == nil {
		hook.Store(nil)
		return
	}
	hook.Store(&fn)
}

// Control marks the socket (Linux) and runs the application's hook.
func Control(network, address string, c syscall.RawConn) error {
	if err := mark(network, address, c); err != nil {
		return err
	}
	if h := hook.Load(); h != nil {
		return (*h)(network, address, c)
	}
	return nil
}

// Conn marks an existing socket (anything with SyscallConn) and runs the
// application's hook on it, with the network and remote address it has.
func Conn(c any) {
	markConn(c)
	h := hook.Load()
	sc, ok := c.(syscall.Conn)
	if h == nil || !ok {
		return
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return
	}
	network, address := "", ""
	if nc, ok := c.(interface{ LocalAddr() net.Addr }); ok && nc.LocalAddr() != nil {
		network = nc.LocalAddr().Network()
	}
	if rc, ok := c.(interface{ RemoteAddr() net.Addr }); ok && rc.RemoteAddr() != nil {
		address = rc.RemoteAddr().String()
	}
	(*h)(network, address, rc)
}

// hooked: an application hook is installed.
func hooked() bool { return hook.Load() != nil }

// Mark is the SO_MARK of hy2scale's sockets. The capture's OUTPUT chain
// returns early for packets carrying it.
const Mark = 0x1234

// Chain returns a Control hook that marks the socket and then runs ctl
// (nil = none).
func Chain(ctl func(network, address string, c syscall.RawConn) error) func(network, address string, c syscall.RawConn) error {
	if ctl == nil {
		return Control
	}
	return func(network, address string, c syscall.RawConn) error {
		if err := Control(network, address, c); err != nil {
			return err
		}
		return ctl(network, address, c)
	}
}

// Dialer returns a copy of d whose sockets are marked.
func Dialer(d net.Dialer) *net.Dialer {
	d.Control = Chain(d.Control)
	return &d
}

// ListenConfig returns a copy of lc whose sockets are marked.
func ListenConfig(lc net.ListenConfig) *net.ListenConfig {
	lc.Control = Chain(lc.Control)
	return &lc
}

// DialContext dials like net.Dialer.DialContext, marked.
func DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return Dialer(net.Dialer{}).DialContext(ctx, network, addr)
}

// DialTimeout dials like net.DialTimeout, marked.
func DialTimeout(network, addr string, timeout time.Duration) (net.Conn, error) {
	return Dialer(net.Dialer{Timeout: timeout}).Dial(network, addr)
}

// ListenUDP opens a UDP socket like net.ListenUDP, marked.
func ListenUDP(network string, laddr *net.UDPAddr) (*net.UDPConn, error) {
	addr := ""
	if laddr != nil {
		addr = laddr.String()
	}
	pc, err := ListenConfig(net.ListenConfig{}).ListenPacket(context.Background(), network, addr)
	if err != nil {
		return nil, err
	}
	return pc.(*net.UDPConn), nil
}

// ListenPacket opens a packet socket like net.ListenPacket, marked.
func ListenPacket(network, addr string) (net.PacketConn, error) {
	return ListenConfig(net.ListenConfig{}).ListenPacket(context.Background(), network, addr)
}
