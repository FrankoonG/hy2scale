package client

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/FrankoonG/hy2scale/clientkit/client/datagram"
	"github.com/FrankoonG/hy2scale/clientkit/dnssrv"
	"github.com/FrankoonG/hy2scale/clientkit/engine"
	"github.com/FrankoonG/hy2scale/clientkit/netstack"
	"github.com/FrankoonG/hy2scale/clientkit/overlay"
	"github.com/FrankoonG/hy2scale/clientkit/platform"
	"github.com/FrankoonG/hy2scale/core/policy"
)

// handler serves the flows of one capture session.
type handler struct {
	client *Client
	ctx    context.Context
	cancel context.CancelFunc
	stack  *netstack.Stack
	dns    dnssrv.Server

	mu     sync.Mutex
	active sync.WaitGroup
}

func (h *handler) begin() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.ctx.Err() != nil {
		return false
	}
	h.active.Add(1)
	return true
}

func (h *handler) stop() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.cancel()
}

// recordDial serializes flow publication with session shutdown.
func (h *handler) recordDial(info FlowInfo, src, dst netip.AddrPort, err error, closeFlow func()) (*flow, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.ctx.Err() != nil {
		return nil, false
	}
	if err != nil {
		id := h.client.flows.ended(info, err)
		h.client.findFlowProcess(id, info.Net, src, dst)
		return nil, true
	}
	f := h.client.flows.add(info, closeFlow)
	h.client.findFlowProcess(f.info.ID, info.Net, src, dst)
	return f, true
}

// closeOnCancel closes the endpoint when the session ends and returns a
// cleanup that also closes it on normal completion.
func closeOnCancel(ctx context.Context, conn net.Conn) func() {
	closeConn := sync.OnceFunc(func() { conn.Close() })
	stop := context.AfterFunc(ctx, closeConn)
	return func() {
		stop()
		closeConn()
	}
}

func isDNS(dst netip.AddrPort) bool {
	a := dst.Addr()
	return dst.Port() == 53 && (a == DNSAddr4 || a == DNSAddr6)
}

// refused reports a flow that must not be dialed on: one to the client's
// own addresses, which answer DNS only (programs try DNS over TLS at the
// system's resolver), or one of the client's own connections come back.
// Dialed on, either could return through the capture again and again until
// the system has no port left.
func (h *handler) refused(network string, src, dst netip.AddrPort) bool {
	return ownAddr(dst.Addr()) || h.client.sentBack(network, src, dst)
}

func (h *handler) HandleTCP(src, dst netip.AddrPort, conn *netstack.TCPConn) {
	if !h.begin() {
		conn.Close()
		return
	}
	defer h.active.Done()
	defer closeOnCancel(h.ctx, conn)()
	if isDNS(dst) || h.client.askedOnUplink("tcp", src, dst) {
		h.dns.ServeTCP(h.ctx, conn)
		return
	}
	if h.refused("tcp", src, dst) {
		conn.Reset()
		return
	}
	if manager := h.client.overlay.Load(); manager != nil && manager.ClaimsDestination(dst.Addr()) {
		conn.Reset()
		return
	}
	rules := h.client.rules.Load()
	if rules == nil {
		conn.Reset()
		return
	}
	defer closeOnCancel(rules.ctx, conn)()
	if h.client.rejectDoH(dst) && !h.client.ownFlow("tcp", src, dst) {
		conn.Reset()
		return
	}
	if manager := h.client.overlay.Load(); manager != nil && h.client.eng.Config().Capture.Mode != engine.CaptureGlobal {
		if upstream, selected, err := manager.DialConfiguredExit(rules.ctx, "tcp", src.Port(), dst); selected {
			if err != nil {
				conn.Reset()
				return
			}
			overlay.Bridge(rules.ctx, conn, upstream, false)
			return
		}
	}
	t := h.client.flows
	host := h.client.eng.Names().Lookup(dst.Addr())
	up, peeked, d, via, err := h.client.eng.DialTCP(rules.ctx, engine.Flow{Network: "tcp", Src: src, Dst: dst}, conn)
	if up != nil {
		defer closeOnCancel(rules.ctx, up)()
	}
	fi := describe("tcp", src, dst, host, d)
	fi.Via = via
	f, active := h.recordDial(fi, src, dst, err, func() { conn.Close(); up.Close() })
	if !active {
		return
	}
	if err != nil {
		if deny, reject := engine.IsDeny(err); deny && !reject {
			blackhole(conn)
			return
		}
		conn.Reset() // a reject, or the destination is unreachable
		return
	}
	if len(peeked) > 0 {
		n, err := up.Write(peeked)
		t.count(f, true, n)
		if err != nil {
			up.Close()
			conn.Reset()
			t.done(f, err)
			return
		}
	}
	relayTCP(conn, up, t, f)
	t.done(f, nil)
}

// blackholeFor bounds how long a dropped TCP connection is held.
const blackholeFor = 2 * time.Minute

// blackhole is a silent drop after the handshake (the decision may need
// the client's first bytes, so the handshake is already done): nothing is
// answered and nothing is closed until the client gives up, or until
// blackholeFor, as with a destination that never responds.
func blackhole(conn *netstack.TCPConn) {
	conn.SetDeadline(time.Now().Add(blackholeFor))
	io.Copy(io.Discard, conn)
	conn.Reset()
}

type closeWriter interface{ CloseWrite() error }

// halfCloseGrace bounds how long the surviving direction may run after
// the other one ended (as hy2scale's proxies do): long enough for a
// request/response to finish, short enough that a peer that never sends
// its FIN cannot hold the flow.
const halfCloseGrace = 30 * time.Second

// relayTCP copies both ways. When a direction reaches EOF the other side
// gets a half-close (CloseWrite) so it sees a clean FIN and its response
// still flows back; a connection that cannot carry a half-close (a relay
// stream: hysteria's Close also cancels reading) is left open instead,
// and in both cases the surviving direction is bounded by
// halfCloseGrace. A copy error tears both down.
// a is the device's side, b the upstream; bytes a→b count as up.
func relayTCP(a, b net.Conn, t *flows, f *flow) {
	var wg sync.WaitGroup
	var once sync.Once
	abort := func() { once.Do(func() { a.Close(); b.Close() }) }
	cp := func(dst, src net.Conn) {
		defer wg.Done()
		if _, err := io.Copy(countWriter{w: dst, t: t, f: f, up: dst == b}, src); err != nil {
			abort()
			return
		}
		halfClose(dst)
		src.SetReadDeadline(time.Now().Add(halfCloseGrace))
		dst.SetReadDeadline(time.Now().Add(halfCloseGrace))
	}
	wg.Add(2)
	go cp(a, b)
	go cp(b, a)
	wg.Wait()
	a.Close()
	b.Close()
}

// halfClose ends c's write side only, when it can.
func halfClose(c net.Conn) {
	if cw, ok := c.(closeWriter); ok {
		cw.CloseWrite()
		return
	}
	if nh, ok := c.(interface{ NoHalfClose() bool }); ok && nh.NoHalfClose() {
		return // closing would abort the response still in flight
	}
	c.Close()
}

// udpIdle ends a UDP flow with no traffic either way.
const udpIdle = 2 * time.Minute

func (h *handler) HandleUDP(src, dst netip.AddrPort, conn net.Conn) {
	if !h.begin() {
		conn.Close()
		return
	}
	defer h.active.Done()
	defer closeOnCancel(h.ctx, conn)()
	if isDNS(dst) || h.client.askedOnUplink("udp", src, dst) {
		h.dns.ServeUDP(h.ctx, conn)
		return
	}
	if h.refused("udp", src, dst) {
		conn.Close()
		h.stack.Unreachable(src, dst, 17)
		return
	}
	if manager := h.client.overlay.Load(); manager != nil && manager.ClaimsDestination(dst.Addr()) {
		conn.Close()
		h.stack.Unreachable(src, dst, 17)
		return
	}
	rules := h.client.rules.Load()
	if rules == nil {
		conn.Close()
		return
	}
	defer closeOnCancel(rules.ctx, conn)()
	if h.client.rejectDoH(dst) && !h.client.ownFlow("udp", src, dst) {
		h.stack.Unreachable(src, dst, 17)
		return
	}
	if manager := h.client.overlay.Load(); manager != nil && h.client.eng.Config().Capture.Mode != engine.CaptureGlobal {
		if upstream, selected, err := manager.DialConfiguredExit(rules.ctx, "udp", src.Port(), dst); selected {
			if err != nil {
				h.stack.Unreachable(src, dst, 17)
				return
			}
			overlay.Bridge(rules.ctx, conn, upstream, true)
			return
		}
	}
	t := h.client.flows
	host := h.client.eng.Names().Lookup(dst.Addr())
	up, peeked, d, via, err := h.client.eng.DialUDP(rules.ctx, engine.Flow{Network: "udp", Src: src, Dst: dst}, conn)
	if up != nil {
		defer closeOnCancel(rules.ctx, up)()
	}
	fi := describe("udp", src, dst, host, d)
	fi.Via = via
	f, active := h.recordDial(fi, src, dst, err, func() { conn.Close(); up.Close() })
	if !active {
		return
	}
	if err != nil {
		// a reject, or an exit without the address's family: unreachable,
		// so the application tries another address (QUIC: TCP) at once
		if deny, reject := engine.IsDeny(err); deny && reject || errors.Is(err, engine.ErrNoFamily) {
			h.stack.Unreachable(src, dst, 17)
		}
		return // dropped, or unreachable
	}
	for _, b := range peeked {
		if n, err := up.Write(b); err == nil {
			t.count(f, true, n)
		}
	}
	datagram.Relay(conn, up, udpIdle, func(upload bool, count int) { t.count(f, upload, count) })
	t.done(f, nil)
}

func (h *handler) HandleEcho(e *netstack.Echo) {
	if !h.begin() {
		return
	}
	defer h.active.Done()
	if ownAddr(e.Dst) {
		e.Reply(nil)
		return
	}
	if manager := h.client.overlay.Load(); manager != nil && manager.ClaimsDestination(e.Dst) {
		return
	}
	rules := h.client.rules.Load()
	if rules == nil {
		return
	}
	if manager := h.client.overlay.Load(); manager != nil && h.client.eng.Config().Capture.Mode != engine.CaptureGlobal && manager.SelectsExit(e.Dst) {
		return
	}
	ctx, cancel := context.WithTimeout(rules.ctx, 5*time.Second)
	defer cancel()
	conn, d, err := h.client.eng.DialEcho(ctx, e.Src, e.Dst)
	if err != nil {
		return // denied or the exit is unreachable: no reply, as on a real network
	}
	if conn == nil {
		h.client.echoHere(ctx, e, d)
		return
	}
	defer closeOnCancel(ctx, conn)()
	// hy2scale echo flow: 2-byte sequence number + data, both ways
	msg := make([]byte, 2+len(e.Data))
	binary.BigEndian.PutUint16(msg, e.Seq)
	copy(msg[2:], e.Data)
	if _, err := conn.Write(msg); err != nil {
		return
	}
	conn.SetReadDeadline(time.Now().Add(4 * time.Second))
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if err != nil || n < 2 || binary.BigEndian.Uint16(buf) != e.Seq {
		return
	}
	e.Reply(append([]byte(nil), buf[2:n]...))
}

// echoHere answers an echo whose decision is the default route with a
// real ping from this device over the uplink (captured destinations reach
// this when the capture set is larger than the policy needs). A platform
// without a pinger gets no reply: a false reply would claim reachability
// nobody checked.
func (c *Client) echoHere(ctx context.Context, e *netstack.Echo, d policy.Decision) {
	p, ok := c.plat.(platform.Pinger)
	if !ok {
		return
	}
	ttl := 0
	if e.TTL > 1 {
		ttl = int(e.TTL) - 1 // this device is one hop
	}
	data, err := p.Ping(ctx, e.Dst, e.Seq, e.Data, ttl)
	if err != nil {
		return
	}
	e.Reply(data)
}
