package app

import (
	"cmp"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/FrankoonG/hy2scale/core/audit"
	"github.com/FrankoonG/hy2scale/core/policy"
	"github.com/FrankoonG/hy2scale/core/sockmark"
)

// SOCKS5 UDP ASSOCIATE (RFC 1928 section 7). The client signs in over TCP and
// sends its datagrams, each naming its destination, to the UDP address it is
// told; they are taken from the address of that TCP connection and for as long
// as it lives. As with Trojan, one routed flow is kept per destination, so
// exits, rules, limits and audit are those of any other flow.
//
// A datagram carries no credentials. Everything one user sends from one address
// comes to the listener's own port (one port to open in a firewall) and is one
// client here, however many associations it holds: which of them a datagram is
// for cannot be told, and its flows last while any is open. Another user behind
// the same address gets a port of its own, so that no datagram is ever taken
// for somebody else's.

const (
	socksUDPQueue    = 64   // datagrams waiting for a flow's dial or the user's rate
	socksUDPMaxFlows = 1024 // flows of one client, trojanMaxUDPFlows for each association
)

// socksUDP: the clients of one SOCKS5 listener.
type socksUDP struct {
	a   *App
	ctx context.Context // the listener's
	pc  *ProxyConfig

	mu     sync.Mutex
	shared map[netip.AddrPort]*socksSocket // on the listener's port, by local address; open while used
}

func newSocksUDP(ctx context.Context, a *App, pc *ProxyConfig) *socksUDP {
	return &socksUDP{a: a, ctx: ctx, pc: pc, shared: map[netip.AddrPort]*socksSocket{}}
}

// socksSocket is a UDP socket with the clients served on it, by address.
type socksSocket struct {
	conn    *net.UDPConn
	key     netip.AddrPort // in socksUDP.shared; zero: one client's own
	mu      sync.Mutex
	clients map[netip.Addr]*socksClient
}

// socksClient is a user at one address with at least one association.
type socksClient struct {
	s         *socksUDP
	sock      *socksSocket
	addr      netip.Addr
	name, row string // who signed in ("": no users are configured)
	ctx       context.Context
	cancel    context.CancelFunc
	sid       string
	meter     *userMeter
	conns     map[net.Conn]struct{} // its associations (socksUDP.mu held)

	mu     sync.Mutex
	user   *UserConfig // as of the last sign-in
	room   int         // for flows
	closed bool
	flows  map[socksFlowKey]*socksFlow
	wg     sync.WaitGroup
}

type socksFlowKey struct {
	from netip.AddrPort // the client's socket
	dst  string
}

type socksFlow struct {
	c     *socksClient
	key   socksFlowKey
	head  []byte // of its replies: the destination as the client wrote it
	queue chan []byte
}

// serve runs the association asked for on conn until conn ends.
func (s *socksUDP) serve(conn net.Conn, user *UserConfig, row string) {
	peer, ok1 := addrPortOf(conn.RemoteAddr())
	local, ok2 := addrPortOf(conn.LocalAddr())
	if !ok1 || !ok2 {
		socksReply(conn, 0x01, netip.AddrPort{})
		return
	}
	c, err := s.join(conn, peer.Addr(), local, user, row)
	if err != nil {
		socksReply(conn, 0x01, netip.AddrPort{})
		return
	}
	defer s.leave(c, conn)
	// the listener stopping, or the user's limit, ends the association
	defer context.AfterFunc(c.ctx, func() { conn.Close() })()
	bound, _ := addrPortOf(c.sock.conn.LocalAddr())
	if socksReply(conn, 0x00, netip.AddrPortFrom(socksBindAddr(local.Addr(), peer.Addr()), bound.Port())) != nil {
		return
	}
	_, _ = io.Copy(io.Discard, conn)
}

// join adds an association to its client, made with its socket when it is the
// first one.
func (s *socksUDP) join(conn net.Conn, addr netip.Addr, local netip.AddrPort, user *UserConfig, row string) (*socksClient, error) {
	name := ""
	if user != nil {
		name = user.Username
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sock := s.shared[local]
	if sock != nil {
		if c := sock.clients[addr]; c != nil {
			if c.name == name && c.row == row && c.ctx.Err() == nil {
				c.conns[conn] = struct{}{}
				c.mu.Lock()
				c.user, c.room = user, min(len(c.conns)*trojanMaxUDPFlows, socksUDPMaxFlows)
				c.mu.Unlock()
				return c, nil
			}
			sock = nil
		}
	} else if bound, err := sockmark.ListenUDP("udp", net.UDPAddrFromAddrPort(local)); err == nil {
		sock = &socksSocket{conn: bound, key: local, clients: map[netip.Addr]*socksClient{}}
		s.shared[local] = sock
		go sock.run()
	}
	if sock == nil { // another user's there, or the port is another server's
		bound, err := sockmark.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(local.Addr(), 0)))
		if err != nil {
			return nil, err
		}
		sock = &socksSocket{conn: bound, clients: map[netip.Addr]*socksClient{}}
		go sock.run()
	}
	c := &socksClient{s: s, sock: sock, addr: addr, name: name, row: row, user: user, room: trojanMaxUDPFlows,
		conns: map[net.Conn]struct{}{conn: {}}, flows: map[socksFlowKey]*socksFlow{}}
	c.ctx, c.cancel = context.WithCancel(s.ctx)
	c.sid = s.a.Sessions.Connect(name, addr.String(), "socks5", c.cancel)
	c.meter = s.a.newUserMeter(name, c.sid, c.cancel)
	sock.mu.Lock()
	sock.clients[addr] = c
	sock.mu.Unlock()
	return c, nil
}

// leave takes an association off its client; the last one ends the client's
// flows, and the last client closes the socket.
func (s *socksUDP) leave(c *socksClient, conn net.Conn) {
	s.mu.Lock()
	delete(c.conns, conn)
	last := len(c.conns) == 0
	if last {
		sock := c.sock
		sock.mu.Lock()
		delete(sock.clients, c.addr)
		if len(sock.clients) == 0 {
			sock.conn.Close()
			if s.shared[sock.key] == sock {
				delete(s.shared, sock.key)
			}
		}
		sock.mu.Unlock()
	}
	s.mu.Unlock()
	if !last {
		return
	}
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	c.cancel()
	c.wg.Wait()
	s.a.Sessions.Disconnect(c.sid, 0, 0)
	c.meter.done()
}

// socksBindAddr is the address a client is told to send to: the one it reached
// this node at, or none (then it uses that of the server it knows) when that
// is a private address behind a port mapping.
func socksBindAddr(local, client netip.Addr) netip.Addr {
	private := func(ip netip.Addr) bool { return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() }
	if private(local) && !private(client) {
		if local.Is4() {
			return netip.IPv4Unspecified()
		}
		return netip.IPv6Unspecified()
	}
	return local.WithZone("")
}

func addrPortOf(addr net.Addr) (netip.AddrPort, bool) {
	a, ok := addr.(interface{ AddrPort() netip.AddrPort })
	if !ok {
		return netip.AddrPort{}, false
	}
	ap := a.AddrPort()
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), ap.IsValid()
}

func (sock *socksSocket) run() {
	buf := make([]byte, 65535)
	for {
		n, from, err := sock.conn.ReadFromUDPAddrPort(buf)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			continue // an ICMP error of an earlier reply
		}
		from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
		// RSV RSV FRAG; fragments are not supported (RFC 1928: dropped then)
		if n < 4 || buf[2] != 0 {
			continue
		}
		sock.mu.Lock()
		c := sock.clients[from.Addr()]
		sock.mu.Unlock()
		if c == nil {
			continue // no association from there
		}
		host, port, atyp, payload, err := parseSocksAddrUDP(buf[3:n])
		if err != nil || port == 0 || host == "" {
			continue
		}
		c.take(from, host, port, atyp, slices.Clone(payload))
	}
}

// take hands a datagram to its flow, a new one when there is none. It never
// waits: what a flow cannot take is dropped, as anywhere on a datagram's way.
func (c *socksClient) take(from netip.AddrPort, host string, port uint16, atyp byte, payload []byte) {
	key := socksFlowKey{from, net.JoinHostPort(host, strconv.Itoa(int(port)))}
	c.mu.Lock()
	defer c.mu.Unlock()
	f := c.flows[key]
	if f == nil {
		if c.closed || len(c.flows) >= c.room {
			return
		}
		f = &socksFlow{c: c, key: key, head: append([]byte{0, 0, 0}, buildSocksAddrUDP(atyp, host, port)...),
			queue: make(chan []byte, socksUDPQueue)}
		c.flows[key] = f
		c.wg.Add(1)
		go f.run(c.user)
	}
	select {
	case f.queue <- payload:
	default:
	}
}

func (f *socksFlow) run(user *UserConfig) {
	c := f.c
	defer c.wg.Done()
	defer func() {
		c.mu.Lock()
		delete(c.flows, f.key)
		c.mu.Unlock()
	}()
	a, from := c.s.a, net.UDPAddrFromAddrPort(f.key.from)
	af := beginUserFlow(audit.InSOCKS5, "udp", Ident(c.name, c.row), from, f.key.dst)
	// a listener selection overrides the user's
	sel := userSelRow(user, c.row)
	if ps := proxySel(c.s.pc); ps.set() {
		sel = ps
	}
	rt := a.route(sel, a.userSrc(policy.KindSOCKS5, user, from), "udp", f.key.dst).viaListener(c.s.pc)
	up, err := rt.dialUDP(audit.NewContext(withRestrict(c.ctx, a.userRestrict(c.name)), af), from.IP.IsLoopback())
	if err != nil {
		af.End(err)
		return
	}
	// closed when the client leaves, also under a write that waits
	stop := context.AfterFunc(c.ctx, func() { up.Close() })
	defer stop()
	idle := min(udpFlowIdle, vpnUDPIdle(f.key.dst))
	back := make(chan struct{})
	var refused error // no answer ever came, for this reason (once back is closed)
	go func() {
		defer close(back)
		b, answered := make([]byte, 65535), false
		for {
			_ = up.SetReadDeadline(time.Now().Add(idle))
			n, err := up.Read(b)
			if err != nil {
				if !answered && !errors.Is(err, os.ErrDeadlineExceeded) && !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.EOF) {
					refused = err
				}
				return
			}
			answered = true
			c.meter.add(0, int64(n))
			af.Add(0, int64(n))
			_, _ = c.sock.conn.WriteToUDPAddrPort(append(slices.Clone(f.head), b[:n]...), f.key.from)
		}
	}()
	for open := true; open; {
		select {
		case <-back:
			open = false
		case payload := <-f.queue:
			_ = up.SetReadDeadline(time.Now().Add(idle)) // it is in use
			if _, err = up.Write(payload); err != nil {
				open = false
				break
			}
			c.meter.add(int64(len(payload)), 0)
			af.AddData(payload, true)
		}
	}
	up.Close()
	<-back
	err = cmp.Or(err, refused)
	if c.ctx.Err() != nil {
		err = nil
	}
	af.End(err)
}

// socksReply answers a SOCKS5 request.
func socksReply(w io.Writer, code byte, bound netip.AddrPort) error {
	atyp, ip := byte(0x01), bound.Addr()
	if !ip.IsValid() {
		ip = netip.IPv4Unspecified()
	} else if !ip.Is4() {
		atyp = 0x04
	}
	_, err := w.Write(append([]byte{0x05, code, 0x00}, buildSocksAddrUDP(atyp, ip.String(), bound.Port())...))
	return err
}
