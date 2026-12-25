package iface

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"

	"github.com/FrankoonG/hy2scale/core/sockmark"
)

// ICMP echo flows (proto.EchoFrom): dialled like a datagram flow to "ip:0",
// they come back as an echo conn. A Write is one echo request (2-byte
// sequence number, then the data) to the target; a Read is one echo reply
// from it, in the same form.

// errEchoName: an echo flow names an address, never a host name.
var errEchoName = errors.New("icmp echo: the target must be an address")

// echoTarget: the address of an echo flow's "ip:port" target.
func echoTarget(addr string) (netip.Addr, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return netip.Addr{}, err
	}
	ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return netip.Addr{}, errEchoName
	}
	return ip.Unmap().WithZone(""), nil
}

// echoConn is one echo flow's socket.
type echoConn struct {
	dst   netip.Addr
	local net.Addr
	// send writes one ICMP echo request message; recv reads the next ICMP
	// message, with the address it came from (invalid: the socket is
	// connected to dst).
	send func(msg []byte) error
	recv func(buf []byte) (int, netip.Addr, error)
	dl   interface {
		SetDeadline(time.Time) error
		SetReadDeadline(time.Time) error
		SetWriteDeadline(time.Time) error
	}
	close func() error
	id    int  // the echo ID to write (0 = the socket's own, set by its stack)
	match bool // replies carry id (a raw socket sees every reply of the host)
	buf   []byte
	mu    sync.Mutex
}

func (c *echoConn) v6() bool { return c.dst.Is6() }

func (c *echoConn) Write(b []byte) (int, error) {
	if len(b) < 2 {
		return 0, errors.New("icmp echo: short datagram")
	}
	var typ icmp.Type = ipv4.ICMPTypeEcho
	if c.v6() {
		typ = ipv6.ICMPTypeEchoRequest
	}
	m := icmp.Message{Type: typ, Body: &icmp.Echo{ID: c.id, Seq: int(binary.BigEndian.Uint16(b)), Data: b[2:]}}
	msg, err := m.Marshal(nil) // ICMPv6: the stack fills the checksum
	if err != nil {
		return 0, err
	}
	if err := c.send(msg); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *echoConn) Read(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.buf == nil {
		c.buf = make([]byte, 65536)
	}
	prot := 1
	if c.v6() {
		prot = 58
	}
	for {
		n, from, err := c.recv(c.buf)
		if err != nil {
			return 0, err
		}
		if from.IsValid() && from.Unmap().WithZone("") != c.dst {
			continue
		}
		m, err := icmp.ParseMessage(prot, c.buf[:n])
		if err != nil || m.Type != ipv4.ICMPTypeEchoReply && m.Type != ipv6.ICMPTypeEchoReply {
			continue
		}
		e, ok := m.Body.(*icmp.Echo)
		if !ok || c.match && e.ID != c.id {
			continue
		}
		if len(b) < 2+len(e.Data) {
			return 0, errors.New("icmp echo: short buffer")
		}
		binary.BigEndian.PutUint16(b, uint16(e.Seq))
		return 2 + copy(b[2:], e.Data), nil
	}
}

func (c *echoConn) Close() error {
	if c.match {
		echoIDs.put(c.id)
	}
	return c.close()
}

func (c *echoConn) LocalAddr() net.Addr                { return c.local }
func (c *echoConn) RemoteAddr() net.Addr               { return &net.IPAddr{IP: c.dst.AsSlice()} }
func (c *echoConn) SetDeadline(t time.Time) error      { return c.dl.SetDeadline(t) }
func (c *echoConn) SetReadDeadline(t time.Time) error  { return c.dl.SetReadDeadline(t) }
func (c *echoConn) SetWriteDeadline(t time.Time) error { return c.dl.SetWriteDeadline(t) }

// connEcho: an echo conn over a socket connected to dst that writes and
// reads whole ICMP messages (a netstack ping endpoint).
func connEcho(c net.Conn, dst netip.Addr) net.Conn {
	return &echoConn{dst: dst, local: c.LocalAddr(), dl: c,
		send:  func(msg []byte) error { _, err := c.Write(msg); return err },
		recv:  func(buf []byte) (int, netip.Addr, error) { n, err := c.Read(buf); return n, netip.Addr{}, err },
		close: c.Close}
}

// packetEcho: an echo conn over an unconnected ICMP socket.
func packetEcho(pc net.PacketConn, dst netip.Addr, raw bool) net.Conn {
	var to net.Addr = &net.UDPAddr{IP: dst.AsSlice()}
	if raw {
		to = &net.IPAddr{IP: dst.AsSlice()}
	}
	c := &echoConn{dst: dst, local: pc.LocalAddr(), dl: pc, close: pc.Close,
		send: func(msg []byte) error { _, err := pc.WriteTo(msg, to); return err },
		recv: func(buf []byte) (int, netip.Addr, error) {
			n, from, err := pc.ReadFrom(buf)
			var a netip.Addr
			switch v := from.(type) {
			case *net.IPAddr:
				a, _ = netip.AddrFromSlice(v.IP)
			case *net.UDPAddr:
				a, _ = netip.AddrFromSlice(v.IP)
			}
			return n, a, err
		}}
	if raw {
		c.id, c.match = echoIDs.get(), true
	}
	return c
}

// KernelEcho opens an echo flow to dst through the system: pinned to iface
// when bind, from source address src ("" = the system's choice). An
// unprivileged ping socket is used when the kernel allows it
// (net.ipv4.ping_group_range), else a raw one (root or CAP_NET_RAW).
func KernelEcho(ctx context.Context, dst netip.Addr, iface, src string, bind bool) (net.Conn, error) {
	var laddr netip.Addr
	if src != "" {
		a, err := netip.ParseAddr(src)
		if err != nil {
			return nil, fmt.Errorf("invalid source address %q", src)
		}
		laddr = a.Unmap()
		if laddr.Is4() != dst.Is4() {
			return nil, fmt.Errorf("source address %s does not match %s", src, dst)
		}
	}
	var ctl func(string, string, syscall.RawConn) error
	if bind {
		ctl = bindControl(iface)
	}
	ctl = sockmark.Chain(ctl)
	pc, err := pingSocket(dst.Is6(), laddr, ctl)
	if err == nil {
		return packetEcho(pc, dst, false), nil
	}
	first := err
	nw, any := "ip4:icmp", "0.0.0.0"
	if dst.Is6() {
		nw, any = "ip6:ipv6-icmp", "::"
	}
	if laddr.IsValid() {
		any = laddr.String()
	}
	lc := net.ListenConfig{Control: ctl}
	rpc, err := lc.ListenPacket(ctx, nw, any)
	if err != nil {
		return nil, fmt.Errorf("icmp echo: %v (ping socket: %v)", err, first)
	}
	return packetEcho(rpc, dst, true), nil
}

// echoIDs: the echo IDs of the raw sockets open at a time, kept distinct
// so no flow takes another's replies.
var echoIDs = &idPool{used: map[int]bool{}}

type idPool struct {
	mu   sync.Mutex
	used map[int]bool
}

func (p *idPool) get() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	for {
		id := 1 + rand.IntN(0xfffe)
		if !p.used[id] {
			p.used[id] = true
			return id
		}
	}
}

func (p *idPool) put(id int) {
	p.mu.Lock()
	delete(p.used, id)
	p.mu.Unlock()
}

// echo opens an echo flow from this node through the egress (Dial's echo
// branch): what the system routes itself, or the family's egress port.
func (m *Manager) echo(ctx context.Context, set *egressSet, addr string) (net.Conn, error) {
	dst, err := echoTarget(addr)
	if err != nil {
		return nil, err
	}
	if set == nil || set.legacy || SystemRoutes(dst) {
		return KernelEcho(ctx, dst, "", "", false)
	}
	fam := 4
	if dst.Is6() {
		fam = 6
	}
	p := set.port(fam)
	if p == nil {
		if fam == 4 {
			return nil, errNoEgress4
		}
		return nil, errNoEgress6
	}
	return p.echo(ctx, dst)
}

// echoVia opens an echo flow through interface name (DialVia's echo
// branch), from source address src ("" = the interface's choice).
func (m *Manager) echoVia(ctx context.Context, name, src, addr string) (net.Conn, error) {
	dst, err := echoTarget(addr)
	if err != nil {
		return nil, err
	}
	if m.IsChild(name) {
		i := m.Child(name)
		if i == nil {
			return nil, fmt.Errorf("interface %s is not running", name)
		}
		c, err := i.PingConn(dst)
		if err != nil {
			return nil, err
		}
		return connEcho(c, dst), nil
	}
	return KernelEcho(ctx, dst, name, src, true)
}
