// Package netstack terminates the TCP connections and UDP flows that the
// system sends into the TUN, with the gVisor network stack, and hands them
// to a Handler as ordinary connections. ICMP echo requests are taken out
// before the stack sees them: the stack would answer them itself for any
// address, faking reachability; the Handler decides how they are answered.
package netstack

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// Device is the packet side (platform.Tun satisfies it).
type Device interface {
	Read(b []byte) (int, error)
	Write(b []byte) error
	MTU() int
}

// Handler receives what the stack terminates. Each call runs in its own
// goroutine and owns its connection.
type Handler interface {
	// HandleTCP: a connection from src to dst; the handshake is done.
	HandleTCP(src, dst netip.AddrPort, c *TCPConn)
	// HandleUDP: the first datagram of a flow from src to dst arrived; c
	// reads and writes the flow's datagrams.
	HandleUDP(src, dst netip.AddrPort, c net.Conn)
	// HandleEcho: an ICMP echo request; call e.Reply to answer it (once,
	// any time; never to leave it unanswered).
	HandleEcho(e *Echo)
}

// TCPConn is a terminated TCP connection whose handshake waits for its
// first use: until something reads, writes or sets a deadline, the SYN is
// left unanswered, so a handler can dial the destination first and Reset
// when it cannot (the application then sees a refused connection, and
// tries its other addresses, rather than one that opened and broke).
type TCPConn struct {
	req              *tcp.ForwarderRequest
	local, remote    net.Addr
	once             sync.Once
	conn             *gonet.TCPConn
	ep               tcpip.Endpoint
	err              error
	mu               sync.Mutex
	rdl, wdl         time.Time // deadlines set before the handshake
	reset, completed bool
}

// accept completes the handshake once (or not at all after a Reset).
func (c *TCPConn) accept() error {
	c.once.Do(func() {
		c.mu.Lock()
		reset := c.reset
		c.completed = true
		c.mu.Unlock()
		if reset {
			c.err = net.ErrClosed
			return
		}
		var wq waiter.Queue
		ep, err := c.req.CreateEndpoint(&wq)
		if err != nil {
			c.req.Complete(true)
			c.err = fmt.Errorf("tcp handshake: %s", err)
			return
		}
		c.req.Complete(false)
		ep.SocketOptions().SetKeepAlive(true)
		c.ep, c.conn = ep, gonet.NewTCPConn(&wq, ep)
		c.mu.Lock()
		if !c.rdl.IsZero() {
			c.conn.SetReadDeadline(c.rdl)
		}
		if !c.wdl.IsZero() {
			c.conn.SetWriteDeadline(c.wdl)
		}
		c.mu.Unlock()
	})
	return c.err
}

// Accept completes the handshake now (it is also done on first use).
func (c *TCPConn) Accept() error { return c.accept() }

// Reset rejects the connection: a RST to the SYN before the handshake, an
// abort after it.
func (c *TCPConn) Reset() {
	c.mu.Lock()
	done := c.completed
	if !done {
		c.reset, c.completed = true, true
	}
	c.mu.Unlock()
	if !done {
		c.once.Do(func() { c.err = net.ErrClosed })
		c.req.Complete(true)
		return
	}
	if c.ep != nil {
		c.ep.Abort()
	}
}

func (c *TCPConn) Read(b []byte) (int, error) {
	if err := c.accept(); err != nil {
		return 0, err
	}
	return c.conn.Read(b)
}

func (c *TCPConn) Write(b []byte) (int, error) {
	if err := c.accept(); err != nil {
		return 0, err
	}
	return c.conn.Write(b)
}

// Close ends the connection; before the handshake it is a reject.
func (c *TCPConn) Close() error {
	c.mu.Lock()
	done := c.completed
	c.mu.Unlock()
	if !done {
		c.Reset()
		return nil
	}
	if c.conn == nil {
		return nil
	}
	return c.conn.Close()
}

func (c *TCPConn) CloseRead() error {
	if err := c.accept(); err != nil {
		return err
	}
	return c.conn.CloseRead()
}

func (c *TCPConn) CloseWrite() error {
	if err := c.accept(); err != nil {
		return err
	}
	return c.conn.CloseWrite()
}

func (c *TCPConn) LocalAddr() net.Addr  { return c.local }
func (c *TCPConn) RemoteAddr() net.Addr { return c.remote }

func (c *TCPConn) SetDeadline(t time.Time) error {
	if err := c.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}

func (c *TCPConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.rdl = t
	conn := c.conn
	c.mu.Unlock()
	if conn != nil {
		return conn.SetReadDeadline(t)
	}
	return nil
}

func (c *TCPConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.wdl = t
	conn := c.conn
	c.mu.Unlock()
	if conn != nil {
		return conn.SetWriteDeadline(t)
	}
	return nil
}

// Stack is one running network stack on a device.
type Stack struct {
	dev Device
	h   Handler
	s   *stack.Stack
	ep  *channel.Endpoint

	wmu sync.Mutex // serialises device writes
}

const nicID = 1

var bufferLimit atomic.Int64

// SetBufferLimit holds each direction of a TCP connection of the stacks built
// from now on to n bytes, for a process with little memory. n <= 0, the
// default: the stack's own sizes, which grow to megabytes.
func SetBufferLimit(n int) { bufferLimit.Store(int64(n)) }

// New builds the stack on dev; Run starts it.
func New(dev Device, h Handler) (*Stack, error) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	ep := channel.New(1024, uint32(dev.MTU()), "")
	if err := s.CreateNIC(nicID, ep); err != nil {
		return nil, errors.New(err.String())
	}
	// Take every destination: the stack stands in for the whole network.
	s.SetPromiscuousMode(nicID, true)
	s.SetSpoofing(nicID, true)
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nicID},
		{Destination: header.IPv6EmptySubnet, NIC: nicID},
	})
	sack := tcpip.TCPSACKEnabled(true)
	s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)
	limit := max(int(bufferLimit.Load()), 0)
	if limit > 0 {
		send := tcpip.TCPSendBufferSizeRangeOption{Min: min(limit, tcp.MinBufferSize), Default: limit, Max: limit}
		s.SetTransportProtocolOption(tcp.ProtocolNumber, &send)
		receive := tcpip.TCPReceiveBufferSizeRangeOption{Min: min(limit, tcp.MinBufferSize), Default: limit, Max: limit}
		s.SetTransportProtocolOption(tcp.ProtocolNumber, &receive)
	}
	ns := &Stack{dev: dev, h: h, s: s, ep: ep}
	// The window given here sizes an accepted connection's receive buffer,
	// whatever the option above says; 0 = the stack's own.
	tf := tcp.NewForwarder(s, limit, 2048, ns.onTCP)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tf.HandlePacket)
	uf := udp.NewForwarder(s, ns.onUDP)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, uf.HandlePacket)
	return ns, nil
}

// Run moves packets between the device and the stack until ctx ends or
// the device fails.
func (ns *Stack) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		for {
			pkt := ns.ep.ReadContext(ctx)
			if pkt == nil {
				return
			}
			b := pkt.ToView().AsSlice()
			ns.write(b)
			pkt.DecRef()
		}
	}()
	buf := make([]byte, 65535)
	discovery, _ := ns.h.(discoveryHandler)
	for {
		n, err := ns.dev.Read(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		if n == 0 {
			continue
		}
		p := buf[:n]
		if discovery != nil {
			if src, dst, payload, ok := ParseDiscovery(p); ok && discovery.HandleDiscovery(src, dst, payload) {
				continue
			}
		}
		if e := parseEcho(p); e != nil {
			e.ns = ns
			go ns.h.HandleEcho(e)
			continue
		}
		if hiddenEcho(p) {
			// an echo request parseEcho cannot take (fragmented, behind
			// IPv6 extension headers): the stack would reassemble and
			// answer it itself, so it is dropped
			continue
		}
		var proto tcpip.NetworkProtocolNumber
		switch p[0] >> 4 {
		case 4:
			proto = header.IPv4ProtocolNumber
		case 6:
			proto = header.IPv6ProtocolNumber
		default:
			continue
		}
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(append([]byte(nil), p...))})
		ns.ep.InjectInbound(proto, pkt)
		pkt.DecRef()
	}
}

// Close stops the stack.
func (ns *Stack) Close() {
	ns.ep.Close()
	ns.s.Close()
}

func (ns *Stack) write(b []byte) {
	ns.wmu.Lock()
	ns.dev.Write(b)
	ns.wmu.Unlock()
}

func addrPort(a tcpip.Address, port uint16) netip.AddrPort {
	ip, _ := netip.AddrFromSlice(a.AsSlice())
	return netip.AddrPortFrom(ip.Unmap(), port)
}

func (ns *Stack) onTCP(r *tcp.ForwarderRequest) {
	id := r.ID()
	src := addrPort(id.RemoteAddress, id.RemotePort)
	dst := addrPort(id.LocalAddress, id.LocalPort)
	// the handshake waits for the handler (TCPConn)
	c := &TCPConn{req: r, local: net.TCPAddrFromAddrPort(dst), remote: net.TCPAddrFromAddrPort(src)}
	go ns.h.HandleTCP(src, dst, c)
}

func (ns *Stack) onUDP(r *udp.ForwarderRequest) {
	id := r.ID()
	var wq waiter.Queue
	ep, err := r.CreateEndpoint(&wq)
	if err != nil {
		return
	}
	c := gonet.NewUDPConn(&wq, ep)
	src := addrPort(id.RemoteAddress, id.RemotePort)
	dst := addrPort(id.LocalAddress, id.LocalPort)
	go ns.h.HandleUDP(src, dst, c)
}

// Echo is one ICMP echo request taken out of the device's packets.
type Echo struct {
	Src, Dst netip.Addr
	ID, Seq  uint16
	Data     []byte
	TTL      uint8 // IPv4 TTL / IPv6 hop limit of the request

	ns   *Stack
	once sync.Once
}

// Reply sends the echo reply (as if from Dst) with data (nil = the
// request's data).
func (e *Echo) Reply(data []byte) {
	e.once.Do(func() {
		if data == nil {
			data = e.Data
		}
		e.ns.write(buildEchoReply(e, data))
	})
}

// parseEcho returns the echo request in p, or nil.
func parseEcho(p []byte) *Echo {
	switch {
	case len(p) >= header.IPv4MinimumSize+8 && p[0]>>4 == 4:
		ip := header.IPv4(p)
		if !ip.IsValid(len(p)) || ip.Protocol() != uint8(header.ICMPv4ProtocolNumber) || ip.More() || ip.FragmentOffset() != 0 {
			return nil
		}
		icmp := header.ICMPv4(ip.Payload())
		if len(icmp) < header.ICMPv4MinimumSize || icmp.Type() != header.ICMPv4Echo {
			return nil
		}
		sa, da := ip.SourceAddress(), ip.DestinationAddress()
		src, _ := netip.AddrFromSlice(sa.AsSlice())
		dst, _ := netip.AddrFromSlice(da.AsSlice())
		return &Echo{Src: src, Dst: dst, ID: icmp.Ident(), Seq: icmp.Sequence(), TTL: ip.TTL(),
			Data: append([]byte(nil), icmp.Payload()...)}
	case len(p) >= header.IPv6MinimumSize+8 && p[0]>>4 == 6:
		ip := header.IPv6(p)
		if !ip.IsValid(len(p)) || ip.TransportProtocol() != header.ICMPv6ProtocolNumber {
			return nil
		}
		icmp := header.ICMPv6(ip.Payload())
		if len(icmp) < header.ICMPv6EchoMinimumSize || icmp.Type() != header.ICMPv6EchoRequest {
			return nil
		}
		sa, da := ip.SourceAddress(), ip.DestinationAddress()
		src, _ := netip.AddrFromSlice(sa.AsSlice())
		dst, _ := netip.AddrFromSlice(da.AsSlice())
		return &Echo{Src: src, Dst: dst, ID: icmp.Ident(), Seq: icmp.Sequence(), TTL: ip.HopLimit(),
			Data: append([]byte(nil), icmp.Payload()...)}
	}
	return nil
}

// buildEchoReply builds the reply packet from e.Dst to e.Src.
func buildEchoReply(e *Echo, data []byte) []byte {
	if e.Src.Is4() {
		b := make([]byte, header.IPv4MinimumSize+header.ICMPv4MinimumSize+len(data))
		ip := header.IPv4(b)
		ip.Encode(&header.IPv4Fields{
			TotalLength: uint16(len(b)), TTL: 64, Protocol: uint8(header.ICMPv4ProtocolNumber),
			SrcAddr: tcpip.AddrFrom4(e.Dst.As4()), DstAddr: tcpip.AddrFrom4(e.Src.As4()),
		})
		ip.SetChecksum(^ip.CalculateChecksum())
		icmp := header.ICMPv4(ip.Payload())
		icmp.SetType(header.ICMPv4EchoReply)
		icmp.SetCode(0)
		icmp.SetIdent(e.ID)
		icmp.SetSequence(e.Seq)
		copy(icmp.Payload(), data)
		icmp.SetChecksum(0)
		icmp.SetChecksum(^checksum(icmp, 0))
		return b
	}
	b := make([]byte, header.IPv6MinimumSize+header.ICMPv6EchoMinimumSize+len(data))
	ip := header.IPv6(b)
	src, dst := tcpip.AddrFrom16(e.Dst.As16()), tcpip.AddrFrom16(e.Src.As16())
	ip.Encode(&header.IPv6Fields{
		PayloadLength: uint16(header.ICMPv6EchoMinimumSize + len(data)), TransportProtocol: header.ICMPv6ProtocolNumber,
		HopLimit: 64, SrcAddr: src, DstAddr: dst,
	})
	icmp := header.ICMPv6(ip.Payload())
	icmp.SetType(header.ICMPv6EchoReply)
	icmp.SetCode(0)
	icmp.SetIdent(e.ID)
	icmp.SetSequence(e.Seq)
	copy(icmp.Payload(), data)
	icmp.SetChecksum(0)
	icmp.SetChecksum(header.ICMPv6Checksum(header.ICMPv6ChecksumParams{
		Header: icmp[:header.ICMPv6EchoMinimumSize], Src: src, Dst: dst, PayloadCsum: checksum(data, 0), PayloadLen: len(data),
	}))
	return b
}

// checksum is the Internet checksum's one's-complement sum of b.
func checksum(b []byte, initial uint32) uint16 {
	sum := initial
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return uint16(sum)
}

// hiddenEcho reports packets that may carry an ICMP echo request that
// parseEcho does not take: IPv4 ICMP fragments, and IPv6 packets whose
// ICMPv6 header follows extension headers or a fragment header.
func hiddenEcho(p []byte) bool {
	switch p[0] >> 4 {
	case 4:
		if len(p) < header.IPv4MinimumSize {
			return false
		}
		ip := header.IPv4(p)
		return ip.Protocol() == uint8(header.ICMPv4ProtocolNumber) && (ip.More() || ip.FragmentOffset() != 0)
	case 6:
		if len(p) < header.IPv6MinimumSize {
			return false
		}
		next := p[6]
		off := header.IPv6MinimumSize
		fragmented := false
		for i := 0; i < 8; i++ {
			switch next {
			case 0, 43, 60: // hop-by-hop, routing, destination options
				if len(p) < off+8 {
					return true
				}
				next, off = p[off], off+8*(int(p[off+1])+1)
			case 44: // fragment
				if len(p) < off+8 {
					return true
				}
				fragmented = true
				next, off = p[off], off+8
			case 58: // ICMPv6
				if off == header.IPv6MinimumSize && !fragmented {
					return false // parseEcho's case; not an echo request
				}
				if fragmented || len(p) < off+1 {
					return true
				}
				return p[off] == uint8(header.ICMPv6EchoRequest)
			default:
				return false
			}
		}
		return true
	}
	return false
}

// Unreachable tells the system that the flow from src to dst (proto 6 =
// TCP, 17 = UDP) is refused, as if from dst: ICMP port unreachable (or
// ICMPv6 code 4), as a firewall's reject does by default; systems report
// it to the socket as "connection refused". A rejected UDP flow gets this
// instead of a silent drop.
func (ns *Stack) Unreachable(src, dst netip.AddrPort, proto uint8) {
	// the quoted packet: the flow's IP header and 8 bytes of its transport
	// header (ports, then zeros)
	var l4 [8]byte
	binary.BigEndian.PutUint16(l4[0:], src.Port())
	binary.BigEndian.PutUint16(l4[2:], dst.Port())
	if src.Addr().Is4() {
		quoted := make([]byte, header.IPv4MinimumSize+8)
		q := header.IPv4(quoted)
		q.Encode(&header.IPv4Fields{TotalLength: uint16(len(quoted)), TTL: 64, Protocol: proto,
			SrcAddr: tcpip.AddrFrom4(src.Addr().As4()), DstAddr: tcpip.AddrFrom4(dst.Addr().As4())})
		q.SetChecksum(^q.CalculateChecksum())
		copy(quoted[header.IPv4MinimumSize:], l4[:])
		b := make([]byte, header.IPv4MinimumSize+header.ICMPv4MinimumSize+len(quoted))
		ip := header.IPv4(b)
		ip.Encode(&header.IPv4Fields{TotalLength: uint16(len(b)), TTL: 64, Protocol: uint8(header.ICMPv4ProtocolNumber),
			SrcAddr: tcpip.AddrFrom4(dst.Addr().As4()), DstAddr: tcpip.AddrFrom4(src.Addr().As4())})
		ip.SetChecksum(^ip.CalculateChecksum())
		icmp := header.ICMPv4(ip.Payload())
		icmp.SetType(header.ICMPv4DstUnreachable)
		icmp.SetCode(header.ICMPv4PortUnreachable)
		copy(icmp.Payload(), quoted)
		icmp.SetChecksum(0)
		icmp.SetChecksum(^checksum(icmp, 0))
		ns.write(b)
		return
	}
	quoted := make([]byte, header.IPv6MinimumSize+8)
	q := header.IPv6(quoted)
	qs, qd := tcpip.AddrFrom16(src.Addr().As16()), tcpip.AddrFrom16(dst.Addr().As16())
	q.Encode(&header.IPv6Fields{PayloadLength: 8, TransportProtocol: tcpip.TransportProtocolNumber(proto),
		HopLimit: 64, SrcAddr: qs, DstAddr: qd})
	copy(quoted[header.IPv6MinimumSize:], l4[:])
	b := make([]byte, header.IPv6MinimumSize+header.ICMPv6DstUnreachableMinimumSize+len(quoted))
	ip := header.IPv6(b)
	ip.Encode(&header.IPv6Fields{PayloadLength: uint16(len(b) - header.IPv6MinimumSize),
		TransportProtocol: header.ICMPv6ProtocolNumber, HopLimit: 64, SrcAddr: qd, DstAddr: qs})
	icmp := header.ICMPv6(ip.Payload())
	icmp.SetType(header.ICMPv6DstUnreachable)
	icmp.SetCode(header.ICMPv6PortUnreachable)
	payload := b[header.IPv6MinimumSize+header.ICMPv6DstUnreachableMinimumSize:]
	copy(payload, quoted)
	icmp.SetChecksum(0)
	icmp.SetChecksum(header.ICMPv6Checksum(header.ICMPv6ChecksumParams{
		Header: icmp[:header.ICMPv6DstUnreachableMinimumSize], Src: qd, Dst: qs,
		PayloadCsum: checksum(payload, 0), PayloadLen: len(payload),
	}))
	ns.write(b)
}
