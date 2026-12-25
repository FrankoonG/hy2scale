//go:build linux

package vnic

import (
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/ports"
	"gvisor.dev/gvisor/pkg/tcpip/stack"

	"github.com/FrankoonG/hy2scale/core/pnat"
)

// Packet sessions (core/pnat): whole IPv4 packets of another node's devices
// leave through the interface with user-space source NAT. The NAT sees every
// received IPv4 packet before the netstack (and before receive GRO), takes
// the replies of its flows, and sends its packets as frames of their own,
// resolving the next hop through the netstack's neighbour cache. Its ports
// (ICMP: echo identifiers) are reserved in the netstack so the interface's
// own sockets never take them.

// PacketNAT returns the interface's NAT, started on first use; it ends with
// the interface.
func (i *Iface) PacketNAT() (*pnat.NAT, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.closed {
		return nil, errClosed
	}
	if i.mode4 == "off" && i.mode6 == "off" {
		return nil, errors.New("vnic: IPv4 and IPv6 are off")
	}
	if i.nat == nil {
		pl := &packetLink{i: i, hops: map[tcpip.Address]hop{}}
		i.nat = pnat.New(pl)
		n := i.nat
		f := func(p []byte, gso int) bool { return n.Inbound(p, gso) }
		i.link.hook.Store(&f)
	}
	return i.nat, nil
}

// packetStats: the NAT's counters (nil: no NAT).
func (i *Iface) packetStatsLocked() *pnat.Stats {
	if i.nat == nil {
		return nil
	}
	st := i.nat.Stats()
	return &st
}

type hop struct {
	mac   tcpip.LinkAddress
	until int64
}

// packetLink is the interface as a pnat.Link.
type packetLink struct {
	i       *Iface
	mu      sync.RWMutex
	hops    map[tcpip.Address]hop // destination -> next hop MAC, briefly
	pending atomic.Int32          // packets waiting for address resolution
	icmpEPs sync.Map              // uint16 -> *natICMPEndpoint
}

const (
	hopTTL      = time.Second
	maxPending  = 256
	natHops     = 4096
	errNoRouteS = "vnic: no route"
)

var errNoRoute = errors.New(errNoRouteS)

// Addr: the family's primary address (IPv6: a global one).
func (pl *packetLink) Addr(v6 bool) netip.Addr {
	i := pl.i
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.closed || !i.up {
		return netip.Addr{}
	}
	if !v6 {
		if i.mode4 == "off" || len(i.v4.Addrs) == 0 || i.v4.State != StateOK {
			return netip.Addr{}
		}
		return i.v4.Addrs[0].Prefix.Addr()
	}
	if i.mode6 == "off" {
		return netip.Addr{}
	}
	st := i.v6StatusLocked()
	if st.State != StateOK {
		return netip.Addr{}
	}
	for _, a := range st.Addrs {
		if ip := a.Prefix.Addr(); ip.IsGlobalUnicast() {
			return ip
		}
	}
	return netip.Addr{}
}

// netOf: the network protocol of a packet / address family.
func netOf(v6 bool) tcpip.NetworkProtocolNumber {
	if v6 {
		return ipv6.ProtocolNumber
	}
	return ipv4.ProtocolNumber
}

func (pl *packetLink) MTU() int { return int(pl.i.link.MTU()) }

func (pl *packetLink) Send(p []byte) error {
	if len(p) < header.IPv4MinimumSize {
		return errors.New("vnic: short packet")
	}
	v6 := p[0]>>4 == 6
	var src, dst tcpip.Address
	if v6 {
		if len(p) < header.IPv6MinimumSize {
			return errors.New("vnic: short packet")
		}
		src, dst = tcpip.AddrFrom16([16]byte(p[8:24])), tcpip.AddrFrom16([16]byte(p[24:40]))
	} else {
		src, dst = tcpip.AddrFrom4([4]byte(p[12:16])), tcpip.AddrFrom4([4]byte(p[16:20]))
	}
	now := time.Now().UnixNano()
	pl.mu.RLock()
	h, ok := pl.hops[dst]
	pl.mu.RUnlock()
	if ok && now < h.until {
		return pl.i.link.sendIP(h.mac, p, v6)
	}
	r, terr := pl.i.s.FindRoute(nicID, src, dst, netOf(v6), false)
	if terr != nil {
		return errNoRoute
	}
	defer r.Release()
	if pl.pending.Load() >= maxPending {
		return errors.New("vnic: address resolution backlog")
	}
	c := append([]byte(nil), p...)
	pl.pending.Add(1)
	terr = r.ResolvedFields(func(res stack.ResolvedFieldsResult) {
		pl.pending.Add(-1)
		if res.Err != nil {
			return
		}
		pl.mu.Lock()
		if len(pl.hops) >= natHops {
			pl.hops = map[tcpip.Address]hop{}
		}
		pl.hops[dst] = hop{mac: res.RouteInfo.RemoteLinkAddress, until: time.Now().Add(hopTTL).UnixNano()}
		pl.mu.Unlock()
		pl.i.link.sendIP(res.RouteInfo.RemoteLinkAddress, c, v6)
	})
	if terr != nil {
		if _, wait := terr.(*tcpip.ErrWouldBlock); !wait {
			pl.pending.Add(-1) // the callback never runs
			return errors.New(terr.String())
		}
	}
	return nil
}

func (pl *packetLink) Reserve(addr netip.Addr, proto uint8, port uint16) bool {
	s := pl.i.s
	a := tcpipAddr(addr)
	nets := []tcpip.NetworkProtocolNumber{netOf(addr.Is6())}
	switch proto {
	case 6, 17:
		_, terr := s.ReservePort(s.SecureRNG(), ports.Reservation{
			Networks: nets, Transport: tcpip.TransportProtocolNumber(proto), Addr: a, Port: port}, nil)
		return terr == nil
	case 1, 58:
		ep := &natICMPEndpoint{}
		id := stack.TransportEndpointID{LocalPort: port, LocalAddress: a}
		if s.RegisterTransportEndpoint(nets, tcpip.TransportProtocolNumber(proto), id, ep, ports.Flags{}, 0) != nil {
			return false
		}
		pl.icmpEPs.Store(icmpKey{a, port}, ep)
		return true
	}
	return false
}

func (pl *packetLink) Release(addr netip.Addr, proto uint8, port uint16) {
	s := pl.i.s
	a := tcpipAddr(addr)
	nets := []tcpip.NetworkProtocolNumber{netOf(addr.Is6())}
	switch proto {
	case 6, 17:
		s.ReleasePort(ports.Reservation{Networks: nets, Transport: tcpip.TransportProtocolNumber(proto), Addr: a, Port: port})
	case 1, 58:
		if v, ok := pl.icmpEPs.LoadAndDelete(icmpKey{a, port}); ok {
			id := stack.TransportEndpointID{LocalPort: port, LocalAddress: a}
			s.UnregisterTransportEndpoint(nets, tcpip.TransportProtocolNumber(proto), id,
				v.(*natICMPEndpoint), ports.Flags{}, 0)
		}
	}
}

type icmpKey struct {
	a    tcpip.Address
	port uint16
}

// natICMPEndpoint holds an echo identifier for the NAT in the netstack (its
// replies are taken before the netstack sees them).
type natICMPEndpoint struct{}

func (*natICMPEndpoint) HandlePacket(stack.TransportEndpointID, *stack.PacketBuffer) {}
func (*natICMPEndpoint) HandleError(stack.TransportError, *stack.PacketBuffer)     {}
func (*natICMPEndpoint) Abort()                                                     {}
func (*natICMPEndpoint) Wait()                                                      {}

// sendIP writes one IP packet as a frame to mac.
func (l *linkEP) sendIP(mac tcpip.LinkAddress, p []byte, v6 bool) error {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.sk == nil {
		return errClosed // parent gone: lost, like on an unplugged cable
	}
	bp := framePool.Get().(*[]byte)
	defer framePool.Put(bp)
	b := (*bp)[:0]
	if l.gso {
		b = append(b, make([]byte, vnetHdrLen)...) // no offload: the packet is complete
	}
	b = append(b, mac...)
	b = append(b, l.macB[:]...)
	et := uint16(header.IPv4ProtocolNumber)
	if v6 {
		et = uint16(header.IPv6ProtocolNumber)
	}
	proto := et
	if l.vlan != 0 {
		b = append(b, etherVLAN>>8, etherVLAN&0xff, byte(l.vlan>>8), byte(l.vlan))
		proto = etherVLAN
	}
	b = append(b, byte(et>>8), byte(et))
	b = append(b, p...)
	*bp = b
	sa := &unix.SockaddrLinklayer{Protocol: htons(proto), Ifindex: l.sk.ifindex}
	for k := 0; ; k++ {
		err := unix.Sendto(l.sk.txfd, b, unix.MSG_DONTWAIT, sa)
		switch {
		case err == nil:
			l.txBytes.Add(uint64(len(b)))
			return nil
		case errors.Is(err, unix.EINTR):
		case (errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.ENOBUFS)) && k < 20:
			pfd := []unix.PollFd{{Fd: int32(l.sk.txfd), Events: unix.POLLOUT}}
			unix.Poll(pfd, 5)
		default:
			if errors.Is(err, unix.ENXIO) || errors.Is(err, unix.ENODEV) || errors.Is(err, unix.ENETDOWN) {
				l.txFailed()
			}
			return err
		}
	}
}

var framePool = sync.Pool{New: func() any { b := make([]byte, 0, 2048); return &b }}

// natHook hands a received IPv4 packet to the NAT (true: taken).
func (l *linkEP) natHook(ip []byte, gso int) bool {
	f := l.hook.Load()
	return f != nil && (*f)(ip, gso)
}
