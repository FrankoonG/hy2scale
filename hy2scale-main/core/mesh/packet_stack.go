package mesh

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"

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

const nicID = 1

type packetStack struct {
	stack    *stack.Stack
	endpoint *channel.Endpoint
}

func newPacketStack(link *PacketLink) (*packetStack, error) {
	networkStack := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	endpoint := channel.New(256, uint32(link.MTU()), "")
	if err := networkStack.CreateNIC(nicID, endpoint); err != nil {
		endpoint.Close()
		networkStack.Close()
		return nil, errors.New(err.String())
	}
	networkStack.SetPromiscuousMode(nicID, true)
	networkStack.SetSpoofing(nicID, true)
	networkStack.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nicID},
		{Destination: header.IPv6EmptySubnet, NIC: nicID},
	})
	sack := tcpip.TCPSACKEnabled(true)
	networkStack.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)
	tcpForwarder := tcp.NewForwarder(networkStack, 0, 128, func(request *tcp.ForwarderRequest) {
		if !link.reserve() {
			request.Complete(true)
			return
		}
		defer link.release()
		id := request.ID()
		source, target := packetPort(id.RemoteAddress, id.RemotePort), packetPort(id.LocalAddress, id.LocalPort)
		if !link.canOpen(source.Addr(), target.Addr()) {
			request.Complete(true)
			return
		}
		var queue waiter.Queue
		endpoint, err := request.CreateEndpoint(&queue)
		if err != nil {
			request.Complete(true)
			return
		}
		request.Complete(false)
		endpoint.SocketOptions().SetKeepAlive(true)
		link.bridge("tcp", source, target, gonet.NewTCPConn(&queue, endpoint), endpoint.Abort)
	})
	networkStack.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpForwarder.HandlePacket)
	udpForwarder := udp.NewForwarder(networkStack, func(request *udp.ForwarderRequest) {
		id := request.ID()
		source, target := packetPort(id.RemoteAddress, id.RemotePort), packetPort(id.LocalAddress, id.LocalPort)
		if !link.canOpen(source.Addr(), target.Addr()) || !link.reserve() {
			return
		}
		var queue waiter.Queue
		endpoint, err := request.CreateEndpoint(&queue)
		if err != nil {
			link.release()
			return
		}
		go func() {
			defer link.release()
			link.bridge("udp", source, target, gonet.NewUDPConn(&queue, endpoint), endpoint.Abort)
		}()
	})
	networkStack.SetTransportProtocolHandler(udp.ProtocolNumber, udpForwarder.HandlePacket)
	return &packetStack{networkStack, endpoint}, nil
}

func (ns *packetStack) inject(packet []byte, family tcpip.NetworkProtocolNumber) {
	frame := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(append([]byte(nil), packet...))})
	defer frame.DecRef()
	ns.endpoint.InjectInbound(family, frame)
}

func (ns *packetStack) pump(link *PacketLink) {
	defer ns.stack.Close()
	defer ns.endpoint.Close()
	for {
		packet := ns.endpoint.ReadContext(link.ctx)
		if packet == nil {
			return
		}
		view := packet.ToView()
		link.emit(view.AsSlice())
		view.Release()
		packet.DecRef()
	}
}

func packetPort(addr tcpip.Address, port uint16) netip.AddrPort {
	ip, _ := netip.AddrFromSlice(addr.AsSlice())
	return netip.AddrPortFrom(ip.Unmap(), port)
}

type packetEcho struct {
	Src, Dst netip.Addr
	ID, Seq  uint16
	Data     []byte
}

func parseEcho(p []byte) *packetEcho {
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
		return &packetEcho{Src: src, Dst: dst, ID: icmp.Ident(), Seq: icmp.Sequence(),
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
		return &packetEcho{Src: src, Dst: dst, ID: icmp.Ident(), Seq: icmp.Sequence(),
			Data: append([]byte(nil), icmp.Payload()...)}
	}
	return nil
}

// buildEchoReply builds the reply packet from e.Dst to e.Src.
func buildEchoReply(e *packetEcho, data []byte) []byte {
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

func (ns *packetStack) dial(ctx context.Context, proto string, source, target netip.AddrPort) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	local, localFamily, err := overlayEndpoint(source)
	if err != nil {
		return nil, fmt.Errorf("overlay source: %w", err)
	}
	remote, remoteFamily, err := overlayEndpoint(target)
	if err != nil {
		return nil, fmt.Errorf("overlay target: %w", err)
	}
	if localFamily != remoteFamily {
		return nil, fmt.Errorf("overlay endpoints use different address families: %s and %s", source, target)
	}
	switch proto {
	case "tcp":
		conn, err := gonet.DialTCPWithBind(ctx, ns.stack, local, remote, localFamily)
		if err != nil {
			return nil, err
		}
		return conn, nil
	case "udp":
		conn, err := gonet.DialUDP(ns.stack, &local, &remote, localFamily)
		if err != nil {
			return nil, err
		}
		return conn, nil
	default:
		return nil, net.UnknownNetworkError(proto)
	}
}

func overlayEndpoint(endpoint netip.AddrPort) (tcpip.FullAddress, tcpip.NetworkProtocolNumber, error) {
	addr := endpoint.Addr().Unmap()
	if !addr.IsValid() || endpoint.Addr().Zone() != "" || addr.IsUnspecified() || addr.IsMulticast() ||
		addr == netip.AddrFrom4([4]byte{255, 255, 255, 255}) || endpoint.Port() == 0 {
		return tcpip.FullAddress{}, 0, fmt.Errorf("invalid unicast endpoint %s", endpoint)
	}
	full := tcpip.FullAddress{NIC: nicID, Addr: tcpip.AddrFromSlice(addr.AsSlice()), Port: endpoint.Port()}
	if addr.Is4() {
		return full, header.IPv4ProtocolNumber, nil
	}
	return full, header.IPv6ProtocolNumber, nil
}
