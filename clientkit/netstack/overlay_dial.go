package netstack

import (
	"context"
	"fmt"
	"net"
	"net/netip"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// DialOverlay connects to target through the device using the overlay peer's
// exact source address and port. The context only controls dialing; the caller
// owns the returned connection and must close it.
func (ns *Stack) DialOverlay(ctx context.Context, proto string, source, target netip.AddrPort) (net.Conn, error) {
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
		conn, err := gonet.DialTCPWithBind(ctx, ns.s, local, remote, localFamily)
		if err != nil {
			return nil, err
		}
		return conn, nil
	case "udp":
		conn, err := gonet.DialUDP(ns.s, &local, &remote, localFamily)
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
