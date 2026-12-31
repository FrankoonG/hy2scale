package platform

import (
	"maps"
	"net"
	"net/netip"
	"slices"
)

// HostReader is implemented by platforms that can read the host's networks
// from the routing table: what a member exit on this device must refuse
// (core reads only interface addresses outside Linux).
type HostReader interface {
	// HostNetworks reports the destination of every route except those on
	// this process's own Tuns, and every gateway those routes point at.
	HostNetworks() (HostNetworks, error)
}

// OnLinkReader is implemented by platforms that can list the networks
// attached to the host's other interfaces (on-link routes, not on this
// process's Tuns). Traffic to them takes those interfaces, not a Tun's
// wider routes, so the capture guard leaves them alone.
type OnLinkReader interface {
	OnLink() ([]netip.Prefix, error)
}

// LocalResponder is implemented by platforms whose own mDNS responder
// leaves the Tun out: the address it answers at on this host.
type LocalResponder interface {
	MDNSResponder() string
}

// ConnectedNetworks lists the networks of the host's interface addresses
// (the LANs it sits on), leaving out the interfaces own reports (this
// process's Tuns), loopback, link-local addresses and single-address
// (point-to-point) ones. A wide route another VPN puts on its interface
// is not among them: only the network around an address of an interface.
func ConnectedNetworks(own func(index int) bool) ([]netip.Prefix, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for _, ifi := range ifs {
		if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagLoopback != 0 || own(ifi.Index) {
			continue
		}
		addrs, err := ifi.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			n, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			p, err := netip.ParsePrefix(n.String())
			if err != nil {
				continue
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked()
			if p.IsSingleIP() || p.Bits() == 0 || p.Addr().IsLinkLocalUnicast() || p.Addr().IsLoopback() {
				continue
			}
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	return slices.Compact(out), nil
}

// HostNetworks are the networks the host reaches through its own
// interfaces and routes.
type HostNetworks struct {
	Prefixes []netip.Prefix
	Gateways []netip.Addr
	// tunnels: another program's tunnel interface → its wide IPv4 routes
	tunnels map[string][]netip.Prefix
}

// AddTunnelRoute notes a route on another program's tunnel interface, for
// CatchAll.
func (h *HostNetworks) AddTunnelRoute(name string, p netip.Prefix) {
	a := p.Addr().WithZone("").Unmap()
	if name == "" || !p.IsValid() || !a.Is4() || p.Bits() > hostMinBits4 {
		return
	}
	p = netip.PrefixFrom(a, p.Bits()).Masked()
	if h.tunnels == nil {
		h.tunnels = map[string][]netip.Prefix{}
	}
	if !slices.Contains(h.tunnels[name], p) {
		h.tunnels[name] = append(h.tunnels[name], p)
	}
}

// CatchAll names the tunnel interface of another program that takes (nearly)
// every IPv4 destination: a default route, its halves, or the row of ranges
// from a /8 to a /1 a proxy uses on macOS. "" when there is none; a
// VPN that takes only some ranges is not one.
func (h *HostNetworks) CatchAll() string {
	names := slices.Sorted(maps.Keys(h.tunnels))
	for _, name := range names {
		var share float64
		for i, p := range h.tunnels[name] {
			covered := slices.ContainsFunc(h.tunnels[name], func(o netip.Prefix) bool {
				return o.Bits() < p.Bits() && o.Contains(h.tunnels[name][i].Addr())
			})
			if !covered {
				share += 1 / float64(uint64(1)<<p.Bits())
			}
		}
		if share > 0.9 {
			return name
		}
	}
	return ""
}

// A route shorter than these is a catch-all another VPN or proxy installs
// (the IPv4 halves, the IPv6 global /3), not a network the host is on;
// the same bounds as core.
const (
	hostMinBits4 = 8
	hostMinBits6 = 32
)

// AddPrefix keeps p (masked, unzoned) unless it is a catch-all or already kept.
func (h *HostNetworks) AddPrefix(p netip.Prefix) {
	if !p.IsValid() {
		return
	}
	a := p.Addr().WithZone("").Unmap()
	if a.Is4() && p.Bits() < hostMinBits4 || a.Is6() && p.Bits() < hostMinBits6 {
		return
	}
	if p, err := a.Prefix(p.Bits()); err == nil && !slices.Contains(h.Prefixes, p) {
		h.Prefixes = append(h.Prefixes, p)
	}
}

// AddGateway keeps a (unzoned) unless it is unspecified or already kept.
func (h *HostNetworks) AddGateway(a netip.Addr) {
	if a = a.WithZone("").Unmap(); a.IsValid() && !a.IsUnspecified() && !slices.Contains(h.Gateways, a) {
		h.Gateways = append(h.Gateways, a)
	}
}
