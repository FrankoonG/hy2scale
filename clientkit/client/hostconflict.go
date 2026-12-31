package client

import (
	"maps"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/FrankoonG/hy2scale/clientkit/platform"
)

// hostReadTTL: how long one read of the host's networks serves the member
// range check (the node rechecks every 15 s; the client reconciles every
// 10 s).
const hostReadTTL = 10 * time.Second

// hostConflicts keeps member networks off the host when their ranges
// overlap what the host already uses, as the node does: an address or
// route of another interface (a LAN, another VPN, a virtual switch), a
// gateway those routes use, the system's resolvers or a gateway this
// client dials. Installing such a network would take traffic the host
// sends elsewhere.
type hostConflicts struct {
	mu       sync.Mutex
	at       time.Time
	own      int
	prefixes []netip.Prefix
	// by: network name → why it stays off
	by map[string]string
}

// hostPrefixes: the host's interface prefixes (own: this client's Tun
// index, left out), route destinations and gateways (platform.HostReader),
// and the protected addresses (resolvers, gateways dialled).
func (c *Client) hostPrefixes(own int) []netip.Prefix {
	h := &c.hostCheck
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.at.IsZero() && time.Since(h.at) < hostReadTTL && h.own == own {
		return h.prefixes
	}
	var out []netip.Prefix
	if ifaces, err := net.Interfaces(); err == nil {
		for _, iface := range ifaces {
			if iface.Index == own {
				continue
			}
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, a := range addrs {
				if p, err := netip.ParsePrefix(a.String()); err == nil {
					out = append(out, netip.PrefixFrom(p.Addr().WithZone("").Unmap(), p.Bits()).Masked())
				}
			}
		}
	}
	if reader, ok := c.plat.(platform.HostReader); ok {
		if hn, err := reader.HostNetworks(); err == nil {
			out = append(out, hn.Prefixes...)
			for _, gw := range hn.Gateways {
				out = append(out, netip.PrefixFrom(gw, gw.BitLen()))
			}
		}
	}
	var protect []netip.Addr
	if dns, err := c.plat.UplinkDNS(); err == nil {
		protect = append(protect, dns...)
	}
	for _, g := range c.eng.Gateways() {
		if ap, err := netip.ParseAddrPort(g.Addr); err == nil {
			protect = append(protect, ap.Addr())
		}
	}
	for _, a := range protect {
		if a = a.WithZone("").Unmap(); a.IsValid() {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	h.at, h.own, h.prefixes = time.Now(), own, out
	return out
}

// hostConflict: why network's ranges cannot go on this host ("" when
// they can). Default routes and a VPN's halves of them (/1) are not the
// host's own ranges.
func hostConflict(network OverlaySystemNetwork, host []netip.Prefix) string {
	for _, want := range []netip.Prefix{network.IPv4Prefix, network.IPv6Prefix} {
		if !want.IsValid() {
			continue
		}
		want = want.Masked()
		for _, h := range host {
			if h.IsValid() && h.Bits() > 1 && h.Addr().Is4() == want.Addr().Is4() && h.Overlaps(want) {
				return "range " + want.String() + " overlaps " + h.Masked().String() + " on this host"
			}
		}
	}
	return ""
}

// setHostConflicts records the networks kept off the host.
func (c *Client) setHostConflicts(by map[string]string) {
	h := &c.hostCheck
	h.mu.Lock()
	defer h.mu.Unlock()
	for name, why := range by {
		if h.by[name] != why {
			c.logf("member network %s stays off this host: %s", name, why)
		}
	}
	h.by = by
}

// OverlayHostConflicts: member network name → why it stays off this host
// (its range overlaps the host's addresses or routes); empty while the
// client is not running.
func (c *Client) OverlayHostConflicts() map[string]string {
	h := &c.hostCheck
	h.mu.Lock()
	defer h.mu.Unlock()
	return maps.Clone(h.by)
}
