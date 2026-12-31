// Package discovery rewrites what this device's programs announce by mDNS
// and SSDP before it goes to a member network: the systems name every
// address of the adapter they send on (its own one, the ones of other
// networks), of which the members of a network can use only one.
package discovery

import (
	"bytes"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Ports of the discovery protocols whose payload names addresses.
const (
	portMDNS = 5353
	portSSDP = 1900
)

// Network is the network a datagram goes to: this device's addresses in it
// and its ranges.
type Network struct {
	IPv4, IPv6             netip.Addr
	IPv4Prefix, IPv6Prefix netip.Prefix
	// loopback: the message is this device's to itself, a loopback address
	// in it stands for this device
	loopback bool
}

func (n Network) contains(a netip.Addr) bool {
	return a.IsValid() && (n.IPv4Prefix.IsValid() && n.IPv4Prefix.Contains(a) || n.IPv6Prefix.IsValid() && n.IPv6Prefix.Contains(a))
}

// Filter knows this device's addresses.
type Filter struct {
	// Local lists the addresses of this device (nil: its interfaces').
	Local func() []netip.Addr

	mu    sync.Mutex
	at    time.Time
	local map[netip.Addr]bool
}

const localTTL = 10 * time.Second

func (f *Filter) isLocal(a netip.Addr) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.local == nil || time.Since(f.at) > localTTL {
		list := f.Local
		if list == nil {
			list = interfaceAddrs
		}
		f.at, f.local = time.Now(), map[netip.Addr]bool{}
		for _, l := range list() {
			f.local[l.WithZone("").Unmap()] = true
		}
	}
	return f.local[a]
}

func interfaceAddrs() []netip.Addr {
	var out []netip.Addr
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, p.Addr())
		}
	}
	return out
}

// address: what a stands for in network. One of this device's becomes the
// one it has there; another member's stays where members may be named
// (known); any other has no place there.
func (f *Filter) address(network Network, a netip.Addr, known bool) (netip.Addr, bool) {
	own := network.IPv6
	if a.Is4() {
		own = network.IPv4
	}
	switch {
	case !a.IsValid() || !own.IsValid():
		return netip.Addr{}, false
	case a == own || known && network.contains(a):
		return a, true
	case a.IsLoopback() && network.loopback, !a.IsLoopback() && f.isLocal(a):
		return own, true
	}
	return netip.Addr{}, false
}

// Payload is what goes to network of a datagram from src to dst; false:
// nothing does. A message that cannot be read is not sent.
func (f *Filter) Payload(network Network, src, dst netip.AddrPort, payload []byte) ([]byte, bool) {
	switch dst.Port() {
	case portMDNS:
		return f.mdns(network, payload, src.Port() == portMDNS)
	case portSSDP:
		return f.ssdp(network, payload)
	}
	return payload, true // a program's own broadcast
}

// ssdp replaces this device's address in the URLs a message names.
func (f *Filter) ssdp(network Network, payload []byte) ([]byte, bool) {
	lines := bytes.Split(payload, []byte("\r\n"))
	start := string(lines[0])
	if !strings.HasPrefix(start, "NOTIFY ") && !strings.HasPrefix(start, "M-SEARCH ") && !strings.HasPrefix(start, "HTTP/1.") {
		return nil, false
	}
	for i, line := range lines[1:] {
		if len(line) == 0 {
			break
		}
		key, value, ok := bytes.Cut(line, []byte(":"))
		if !ok {
			return nil, false
		}
		switch strings.ToLower(strings.TrimSpace(string(key))) {
		case "location", "al", "securelocation.upnp.org":
		default:
			continue
		}
		u, err := url.Parse(strings.Trim(strings.TrimSpace(string(value)), "<>"))
		if err != nil {
			return nil, false
		}
		addr, err := netip.ParseAddr(u.Hostname())
		if err != nil {
			continue // a name
		}
		to, ok := f.address(network, addr.WithZone("").Unmap(), false)
		if !ok {
			return nil, false
		}
		host := to.String()
		if to.Is6() {
			host = "[" + host + "]"
		}
		if port := u.Port(); port != "" {
			host += ":" + port
		}
		u.Host = host
		lines[i+1] = []byte(string(key) + ": " + u.String())
	}
	return bytes.Join(lines, []byte("\r\n")), true
}
