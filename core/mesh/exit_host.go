package mesh

import (
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// ExitHost is what an exit knows of its host's own networks. Unless
// NetworkConfig.AllowExitLAN, a member flow through the exit reaches none of
// them: on IPv6 (and on a public IPv4 LAN) the devices beside the exit have
// global addresses, so the private ranges alone do not keep members out.
type ExitHost struct {
	// Addrs: the host's own addresses (its interfaces' and its public ones).
	Addrs []netip.Addr
	// Prefixes: the networks the host reaches without a gateway: its
	// interfaces' prefixes and its directly connected routes.
	Prefixes []netip.Prefix
	// Gateways: the routers its routes point at.
	Gateways []netip.Addr
}

// A prefix shorter than these is a catch-all a VPN or proxy installs (0/1,
// 2000::/3), not a network the host is on.
const (
	exitHostMinBits4 = 8
	exitHostMinBits6 = 32
)

func (host ExitHost) covers(address netip.Addr) bool {
	if slices.Contains(host.Addrs, address) || slices.Contains(host.Gateways, address) {
		return true
	}
	for _, prefix := range host.Prefixes {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

// addPrefix keeps prefix (masked) unless it is a catch-all.
func (host *ExitHost) addPrefix(prefix netip.Prefix) {
	if !prefix.IsValid() {
		return
	}
	prefix = netip.PrefixFrom(prefix.Addr().WithZone("").Unmap(), prefix.Bits())
	if prefix.Addr().Is4() && prefix.Bits() < exitHostMinBits4 || prefix.Addr().Is6() && prefix.Bits() < exitHostMinBits6 {
		return
	}
	if prefix, err := prefix.Addr().Prefix(prefix.Bits()); err == nil && !slices.Contains(host.Prefixes, prefix) {
		host.Prefixes = append(host.Prefixes, prefix)
	}
}

func (host *ExitHost) addAddr(address netip.Addr) {
	if address = address.WithZone("").Unmap(); address.IsValid() && !address.IsUnspecified() && !slices.Contains(host.Addrs, address) {
		host.Addrs = append(host.Addrs, address)
	}
}

func (host *ExitHost) addGateway(address netip.Addr) {
	if address = address.WithZone("").Unmap(); address.IsValid() && !address.IsUnspecified() && !slices.Contains(host.Gateways, address) {
		host.Gateways = append(host.Gateways, address)
	}
}

// readExitHost reads this host's interfaces, and where the system offers
// them its routes (exit_host_linux.go).
// What cannot be read is left out, never everything refused: on Android an
// app may read neither (an embedder there gives them with SetExitHost); the
// fixed ranges and this device's own public addresses are refused anyway.
func readExitHost() ExitHost {
	var host ExitHost
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, addr := range addrs {
			prefix, err := netip.ParsePrefix(addr.String())
			if err != nil {
				continue
			}
			host.addAddr(prefix.Addr())
			host.addPrefix(prefix)
		}
	}
	_ = readHostRoutes(&host)
	return host
}

// systemExitHost caches readExitHost.
var systemExitHost struct {
	sync.Mutex
	at   time.Time
	host ExitHost
}

const exitHostTTL = 10 * time.Second

// currentExitHost: this host's networks, as far as they can be read.
func currentExitHost() ExitHost {
	systemExitHost.Lock()
	defer systemExitHost.Unlock()
	if systemExitHost.at.IsZero() || time.Since(systemExitHost.at) > exitHostTTL {
		systemExitHost.host, systemExitHost.at = readExitHost(), time.Now()
	}
	return systemExitHost.host
}

// SetExitHost replaces where this device as an exit learns its host's
// networks (nil: read from the system; an error: what it returned still
// counts). Every public address this device learned it has (SetPublicAddrs,
// agreed mappings) is added to what it returns.
func (manager *Manager) SetExitHost(source func() (ExitHost, error)) {
	if source == nil {
		manager.exitHost.Store(nil)
		return
	}
	manager.exitHost.Store(&source)
}

// exitHostNow: this device's host networks.
func (manager *Manager) exitHostNow() ExitHost {
	var host ExitHost
	if source := manager.exitHost.Load(); source != nil {
		host, _ = (*source)()
	} else {
		host = currentExitHost()
	}
	host.Addrs = slices.Clone(host.Addrs)
	for _, addr := range manager.publicAddrsSelf() {
		host.addAddr(addr)
	}
	for _, addr := range manager.ownPublicAddrs() {
		host.addAddr(addr)
	}
	return host
}

// ExitAllows reports whether this device, as an exit, reaches address for a
// member flow (ExitTargetAllowedOn with its host's networks and every public
// address it learned it has).
func (manager *Manager) ExitAllows(address netip.Addr, allowLAN bool) bool {
	return manager.exitTargetAllowed(address, allowLAN)
}

// exitTargetAllowed is ExitTargetAllowedOn with this device's host.
func (manager *Manager) exitTargetAllowed(address netip.Addr, allowLAN bool) bool {
	if allowLAN {
		return ExitTargetAllowedOn(address, true, ExitHost{})
	}
	return ExitTargetAllowedOn(address, false, manager.exitHostNow())
}
