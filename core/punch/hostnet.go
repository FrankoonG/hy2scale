package punch

import (
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
)

// HostNetworks is what an embedder knows of its host's networks.
type HostNetworks struct {
	// Prefixes: the addresses of the interfaces that are up, each with its
	// network's length; not those of a tunnel of this program.
	Prefixes []netip.Prefix
}

var hostNetworks atomic.Pointer[func() HostNetworks]

// SetHostNetworks replaces where this process learns the addresses of its
// host's interfaces (nil: read from the system). For a system that does not
// let an app read them (Android). f is called from several goroutines, as
// often as every second: it returns what the embedder last heard from the
// system, and nothing while there is no network, since the addresses going
// and coming back is how a move to another network is seen.
func SetHostNetworks(f func() HostNetworks) {
	if f == nil {
		hostNetworks.Store(nil)
		return
	}
	hostNetworks.Store(&f)
}

// HostPrefixes: the addresses of the host's interfaces, each with its
// network's length.
func HostPrefixes() []netip.Prefix {
	if f := hostNetworks.Load(); f != nil {
		return slices.Clone((*f)().Prefixes)
	}
	var out []netip.Prefix
	addrs, _ := net.InterfaceAddrs()
	for _, addr := range addrs {
		if prefix, err := netip.ParsePrefix(addr.String()); err == nil {
			out = append(out, prefix)
		}
	}
	return out
}
