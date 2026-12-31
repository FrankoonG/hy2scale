package daemon

import (
	"net"
	"net/netip"

	"github.com/FrankoonG/hy2scale/clientkit/platform"
	"github.com/FrankoonG/hy2scale/core/mesh"
)

// exitHostSource gives core, as a member exit, the host's networks to
// refuse: interface addresses and prefixes as core reads them itself, plus
// what core reads only on Linux, the routes and their gateways (routes on
// this process's own Tuns left out: a captured destination is still one
// an exit may reach). Read anew at every call, one per member flow and a few
// milliseconds: a cached read would let members reach the devices of a
// network this host has just joined. Nil when the platform cannot read
// routes.
func exitHostSource(p platform.Platform) func() (mesh.ExitHost, error) {
	reader, ok := p.(platform.HostReader)
	if !ok {
		return nil
	}
	return func() (mesh.ExitHost, error) {
		var h platform.HostNetworks
		var addrs []netip.Addr
		if list, err := net.InterfaceAddrs(); err == nil {
			for _, a := range list {
				if prefix, err := netip.ParsePrefix(a.String()); err == nil {
					addr := prefix.Addr().WithZone("").Unmap()
					if addr.IsValid() && !addr.IsUnspecified() {
						addrs = append(addrs, addr)
					}
					h.AddPrefix(prefix)
				}
			}
		}
		routes, err := reader.HostNetworks()
		for _, prefix := range routes.Prefixes {
			h.AddPrefix(prefix)
		}
		for _, gw := range routes.Gateways {
			h.AddGateway(gw)
		}
		return mesh.ExitHost{Addrs: addrs, Prefixes: h.Prefixes, Gateways: h.Gateways}, err
	}
}
