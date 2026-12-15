package mesh

import (
	"net"
	"net/netip"

	"github.com/FrankoonG/hy2scale/core/exitdns"
)

// An exit answers DNS for the members leaving through it: a flow to one of
// its own member addresses on port 53 (TCP: DNS over TCP; UDP: one message
// per datagram) is answered with the exit's own resolvers (core/exitdns)
// instead of reaching its host. Only a device that serves as an exit
// (AllowExit) answers; it announces CapExitDNS so members know.

// CapExitDNS: announced by members that answer DNS as an exit.
const CapExitDNS = "exit-dns"

// SetExitResolvers sets the resolvers this device answers with as an exit
// (nil, or a function returning an empty list: the system's,
// core/exitdns.SystemUpstreams). They are reached with a marked system dial
// (core/sockmark), outside this host's own capture.
func (manager *Manager) SetExitResolvers(upstreams func() []netip.AddrPort) {
	manager.exitDNS.Store(&exitdns.Forwarder{Upstreams: upstreams})
}

// exitDNSConn: a flow answered by the exit's resolvers.
func (manager *Manager) exitDNSConn(protocol string) (net.Conn, error) {
	f := manager.exitDNS.Load()
	if f == nil {
		manager.exitDNS.CompareAndSwap(nil, &exitdns.Forwarder{})
		f = manager.exitDNS.Load()
	}
	return f.Conn(protocol)
}

// exitDNSTarget: a flow to target, arriving at this device as a member
// flow, is answered by the exit's resolvers (current.mu held; own: target
// is one of this device's member addresses).
func (current *network) exitDNSTargetLocked(own bool, target netip.AddrPort) bool {
	return own && target.Port() == exitdns.Port && current.exitCtx != nil && current.exitCtx.Err() == nil
}
