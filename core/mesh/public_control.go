package mesh

import (
	"maps"
	"slices"
	"sync/atomic"
	"syscall"
)

// PublicControl prepares a socket for public services before it connects
// (net.Dialer.Control): relays, DNS over HTTPS, the DHT. network and address
// are those of the connection, with the name resolved; the DHT's socket,
// which speaks to many, has the address it listens on. Its error refuses
// the connection.
type PublicControl func(network, address string, conn syscall.RawConn) error

var (
	publicControlSet atomic.Pointer[PublicControl]
	dropResolver     atomic.Pointer[func()] // closes the idle connections of the last DoHResolver made
)

// SetPublicControl sets how sockets for public services are prepared: a
// client that takes over its host's traffic can keep them off the tunnel
// while the exit is down (nil: as any other connection). It is asked at
// every connection; for those there already see Manager.RedialPublic. STUN
// asked from a punch socket is that socket's matter (core/sockmark).
func SetPublicControl(control PublicControl) {
	if control == nil {
		publicControlSet.Store(nil)
		return
	}
	publicControlSet.Store(&control)
}

func publicControl(network, address string, conn syscall.RawConn) error {
	if control := publicControlSet.Load(); control != nil {
		return (*control)(network, address, conn)
	}
	return nil
}

// RedialPublic closes this device's connections to public services (relays,
// the DHT's socket, idle ones to resolvers) and makes those in use again:
// for when they are to leave by another way (SetPublicControl). Rooms
// stay; what is under way on a relay is lost.
func (manager *Manager) RedialPublic() {
	if drop := dropResolver.Load(); drop != nil {
		(*drop)()
	}
	public := manager.publicLanes.Load()
	if public == nil {
		return
	}
	public.mu.Lock()
	hubs := public.forgetFailuresLocked()
	public.mu.Unlock()
	for _, hub := range hubs {
		hub.redial()
	}
	if directory := public.directory.Load(); directory != nil {
		_ = directory.Rebind()
	}
	manager.NetworkChanged()
}

// forgetFailuresLocked: what failed did so on another way or network. It
// returns the hubs there are.
func (public *publicTransport) forgetFailuresLocked() []*laneHub {
	for id, failure := range public.failing {
		if !failure.unusable && !failure.probing {
			delete(public.failing, id)
		}
	}
	return slices.Collect(maps.Values(public.hubs))
}

// networkChanged: the device's addresses are others than before. Relays that
// failed are tried again at once, connections are asked whether they still
// work, and the DHT is refreshed.
func (public *publicTransport) networkChanged() {
	if drop := dropResolver.Load(); drop != nil {
		(*drop)()
	}
	public.mu.Lock()
	hubs := public.forgetFailuresLocked()
	public.mu.Unlock()
	for _, hub := range hubs {
		hub.networkChanged()
	}
	public.walkAgain.Store(true)
}
