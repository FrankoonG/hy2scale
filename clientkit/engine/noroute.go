package engine

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	// noRouteFor: how long an IPv6 address the system had no route to is
	// refused at once.
	noRouteFor = 30 * time.Second
	// noRouteFamily: so many of them, with no connection made in between,
	// and the uplink's IPv6 as a whole counts as leading nowhere.
	noRouteFamily = 3
	noRouteMax    = 256
)

// noRoutes remembers the IPv6 addresses this device found no route to: an
// uplink can have a default route for IPv6 that leads nowhere, which only
// shows when a connection is tried. IPv4 is never held back: it is what
// applications fall back to.
type noRoutes struct {
	mu sync.Mutex
	at map[netip.Addr]time.Time
	ok time.Time // the last connection made over IPv6
}

// note takes the outcome of a dial from this device and returns its error,
// as ErrNoFamily when the system has no route to the address.
func (n *noRoutes) note(network, target string, err error) error {
	ap, perr := netip.ParseAddrPort(target)
	if perr != nil || !ap.Addr().Is6() || ap.Addr().Is4In6() || !beyondLink(ap.Addr()) {
		return err
	}
	addr, now := ap.Addr(), time.Now()
	var errno syscall.Errno
	failed := errors.As(err, &errno) && isNoRoute(errno)
	n.mu.Lock()
	defer n.mu.Unlock()
	switch {
	case failed:
		if n.at == nil {
			n.at = map[netip.Addr]time.Time{}
		}
		for a, at := range n.at {
			if now.Sub(at) >= noRouteFor {
				delete(n.at, a)
			}
		}
		if len(n.at) >= noRouteMax {
			clear(n.at)
		}
		n.at[addr] = now
		return fmt.Errorf("%w (%w)", ErrNoFamily, err)
	case err == nil && strings.HasPrefix(network, "tcp"): // (a UDP socket opens without an answer)
		n.ok = now
		delete(n.at, addr)
	}
	return err
}

// UplinkChanged forgets what was learned about the uplink's routes: another
// network, or another address on it, may have them.
func (e *Engine) UplinkChanged() {
	n := &e.noRoute
	n.mu.Lock()
	defer n.mu.Unlock()
	clear(n.at)
}

// refuses: addr had no route a moment ago.
func (n *noRoutes) refuses(addr netip.Addr) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	at, ok := n.at[addr]
	return ok && time.Since(at) < noRouteFor
}

// family: no IPv6 address tried lately had a route.
func (n *noRoutes) family() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	failed := 0
	for _, at := range n.at {
		if at.After(n.ok) && time.Since(at) < noRouteFor {
			failed++
		}
	}
	return failed >= noRouteFamily
}
