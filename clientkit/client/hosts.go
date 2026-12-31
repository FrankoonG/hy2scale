package client

import (
	"net/netip"
	"slices"
	"sort"
	"sync"
	"time"
)

// hostRoutes are the /32 and /128 routes for DNS answers whose flows the
// policy may send anywhere but the default route. A route is wanted from
// the moment its answer arrives, but it counts as installed only after an
// Apply that included it succeeded (confirm). Each lives until its
// answer's TTL (at least minHostTTL) passes since it was last answered:
// applications keep using an address a while after its TTL.
type hostRoutes struct {
	mu sync.Mutex
	m  map[netip.Addr]*hostRoute
}

type hostRoute struct {
	expires   time.Time
	installed bool
}

const minHostTTL = 30 * time.Minute

func newHostRoutes() *hostRoutes { return &hostRoutes{m: map[netip.Addr]*hostRoute{}} }

// add wants routes to addrs until ttl from now; it reports whether any of
// them is not installed yet (the caller must Apply and then confirm).
func (h *hostRoutes) add(addrs []netip.Addr, ttl time.Duration) bool {
	exp := time.Now().Add(max(ttl, minHostTTL))
	h.mu.Lock()
	defer h.mu.Unlock()
	pending := false
	for _, a := range addrs {
		a = a.Unmap()
		r, ok := h.m[a]
		if !ok {
			r = &hostRoute{}
			h.m[a] = r
		}
		if exp.After(r.expires) {
			r.expires = exp
		}
		if !r.installed {
			pending = true
		}
	}
	return pending
}

// confirm marks addrs installed (an Apply including them succeeded).
func (h *hostRoutes) confirm(addrs []netip.Addr) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, a := range addrs {
		if r, ok := h.m[a.Unmap()]; ok {
			r.installed = true
		}
	}
}

// wanted returns every wanted route, installed or pending.
func (h *hostRoutes) wanted() []netip.Prefix {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]netip.Prefix, 0, len(h.m))
	for a := range h.m {
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Addr().Less(out[j].Addr()) })
	return out
}

// coveredBy reports whether every address is inside one of prefixes.
func coveredBy(prefixes []netip.Prefix, addrs []netip.Addr) bool {
	for _, a := range addrs {
		a = a.Unmap()
		if !slices.ContainsFunc(prefixes, func(p netip.Prefix) bool { return p.Contains(a) }) {
			return false
		}
	}
	return true
}

// uncovered leaves out the host routes inside one of prefixes.
func uncovered(hosts, prefixes []netip.Prefix) []netip.Prefix {
	out := hosts[:0:0]
	for _, h := range hosts {
		if !coveredBy(prefixes, []netip.Addr{h.Addr()}) {
			out = append(out, h)
		}
	}
	return out
}

// expire drops routes past their time; it reports whether any went.
func (h *hostRoutes) expire() bool {
	now := time.Now()
	h.mu.Lock()
	defer h.mu.Unlock()
	gone := false
	for a, r := range h.m {
		if now.After(r.expires) {
			delete(h.m, a)
			gone = true
		}
	}
	return gone
}

// clear drops every route (nothing the rules send elsewhere is taken over
// any more).
func (h *hostRoutes) clear() {
	h.mu.Lock()
	defer h.mu.Unlock()
	clear(h.m)
}
