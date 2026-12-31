package platform

import (
	"context"
	"net/netip"
)

// Pinger is an optional part of a Platform: a real ICMP echo from this
// device over the uplink, never into a Tun. The client uses it for echo
// requests it captured but whose decision is the default route.
type Pinger interface {
	// Ping sends one echo request to dst with seq and data (hop limit ttl,
	// 0 = system default) and returns the reply's data. It returns an
	// error when ctx ends first; the caller then sends no reply.
	Ping(ctx context.Context, dst netip.Addr, seq uint16, data []byte, ttl int) ([]byte, error)
}
