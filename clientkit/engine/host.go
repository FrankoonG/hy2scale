package engine

import (
	"context"
	"net"
	"slices"
	"time"
)

// host is the exit engine's view of this device (exit.Host).
type host Engine

func (h *host) e() *Engine { return (*Engine)(h) }

func (h *host) SelfID() string { return h.e().cfg.Load().Instance }

// Nested: the tree's own predicate (every path, with NestAll).
func (h *host) Nested(path string) bool {
	tc := h.e().treeConfig()
	return tc.Nested(path)
}

func (h *host) Disabled(name string) bool {
	cfg := h.e().cfg.Load()
	if slices.Contains(cfg.DisabledPaths, name) {
		return true
	}
	for _, g := range cfg.Gateways {
		if g.Name == name {
			return g.Disabled
		}
	}
	return false
}

func (h *host) DNSUpstreams() string { return h.e().cfg.Load().DNSUpstreams }

func (h *host) PathLossGrace() time.Duration { return 0 }

// DialLocal dials from this device: bound to the uplink, never into the
// TUN. Restrictions a gateway tags on flows (deny internal) are the
// gateway's own business; this device has none of its own.
func (h *host) DialLocal(ctx context.Context, network, addr string) (net.Conn, error) {
	return h.e().dialBypass(ctx, network, addr)
}

func (h *host) Lookup(ctx context.Context, name string) ([]net.IP, error) {
	return h.e().res.lookup(ctx, name)
}
