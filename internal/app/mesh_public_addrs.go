package app

import (
	"context"
	"net/netip"
	"time"
)

// meshPublicEvery: how often the node's detected public addresses are
// handed to the member networks (they announce only a change).
const meshPublicEvery = 30 * time.Second

// publicAddrsLoop keeps the mesh told this node's public addresses (the
// egress detection), shown to the other members of its networks.
//
// It starts at once and asks every 5 s for the first minute (as an exit the
// node refuses its own public addresses, so they are wanted as soon as the
// detection has them), then every meshPublicEvery.
func (m *meshNode) publicAddrsLoop(ctx context.Context) {
	started := time.Now()
	for {
		m.mgr.SetPublicAddrs(m.a.selfPublicAddrs())
		delay := meshPublicEvery
		if time.Since(started) < time.Minute {
			delay = 5 * time.Second
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

// selfPublicAddrs: this node's detected public IPv4 and IPv6 (zero =
// unknown).
func (a *App) selfPublicAddrs() (v4, v6 netip.Addr) {
	if a.ifaces == nil || a.ifaces.pub == nil {
		return
	}
	egress := a.SelfEgress()
	if egress.IPv4 != nil && egress.IPv4.OK {
		v4, _ = netip.ParseAddr(egress.IPv4.IP)
	}
	if egress.IPv6 != nil && egress.IPv6.OK {
		v6, _ = netip.ParseAddr(egress.IPv6.IP)
	}
	return v4, v6
}
