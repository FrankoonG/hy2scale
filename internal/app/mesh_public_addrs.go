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
func (m *meshNode) publicAddrsLoop(ctx context.Context) {
	tick := time.NewTicker(meshPublicEvery)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		m.mgr.SetPublicAddrs(m.a.selfPublicAddrs())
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
