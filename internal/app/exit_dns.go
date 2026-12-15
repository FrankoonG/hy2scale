package app

import (
	"context"
	"net"
	"net/netip"
	"sync"

	"github.com/FrankoonG/hy2scale/core/audit"
	"github.com/FrankoonG/hy2scale/core/exitdns"
	"github.com/FrankoonG/hy2scale/core/policy"
	"github.com/FrankoonG/hy2scale/core/proto"
)

// Exit DNS (core/exitdns): a flow whose target is the reserved resolver
// (exitdns.Target) and that leaves the mesh here — this node is its final
// exit — is answered with this node's resolvers (cfg.DNS; none: the
// system's) instead of being dialled. Member networks answer DNS to this
// node's member address the same way (mesh_node.go).

// exitDNSUpstreams: the resolvers this node answers with as an exit.
func (a *App) exitDNSUpstreams() []netip.AddrPort {
	return exitdns.ParseUpstreams(a.store.Get().DNS)
}

func (a *App) exitDNSForwarder() *exitdns.Forwarder {
	a.exitDNSOnce.Do(func() {
		a.exitDNS = &exitdns.Forwarder{
			Upstreams: a.exitDNSUpstreams,
			// out through the egress, as this node's own: no flow's
			// restrictions or policy apply to its resolvers
			Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return a.dialDirect(policy.WithDecided(ctx), network, addr)
			},
		}
	})
	return a.exitDNS
}

// answerExitDNS answers a flow to the reserved resolver here; ok=false: addr
// is another target.
func (a *App) answerExitDNS(ctx context.Context, network, addr string) (c net.Conn, ok bool, err error) {
	if !exitdns.IsTarget(addr) {
		return nil, false, nil
	}
	c, err = a.exitDNSForwarder().Conn(network)
	if err != nil {
		audit.FromContext(ctx).Fail(audit.ResultError, err)
	}
	return c, true, err
}

// announceExitDNS marks this node as answering the reserved resolver.
func (a *App) announceExitDNS() {
	a.node.SetAttr(proto.AttrExitDNS, []byte("true"))
}

// exitDNSState is embedded in App.
type exitDNSState struct {
	exitDNSOnce sync.Once
	exitDNS     *exitdns.Forwarder
}
