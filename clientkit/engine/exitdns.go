package engine

import (
	"context"
	"encoding/json"
	"math/rand/v2"
	"net"
	"net/netip"
	"strings"

	"github.com/FrankoonG/hy2scale/core/exitdns"
	"github.com/FrankoonG/hy2scale/core/policy"
	"github.com/FrankoonG/hy2scale/core/proto"
	"github.com/FrankoonG/hy2scale/clientkit/overlay"
)

// The exit mode's DNS, when no remote DNS is set, is answered by the exit
// itself with the resolvers it chose: a node exit takes the reserved
// target (core/exitdns), a member exit its own member address on port 53.
// Only exits that announce it are asked; otherwise ok is false and the
// public resolvers are used.
func (e *Engine) dialExitDNS(ctx context.Context, network string, cfg *Config) (conn net.Conn, ok bool, err error) {
	if cfg.DNS != nil && strings.TrimSpace(cfg.DNS.Remote) != "" || len(cfg.Capture.Exit) == 0 {
		return nil, false, nil
	}
	if overlay.IsMemberPath(cfg.Capture.Exit[0]) {
		target, ok := e.memberExitDNS(cfg.Capture.Exit[0])
		if !ok {
			return nil, false, nil
		}
		manager := e.members.Load()
		source := netip.AddrPortFrom(manager.Source(target.Addr()), uint16(49152+rand.IntN(16384)))
		conn, err := manager.Dial(ctx, network, source, target)
		return conn, true, err
	}
	for _, path := range cfg.Capture.Exit {
		if !e.nodeExitDNS(path) {
			return nil, false, nil
		}
	}
	conn, _, err = e.dialExit(policy.WithDecided(ctx), globalDecision(cfg), network, exitdns.Target, 0)
	return conn, true, err
}

// ExitDNS reports whether the exit mode's DNS is answered by the exit.
func (e *Engine) ExitDNS() bool {
	cfg := e.cfg.Load()
	if cfg.Capture.Mode != CaptureGlobal || cfg.DNS != nil && strings.TrimSpace(cfg.DNS.Remote) != "" || len(cfg.Capture.Exit) == 0 {
		return false
	}
	if overlay.IsMemberPath(cfg.Capture.Exit[0]) {
		_, ok := e.memberExitDNS(cfg.Capture.Exit[0])
		return ok
	}
	for _, path := range cfg.Capture.Exit {
		if !e.nodeExitDNS(path) {
			return false
		}
	}
	return true
}

// nodeExitDNS: the path's final node announces proto.AttrExitDNS.
func (e *Engine) nodeExitDNS(path string) bool {
	attrs, _ := e.exitReport(path)
	var on bool
	return json.Unmarshal(attrs[proto.AttrExitDNS], &on) == nil && on
}

// memberExitDNS: the member path's last hop, online, serving as an exit
// and announcing mesh.CapExitDNS; its member address on port 53.
func (e *Engine) memberExitDNS(path string) (netip.AddrPort, bool) {
	manager := e.members.Load()
	if manager == nil {
		return netip.AddrPort{}, false
	}
	hops := strings.Split(strings.Trim(path, "/"), "/")
	hop := hops[len(hops)-1]
	if !strings.HasPrefix(hop, proto.ClientSegmentPrefix) {
		return netip.AddrPort{}, false
	}
	name, network, _ := strings.Cut(strings.TrimPrefix(hop, proto.ClientSegmentPrefix), ".")
	var found []overlay.MemberView
	for _, view := range manager.List() {
		if network != "" && view.Name != network {
			continue
		}
		for _, m := range view.Members {
			if m.Name == name {
				found = append(found, m)
			}
		}
	}
	if len(found) != 1 {
		return netip.AddrPort{}, false
	}
	m := found[0]
	if !m.Online || !m.AllowExit || !m.ExitDNS {
		return netip.AddrPort{}, false
	}
	addr := m.IPv6
	if !addr.IsValid() {
		addr = m.IPv4
	}
	if !addr.IsValid() {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(addr, exitdns.Port), true
}

// OwnResolvers: the resolvers this device uses itself (the configured DNS
// servers, else the uplink's), which it answers with as a member exit.
// Names are left out: an exit asks addresses.
func (e *Engine) OwnResolvers() []netip.AddrPort {
	var out []netip.AddrPort
	for _, s := range e.res.upstreams() {
		if ap, err := netip.ParseAddrPort(s); err == nil {
			out = append(out, netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()))
		}
	}
	return out
}
