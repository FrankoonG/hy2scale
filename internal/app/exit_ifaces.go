package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/FrankoonG/hy2scale/core/audit"
	"github.com/FrankoonG/hy2scale/core/policy"
	"github.com/FrankoonG/hy2scale/core/proto"
)

// Exit interfaces: another node whose flows leave through this one may
// name the interface (and source address) they leave through
// (proto.EgressTag). Only the interfaces offered here (Config.PeerEgress,
// none by default) can be named; this node's direct entry still denies
// what it denies; the flow's name is resolved through that interface. An
// interface not offered, missing or down fails the flow — nothing leaves
// through another one instead.

// ErrExitIfaceNotOffered: the named interface is not offered to other nodes.
var ErrExitIfaceNotOffered = errors.New("not offered as an exit interface")

// exitIfaces: the interfaces offered to other nodes, as published.
func (a *App) exitIfaces() []proto.ExitIface {
	offered := a.store.Get().PeerEgress
	out := []proto.ExitIface{}
	if len(offered) == 0 {
		return out
	}
	for _, f := range a.BindableInterfaces() {
		if !slices.Contains(offered, f.Name) || f.Loopback {
			continue
		}
		if runtime.GOOS != "linux" && f.Kind != "child" {
			continue // a system interface can be pinned on Linux only
		}
		out = append(out, proto.ExitIface{Name: f.Name, Parent: f.Parent, Up: f.Up, Addrs: f.Addrs})
	}
	return out
}

// applyExitIfacesAttr publishes the offered interfaces (always, possibly
// none: the attribute also says this node understands the tag).
func (a *App) applyExitIfacesAttr() {
	b, _ := json.Marshal(a.exitIfaces())
	a.node.SetAttr(proto.AttrExitIfaces, b)
	a.applyPacketExitAttr()
}

// runExitIfacesAttr keeps the published interfaces current (their state and
// addresses change).
func (a *App) runExitIfacesAttr(ctx context.Context) {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		a.applyExitIfacesAttr()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// SetPeerEgress offers interface name to other nodes as an exit interface,
// or stops offering it.
func (a *App) SetPeerEgress(name string, on bool) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return errors.New("interface required")
	}
	if on && !slices.ContainsFunc(a.BindableInterfaces(), func(f IfaceInfo) bool { return f.Name == name }) {
		return fmt.Errorf("no interface %q", name)
	}
	a.store.Update(func(c *Config) {
		c.PeerEgress = slices.DeleteFunc(c.PeerEgress, func(s string) bool { return s == name })
		if on {
			c.PeerEgress = append(c.PeerEgress, name)
		}
	})
	a.applyExitIfacesAttr()
	return nil
}

// dialPeerEgress dials addr for a flow another node sends out through here
// naming the interface sel it leaves through.
func (a *App) dialPeerEgress(ctx context.Context, network, addr, sel string) (net.Conn, error) {
	if c, ok, err := a.answerExitDNS(ctx, network, addr); ok {
		return c, err // the resolvers are this node's, whatever the interface
	}
	name, src := proto.SplitEgress(sel)
	af := audit.FromContext(ctx)
	fail := func(err error) (net.Conn, error) {
		err = fmt.Errorf("exit interface %s: %w", sel, err)
		af.Fail(audit.ResultError, err)
		return nil, err
	}
	if !slices.Contains(a.store.Get().PeerEgress, name) {
		return fail(ErrExitIfaceNotOffered)
	}
	var info *IfaceInfo
	for _, f := range a.BindableInterfaces() {
		if f.Name == name {
			info = &f
			break
		}
	}
	switch {
	case info == nil:
		return fail(errors.New("no such interface"))
	case !info.Up:
		return fail(errors.New("interface is down"))
	case src != "" && !slices.Contains(info.Addrs, src):
		return fail(fmt.Errorf("the interface has no address %s", src))
	case runtime.GOOS != "linux" && info.Kind != "child":
		return fail(policy.ErrIfaceUnavailable)
	}
	// this node's direct entry still denies what it denies
	if a.pol.Program().Direct() != "" {
		r := a.route(exitSel{}, a.relaySrc(ctx), network, addr)
		if d := r.decide(ctx); d.Terminal.Type == policy.TermDeny {
			return nil, denyErr(ctx, d)
		}
	}
	// the name is resolved through the interface too
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fail(err)
	}
	if _, err := netip.ParseAddr(strings.Trim(host, "[]")); err != nil {
		nw := "ip"
		if s, err := netip.ParseAddr(src); err == nil {
			nw = "ip6"
			if s.Unmap().Is4() {
				nw = "ip4"
			}
		}
		ips, err := a.ifaces.LookupVia(ctx, name, nw, host)
		if err != nil || len(ips) == 0 {
			if err == nil {
				err = fmt.Errorf("lookup %s: no address", host)
			}
			return fail(err)
		}
		addr = net.JoinHostPort(ips[0].Unmap().String(), port)
	}
	c, err := a.ifaces.DialVia(ctx, name, src, network, addr)
	if err != nil {
		return fail(err)
	}
	af.SetEgress(name, src)
	return c, nil
}
