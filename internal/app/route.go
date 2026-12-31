package app

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"time"

	"github.com/FrankoonG/hy2scale/core/audit"
	"github.com/FrankoonG/hy2scale/core/exit"
	"github.com/FrankoonG/hy2scale/core/policy"
	"github.com/FrankoonG/hy2scale/core/proto"
	"github.com/FrankoonG/hy2scale/core/server"
	"github.com/FrankoonG/hy2scale/core/sockmark"
)

// Routing of a flow (docs/v1.4.0-policy.md §2.5). Every source has an exit
// selection:
//
//   - a rule group: the flow enters only that group, at its primary policy
//     set; the direct entry is not consulted;
//   - an exit group (non-empty paths): the flow leaves through it, no policy
//     is evaluated;
//   - nothing (direct): the direct entry, when set, else the default
//     terminal.
//
// Relay transit (other nodes leaving through this one) and node-access
// users count as "nothing". Terminals: exit → the exit engine; iface → a
// pinned interface (Linux); default → this node's direct dial (egress);
// deny → a *policy.DenyError the inbound answers (reject / drop).

// exitSel is a source's exit selection.
type exitSel struct {
	policy  string // rule group id, policy.DefaultGroup included ("" = none)
	via     string
	paths   []string
	mode    string
	quality *policy.Quality // quality mode's own settings (nil = automatic)
	iface   string          // the exit node's interface ("" = its own choice)
	expand  *bool           // exit_expand (nil = only a lone bare node)
}

// expanding: s with its exit_expand.
func (s exitSel) expanding(e *bool) exitSel { s.expand = e; return s }

func selOf(pol, via string, paths []string, mode string, q *policy.Quality, iface string) exitSel {
	return exitSel{policy: pol, via: via, paths: paths, mode: mode, quality: q, iface: iface}
}

// set reports whether the selection is not "nothing".
func (s exitSel) set() bool { return s.policy != "" || s.via != "" || len(s.paths) > 0 }

func (s exitSel) start() policy.Start {
	if s.policy != "" {
		return policy.AtGroup(s.policy)
	}
	paths := s.paths
	if len(paths) == 0 && s.via != "" {
		paths = []string{s.via}
	}
	if len(paths) > 0 {
		return policy.ViaExit(paths, s.mode, s.quality, s.iface, s.expand)
	}
	return policy.Direct
}

func userSel(u *UserConfig) exitSel { return userSelRow(u, "") }

// userSelRow: the selection of user u signed in with row: a policy-kind
// row's rule group here, direct for node access, else the exit group.
func userSelRow(u *UserConfig, row string) exitSel {
	if u == nil {
		return exitSel{}
	}
	switch u.Kind() {
	case KindPolicy:
		if row == "" { // a caller without the row: the first row set here
			if cs := u.Creds(); len(cs) > 0 {
				row = cs[0].Row
			}
		}
		return selOf(u.RowPolicy[row], "", nil, "", nil, "")
	case KindAccess:
		return exitSel{}
	}
	return selOf("", u.ExitVia, u.ExitPaths, u.ExitMode, u.ExitQuality, u.ExitIface).expanding(u.ExitExpand)
}

func proxySel(pc *ProxyConfig) exitSel {
	if pc == nil {
		return exitSel{}
	}
	return selOf(pc.ExitPolicy, pc.ExitVia, pc.ExitPaths, pc.ExitMode, pc.ExitQuality, pc.ExitIface).expanding(pc.ExitExpand)
}

// flowSrc is the source side of a flow's policy fields.
type flowSrc struct {
	kind string // policy.Kind*
	user string // internal user id (WireGuard: the peer name)
	node string // relay: the node it came from
	addr string // client address
}

// userID: the internal id of a user by name ("" = none).
func (a *App) userID(name string) string {
	if name == "" {
		return ""
	}
	a.usersMu.RLock()
	u, ok := a.userIndex[name]
	a.usersMu.RUnlock()
	if !ok {
		return ""
	}
	return u.ID
}

// userSrc is the flow source of a user's client.
func (a *App) userSrc(kind string, u *UserConfig, addr net.Addr) flowSrc {
	s := flowSrc{kind: kind}
	if u != nil {
		s.user = u.ID
	}
	if addr != nil {
		s.addr = addr.String()
	}
	return s
}

// newPolicyConn builds the policy connection of a flow to dst.
func (a *App) newPolicyConn(src flowSrc, network, dst string) *policy.Conn {
	c := &policy.Conn{SrcKind: src.kind, User: src.user, SrcNode: src.node, Proto: network}
	if src.addr != "" {
		c.SetSrcAddr(src.addr)
	}
	c.SetDst(dst)
	a.fillPolicyHooks(c)
	return c
}

func (a *App) fillPolicyHooks(c *policy.Conn) {
	if c.GeoIP == nil {
		if p := policyGeoIP.Load(); p != nil {
			c.GeoIP = *p
		}
	}
	if c.GeoPlace == nil {
		if p := policyGeoPlace.Load(); p != nil {
			c.GeoPlace = *p
		}
	}
	if c.DomainOf == nil {
		if p := policyDomains.Load(); p != nil {
			c.DomainOf = *p
		}
	}
	if c.Resolve == nil {
		c.Resolve = a.policyResolve
	}
}

// policyResolve: dst_ip of a name destination, through the egress.
func (a *App) policyResolve(ctx context.Context, host string) (netip.Addr, error) {
	ips, err := a.egressLookup(ctx, host)
	if err != nil {
		return netip.Addr{}, err
	}
	for _, ip := range ips {
		if ad, ok := netip.AddrFromSlice(ip); ok {
			return ad.Unmap(), nil
		}
	}
	return netip.Addr{}, errors.New("no address")
}

// routed is one flow's routing: evaluated once (lazily), then executed by
// dial, or by routeFunc/here inside the sniffing dial.
type routed struct {
	a       *App
	start   policy.Start
	c       *policy.Conn
	network string
	addr    string // the requested destination
	rewrite bool   // a local dial rewrites addr (exit.RewriteLocalAddr)
	done    bool
	d       policy.Decision
	owner   exit.Owner // whose flow (live view)
	// the selection it was decided with, its source and (SOCKS5 / HTTP)
	// listener: to decide it anew after a configuration change (again)
	sel     exitSel
	src     flowSrc
	inbound string
}

func (a *App) route(sel exitSel, src flowSrc, network, addr string) *routed {
	return &routed{a: a, start: sel.start(), c: a.newPolicyConn(src, network, addr), network: network, addr: addr,
		owner: exit.Owner{Kind: src.kind, ID: src.user, Set: sel.policy}, sel: sel, src: src}
}

// viaListener: the flow came in on listener pc, whose own selection (when
// set) overrides the user's.
func (r *routed) viaListener(pc *ProxyConfig) *routed {
	if pc != nil {
		r.inbound = pc.ID
	}
	return r
}

// forEcho: an ICMP echo flow (proto.EchoFrom) is dialled as a datagram
// flow but matched as proto "icmp", so tcp/udp conditions do not take it.
func (r *routed) forEcho(ctx context.Context) *routed {
	if proto.EchoFrom(ctx) {
		r.c.Proto = "icmp"
	}
	return r
}

// decide evaluates the flow once and records the decision on its audit
// record.
func (r *routed) decide(ctx context.Context) policy.Decision {
	if r.done {
		return r.d
	}
	r.done = true
	r.d = r.a.pol.Evaluate(ctx, r.c, r.start)
	if af := audit.FromContext(ctx); af != nil {
		af.SetPolicy(policy.ChainText(r.d.Chain), r.d.Policy, r.d.Terminal.Type)
		af.SetReason(r.d.Reason)
		af.SetLink(r.c.InIface, r.c.SrcMAC)
	}
	return r.d
}

// denyErr records a deny on the flow and returns its error.
func denyErr(ctx context.Context, d policy.Decision) error {
	t := d.Terminal
	e := &policy.DenyError{Reject: t.Reject, Reason: d.Reason}
	audit.FromContext(ctx).Block(e.Error())
	return e
}

// exitRoute: the exit terminal of the decision as an exit route, with the
// flow's owner and the rule that gave it.
func (r *routed) exitRoute(ctx context.Context) exit.Route {
	rt := routeOf(r.d, r.owner)
	rt.Again = r.again(ctx)
	return rt
}

func routeOf(d policy.Decision, o exit.Owner) exit.Route {
	t := d.Terminal
	if n := len(d.Chain); n > 0 {
		h := d.Chain[n-1]
		o.Policy, o.PolicyName, o.Rule, o.RuleName = h.Policy, h.PolicyName, h.Rule, h.RuleName
	}
	return exit.Route{Exit: t.Paths[0], Paths: t.Paths, Mode: t.Mode, Quality: t.Quality, Owner: &o, Iface: t.ExitIface, Expand: t.Expand}
}

// again decides the flow anew under the current configuration (its
// source's selection now, the policy now) — exit.Engine.Reroute after a
// change. Not through an exit any more: Exit "".
func (r *routed) again(ctx context.Context) func() (exit.Route, bool) {
	base := context.WithoutCancel(ctx)
	return func() (exit.Route, bool) {
		sel, ok := r.a.currentSel(r.sel, r.src, r.inbound)
		if !ok {
			return exit.Route{}, false
		}
		dctx, cancel := context.WithTimeout(base, 3*time.Second)
		defer cancel()
		d := r.a.pol.Evaluate(dctx, r.c, sel.start())
		if d.Terminal.Type != policy.TermExit || len(d.Terminal.Paths) == 0 {
			return exit.Route{}, true
		}
		o := r.owner
		o.Set = sel.policy
		return routeOf(d, o), true
	}
}

// dial executes the decision.
func (r *routed) dial(ctx context.Context) (net.Conn, error) {
	d := r.decide(ctx)
	ctx = policy.WithDecided(ctx)
	switch d.Terminal.Type {
	case policy.TermDeny:
		return nil, denyErr(ctx, d)
	case policy.TermExit:
		target := r.addr
		// a name recovered from the client goes to the exit, which resolves it
		if r.c.DstHost == "" && r.c.Sniffed != "" {
			target = net.JoinHostPort(r.c.Sniffed, addrPort(r.addr))
		}
		return r.a.exit.Dial(ctx, r.exitRoute(ctx), r.network, target)
	}
	addr := r.addr
	if r.rewrite {
		addr = rewriteLocalAddr(addr)
	}
	if d.Terminal.Type == policy.TermIface {
		return r.a.dialIface(ctx, d.Terminal, r.network, addr)
	}
	return r.a.dialDirect(ctx, r.network, addr)
}

func addrPort(addr string) string {
	_, p, _ := net.SplitHostPort(addr)
	return p
}

// routeFunc is the route of a sniffing dial (exit.DialSniffed): the first
// call names the sniffed host when there is one; every call answers the
// same decision.
func (r *routed) routeFunc(ctx context.Context) exit.RouteFunc {
	return func(addr string) (exit.Route, error) {
		if !r.done {
			if h, _, err := net.SplitHostPort(addr); err == nil && net.ParseIP(strings.Trim(h, "[]")) == nil && h != r.c.DstHost {
				r.c.Sniffed = policy.NormalizeDomain(h)
			}
		}
		d := r.decide(ctx)
		switch d.Terminal.Type {
		case policy.TermDeny:
			return exit.Route{}, denyErr(ctx, d)
		case policy.TermExit:
			return r.exitRoute(ctx), nil
		}
		return exit.Route{}, nil
	}
}

// here dials from this node per the decision (default or iface).
func (r *routed) here(ctx context.Context, addr string) (net.Conn, error) {
	ctx = policy.WithDecided(ctx)
	if r.done && r.d.Terminal.Type == policy.TermIface {
		return r.a.dialIface(ctx, r.d.Terminal, r.network, rewriteLocalAddr(addr))
	}
	return r.a.dialDirect(ctx, r.network, rewriteLocalAddr(addr))
}

// dialIface executes an iface terminal.
func (a *App) dialIface(ctx context.Context, t policy.Terminal, network, addr string) (net.Conn, error) {
	if c, ok, err := a.answerExitDNS(ctx, network, addr); ok {
		return c, err
	}
	if runtime.GOOS != "linux" && !a.ifaces.IsChild(t.Iface) {
		audit.FromContext(ctx).Fail(audit.ResultError, policy.ErrIfaceUnavailable)
		return nil, policy.ErrIfaceUnavailable
	}
	c, err := a.ifaces.DialVia(ctx, t.Iface, t.Src, network, addr)
	if af := audit.FromContext(ctx); af != nil && err == nil {
		audit.MarkDirect(af, c)
	}
	return c, err
}

// dialRoutedTCP dials addr ("host:port", host an IP or a name) for a flow
// of src with selection sel.
func (a *App) dialRoutedTCP(ctx context.Context, sel exitSel, src flowSrc, addr string) (net.Conn, error) {
	return a.route(sel, src, "tcp", addr).dial(ctx)
}

// dialRoutedUDP is the UDP counterpart of dialRoutedTCP: one connected
// datagram flow to addr. A flow to a public IP is dialled with its first
// datagrams, by the host name a QUIC client gives in them; its errors come
// from the first Write or Read then.
func (a *App) dialRoutedUDP(ctx context.Context, sel exitSel, src flowSrc, addr string) (net.Conn, error) {
	return a.route(sel, src, "udp", addr).dialUDP(ctx, loopbackHost(src.addr))
}

// dialUDP is dial for datagrams a client sends (localClient: from this
// host).
func (r *routed) dialUDP(ctx context.Context, localClient bool) (net.Conn, error) {
	if !exit.WantSniffUDP(r.addr) {
		return r.dial(ctx)
	}
	return exit.NewDeferredUDP(ctx, func(ctx context.Context, name string) (net.Conn, error) {
		ctx = policy.WithDecided(ctx)
		return r.a.exit.DialSniffedUDP(ctx, r.routeFunc(ctx), r.here, r.addr, name, localClient)
	}), nil
}

func loopbackHost(addr string) bool {
	ap, err := netip.ParseAddrPort(addr)
	return err == nil && ap.Addr().Unmap().IsLoopback()
}

// dialSniffedTCP dials a flow to the IP destination dst whose client sent
// peeked first (sniff_override.go).
func (a *App) dialSniffedTCP(ctx context.Context, r *routed, dst string, peeked []byte, waited, localClient bool) (net.Conn, error) {
	ctx = policy.WithDecided(ctx)
	return a.exit.DialSniffed(ctx, r.routeFunc(ctx), r.here, dst, peeked, waited, localClient)
}

// dialRelayLocal dials a target from this node for a flow the exit engine
// or the relay layer carries here: a decided flow's own dial, else a relay
// transit flow, which enters the direct entry.
func (a *App) dialRelayLocal(ctx context.Context, network, addr string) (net.Conn, error) {
	if sel := proto.EgressFrom(ctx); sel != "" {
		return a.dialPeerEgress(ctx, network, addr, sel)
	}
	if policy.Decided(ctx) {
		return a.dialDirect(ctx, network, addr)
	}
	prog := a.pol.Program()
	if prog.Direct() == "" {
		// fast path: no direct entry
		if af := audit.FromContext(ctx); af != nil {
			af.SetPolicy("", "", policy.TermDefault)
		}
		return a.dialDirect(policy.WithDecided(ctx), network, addr)
	}
	return a.route(exitSel{}, a.relaySrc(ctx), network, addr).forEcho(ctx).dial(ctx)
}

// relayPlainDial dials a peer's plain reverse-dial target (core/node):
// through the direct entry when one is set, else as before (a marked system
// dial, outside the egress).
func (a *App) relayPlainDial(ctx context.Context, network, addr string) (net.Conn, error) {
	if sel := proto.EgressFrom(ctx); sel != "" {
		return a.dialPeerEgress(ctx, network, addr, sel)
	}
	if a.pol.Program().Direct() == "" {
		if af := audit.FromContext(ctx); af != nil {
			af.SetPolicy("", "", policy.TermDefault)
		}
		if proto.EchoFrom(ctx) {
			return a.dialDirect(policy.WithDecided(ctx), network, addr) // the pings are sent by the egress
		}
		if c, ok, err := a.answerExitDNS(ctx, network, addr); ok {
			return c, err
		}
		return sockmark.DialContext(ctx, network, addr)
	}
	return a.route(exitSel{}, a.relaySrc(ctx), network, addr).forEcho(ctx).dial(ctx)
}

// relaySrc: the source of a flow other nodes (or node-access users) send
// out through here, as recorded in ctx (core/server, core/exit, core/node).
func (a *App) relaySrc(ctx context.Context) flowSrc {
	s, _ := policy.SourceFrom(ctx)
	if s.Kind == "" {
		s.Kind = policy.KindRelay
	}
	user := s.User
	if s.Kind == policy.KindAccess {
		user = a.userID(s.User) // the stream names the user; conditions use its id
	}
	return flowSrc{kind: s.Kind, user: user, node: s.Node, addr: s.Addr}
}

// relayLocalTCP is the plain-target dial of a node's stream (core/server
// LocalTCP): host-name recovery as before, routed through the direct
// entry.
func (a *App) relayLocalTCP(ctx context.Context, addr string, bridged bool) (net.Conn, error) {
	if policy.Decided(ctx) || a.pol.Program().Direct() == "" {
		return relayPlainTCP(ctx, a.exit, addr, bridged)
	}
	r := a.route(exitSel{}, a.relaySrc(ctx), "tcp", addr)
	r.rewrite = true
	if !bridged && exit.WantSniff(addr) {
		return exit.NewDeferredDial(func(peeked []byte, waited bool) (net.Conn, error) {
			return a.dialSniffedTCP(ctx, r, addr, peeked, waited, false)
		}), nil
	}
	return r.dial(ctx)
}

// relayLocalUDP is relayLocalTCP for a datagram flow to a public IP.
func (a *App) relayLocalUDP(ctx context.Context, addr string) (net.Conn, error) {
	if policy.Decided(ctx) || a.pol.Program().Direct() == "" {
		return server.LocalUDP(ctx, a.exit, addr)
	}
	return a.route(exitSel{}, a.relaySrc(ctx), "udp", addr).dialUDP(ctx, false)
}

// relayPlainTCP: the pre-policy plain-target dial (core/server.LocalTCP).
func relayPlainTCP(ctx context.Context, ex *exit.Engine, addr string, bridged bool) (net.Conn, error) {
	here := func(ctx context.Context, a string) (net.Conn, error) {
		return ex.DialLocalTCP(ctx, exit.RewriteLocalAddr(a))
	}
	if !bridged && exit.WantSniff(addr) {
		none := func(string) (exit.Route, error) { return exit.Route{}, nil }
		return exit.NewDeferredDial(func(peeked []byte, waited bool) (net.Conn, error) {
			return ex.DialSniffed(ctx, none, here, addr, peeked, waited, false)
		}), nil
	}
	return here(ctx, addr)
}

// denyClose answers a deny on a client stream: reject resets it (RST),
// drop closes it quietly. Reports whether err was a deny.
func denyClose(c net.Conn, err error) bool {
	d, ok := policy.AsDeny(err)
	if !ok {
		return false
	}
	if d.Reject {
		resetConn(c)
	}
	c.Close()
	return true
}

// resetConn makes the next Close send a RST.
func resetConn(c net.Conn) {
	for i := 0; i < 4 && c != nil; i++ {
		if tc, ok := c.(*net.TCPConn); ok {
			tc.SetLinger(0)
			return
		}
		switch u := c.(type) {
		case interface{ NetConn() net.Conn }:
			c = u.NetConn()
		case interface{ Unwrap() net.Conn }:
			c = u.Unwrap()
		default:
			return
		}
	}
}

// isReject reports whether err is a policy reject (vs drop).
func isReject(err error) bool {
	d, ok := policy.AsDeny(err)
	return ok && d.Reject
}

// ---------------------------------------------------------------- runtime

// policyRuntime implements policy.Runtime for the capture backend.
type policyRuntime struct{ a *App }

// PolicyRuntime evaluates and executes captured flows.
func (a *App) PolicyRuntime() policy.Runtime { return policyRuntime{a} }

func (rt policyRuntime) dial(ctx context.Context, c *policy.Conn, s policy.Start, network string) (net.Conn, policy.Decision, error) {
	rt.a.fillPolicyHooks(c)
	if c.Proto == "" {
		c.Proto = network
	}
	r := &routed{a: rt.a, start: s, c: c, network: network, addr: c.Target()}
	conn, err := r.dial(ctx)
	return conn, r.d, err
}

func (rt policyRuntime) DialTCP(ctx context.Context, c *policy.Conn, s policy.Start) (net.Conn, policy.Decision, error) {
	return rt.dial(ctx, c, s, "tcp")
}

func (rt policyRuntime) DialUDP(ctx context.Context, c *policy.Conn, s policy.Start) (net.Conn, policy.Decision, error) {
	return rt.dial(ctx, c, s, "udp")
}

// ---------------------------------------------------------------- test

// PolicyTestSource / PolicyTestDest: the body of POST /api/policy/test.
type PolicyTestSource struct {
	Kind  string `json:"kind"`
	User  string `json:"user,omitempty"` // internal id (a username is accepted)
	IP    string `json:"ip,omitempty"`
	Port  int    `json:"port,omitempty"`
	Iface string `json:"iface,omitempty"`
	MAC   string `json:"mac,omitempty"`
	Node  string `json:"node,omitempty"`
}

type PolicyTestDest struct {
	Host  string `json:"host,omitempty"`
	IP    string `json:"ip,omitempty"`
	Port  int    `json:"port"`
	Proto string `json:"proto"`
}

// PolicyTest evaluates a described connection without dialling. start:
// "" (by source: the user's or WireGuard peer's selection, else direct),
// "direct", or a rule group id (policy.DefaultGroup = the default group).
func (a *App) PolicyTest(ctx context.Context, start string, src PolicyTestSource, dst PolicyTestDest) (policy.Decision, error) {
	cfg := a.store.Get()
	c := &policy.Conn{SrcKind: strings.ToLower(src.Kind), SrcNode: src.Node, InIface: src.Iface, SrcMAC: src.MAC,
		Proto: strings.ToLower(dst.Proto)}
	if c.Proto == "" {
		c.Proto = "tcp"
	}
	if c.SrcKind == "" {
		c.SrcKind = policy.KindSOCKS5
	}
	var user *UserConfig
	for i := range cfg.Users {
		if cfg.Users[i].ID == src.User || (src.User != "" && cfg.Users[i].Username == src.User) {
			user = &cfg.Users[i]
			break
		}
	}
	switch {
	case c.SrcKind == policy.KindWireGuard:
		c.User = src.User
	case user != nil:
		c.User = user.ID
	default:
		c.User = src.User
	}
	if src.IP != "" {
		ip, err := netip.ParseAddr(src.IP)
		if err != nil {
			return policy.Decision{}, &policy.Error{Path: "source.ip", Msg: "invalid address"}
		}
		c.SrcIP = ip.Unmap()
	}
	if src.Port < 0 || src.Port > 65535 || dst.Port < 0 || dst.Port > 65535 {
		return policy.Decision{}, &policy.Error{Path: "dest.port", Msg: "invalid port"}
	}
	c.SrcPort, c.DstPort = uint16(src.Port), uint16(dst.Port)
	if dst.IP != "" {
		ip, err := netip.ParseAddr(dst.IP)
		if err != nil {
			return policy.Decision{}, &policy.Error{Path: "dest.ip", Msg: "invalid address"}
		}
		c.DstIP = ip.Unmap()
	}
	if dst.Host != "" {
		if ip, err := netip.ParseAddr(dst.Host); err == nil {
			c.DstIP = ip.Unmap()
		} else {
			c.DstHost = dst.Host
		}
	}
	if !c.DstIP.IsValid() && c.DstHost == "" {
		return policy.Decision{}, &policy.Error{Path: "dest", Msg: "host or ip required"}
	}
	a.fillPolicyHooks(c)
	var s policy.Start
	switch start {
	case "direct":
		s = policy.Direct
	case "":
		var sel exitSel
		if c.SrcKind == policy.KindWireGuard {
			if wg := cfg.WireGuard; wg != nil {
				for _, p := range wg.Peers {
					if p.Name == src.User {
						sel = selOf(p.ExitPolicy, p.ExitVia, p.ExitPaths, p.ExitMode, p.ExitQuality, p.ExitIface).expanding(p.ExitExpand)
					}
				}
			}
		} else if user != nil && c.SrcKind != policy.KindRelay && c.SrcKind != policy.KindLocal &&
			c.SrcKind != policy.KindForward && c.SrcKind != policy.KindAccess && c.SrcKind != policy.KindOverlay {
			sel = userSel(user)
		}
		s = sel.start()
	default:
		if !a.pol.Program().HasGroup(start) {
			return policy.Decision{}, &policy.Error{Path: "start", Msg: "unknown rule group"}
		}
		s = policy.AtGroup(start)
	}
	return a.pol.Evaluate(ctx, c, s), nil
}
