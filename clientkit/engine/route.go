package engine

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/FrankoonG/hy2scale/clientkit/overlay"
	"github.com/FrankoonG/hy2scale/core/exit"
	"github.com/FrankoonG/hy2scale/core/msess"
	"github.com/FrankoonG/hy2scale/core/policy"
	"github.com/FrankoonG/hy2scale/core/proto"
)

// Flow is one connection of this device handed to the engine.
type Flow struct {
	Network string // "tcp" or "udp"
	Src     netip.AddrPort
	Dst     netip.AddrPort
}

// ErrIfaceUnavailable: an iface terminal names an interface this device
// cannot dial through.
var ErrIfaceUnavailable = policy.ErrIfaceUnavailable

// conn is the policy's view of f.
func (e *Engine) conn(f Flow) *policy.Conn {
	var host func(ctx context.Context, field string) []string
	if e.opts.HostValues != nil {
		host = func(ctx context.Context, field string) []string { return e.opts.HostValues(ctx, f, field) }
	}
	return &policy.Conn{
		HostValues: host,
		SrcKind:    policy.KindLocal,
		SrcIP:      f.Src.Addr(),
		SrcPort:    f.Src.Port(),
		Proto:      f.Network,
		DstIP:      f.Dst.Addr().Unmap(),
		DstPort:    f.Dst.Port(),
		DomainOf: func(ip netip.Addr) string {
			return e.Names().Lookup(ip)
		},
		GeoIP:    e.GeoIP(),
		GeoPlace: e.GeoPlace(),
	}
}

// Decide evaluates the policy for c, starting at the direct entry.
func (e *Engine) Decide(ctx context.Context, c *policy.Conn) policy.Decision {
	return e.decide(ctx, c, e.cfg.Load())
}

func (e *Engine) decide(ctx context.Context, c *policy.Conn, cfg *Config) policy.Decision {
	if manager := e.members.Load(); manager != nil && manager.ClaimsDestination(c.DstIP) {
		return policy.Decision{Reason: reasonOverlay}
	}
	if cfg.Capture.Mode == CaptureGlobal {
		if e.globalBypass(c.DstIP, cfg) {
			return policy.Decision{Terminal: policy.Terminal{Type: policy.TermDefault}, Reason: policy.ReasonDirect}
		}
		return globalDecision(cfg)
	}
	return e.pol.Evaluate(ctx, c, policy.Direct)
}

const (
	reasonGlobal  = "global"
	reasonOverlay = "overlay"
)

func (e *Engine) dialOverlay(ctx context.Context, flow Flow) (net.Conn, error) {
	manager := e.members.Load()
	if manager == nil {
		return nil, overlay.ErrUnreachable
	}
	target := netip.AddrPortFrom(flow.Dst.Addr().Unmap(), flow.Dst.Port())
	return manager.Dial(ctx, flow.Network, netip.AddrPortFrom(manager.Source(target.Addr()), flow.Src.Port()), target)
}

func globalDecision(cfg *Config) policy.Decision {
	return policy.Decision{Terminal: policy.Terminal{Type: policy.TermExit, Paths: cfg.Capture.Exit}, Reason: reasonGlobal}
}

func (e *Engine) dialExit(ctx context.Context, decision policy.Decision, network, target string, sourcePort uint16) (net.Conn, []string, error) {
	if err := e.familyRefused(decision, target); err != nil {
		return nil, nil, err
	}
	dial := func(single policy.Decision) (net.Conn, []string, error) {
		if overlay.IsMemberPath(single.Terminal.Paths[0]) {
			path := single.Terminal.Paths[0]
			conn, err := e.dialMemberPath(ctx, path, network, target, sourcePort)
			if err != nil {
				return nil, nil, err
			}
			return conn, []string{path}, nil
		}
		conn, err := e.exit.Dial(ctx, routeOf(single), network, target)
		return conn, e.dialVia(conn, single), err
	}
	if decision.Reason != reasonGlobal {
		return dial(decision)
	}
	var failures []error
	for _, path := range decision.Terminal.Paths {
		single := decision
		single.Terminal.Paths = []string{path}
		conn, via, err := dial(single)
		if err == nil {
			return conn, via, nil
		}
		failures = append(failures, fmt.Errorf("%s: %w", path, err))
		if ctx.Err() != nil {
			break
		}
	}
	return nil, nil, fmt.Errorf("no usable global exit: %w", errors.Join(failures...))
}

// routeOf turns an exit decision into an exit route (as hy2scale does).
func routeOf(d policy.Decision) exit.Route {
	t := d.Terminal
	o := exit.Owner{}
	if n := len(d.Chain); n > 0 {
		h := d.Chain[n-1]
		o.Policy, o.PolicyName, o.Rule, o.RuleName = h.Policy, h.PolicyName, h.Rule, h.RuleName
	}
	return exit.Route{Exit: t.Paths[0], Paths: t.Paths, Mode: t.Mode, Quality: t.Quality,
		Owner: &o, Iface: t.ExitIface, Expand: t.Expand}
}

// deny turns a deny decision into its error.
func deny(d policy.Decision) error {
	return &policy.DenyError{Reject: d.Terminal.Reject, Reason: d.Reason}
}

// IsDeny reports whether err is a policy deny, and whether it asks for a
// reject (RST / unreachable) rather than a silent drop.
func IsDeny(err error) (deny, reject bool) {
	var de *policy.DenyError
	if errors.As(err, &de) {
		return true, de.Reject
	}
	return false, false
}

// dialHere executes a default or iface terminal from this device.
func (e *Engine) dialHere(ctx context.Context, t policy.Terminal, network, addr string) (net.Conn, error) {
	if t.Type == policy.TermIface {
		return nil, ErrIfaceUnavailable
	}
	// an address of a family the uplink has no route for: refused now
	if err := e.hereRefused(addr); err != nil {
		return nil, err
	}
	conn, err := e.dialBypass(ctx, network, addr)
	return conn, e.noRoute.note(network, addr, err)
}

// DialTCP dials the TCP flow f whose client side is client. When the
// destination may carry a name (TLS, HTTP), the client's first bytes are
// read to recover it; they are returned and the caller must write them to
// the returned connection before relaying.
func (e *Engine) DialTCP(ctx context.Context, f Flow, client net.Conn) (up net.Conn, peeked []byte, d policy.Decision, via []string, err error) {
	c := e.conn(f)
	dst := f.Dst.String()
	cfg := e.cfg.Load()
	start := time.Now()
	defer func() { e.health.note(d, start, time.Now(), err) }()
	if manager := e.members.Load(); manager != nil && manager.ClaimsDestination(c.DstIP) {
		up, err = e.dialOverlay(ctx, f)
		return up, nil, policy.Decision{Reason: reasonOverlay}, nil, err
	}
	if cfg.Capture.Mode == CaptureGlobal {
		d = e.decide(ctx, c, cfg)
		up, via, err = e.dialDecided(ctx, d, f, dst)
		return up, nil, d, via, err
	}
	waited := false
	if exit.WantSniff(dst) {
		// Reading completes the client's handshake, so an address with no way
		// out is refused before it: an application trying both families then
		// takes the other one, rather than a connection that opened and
		// broke. A name asked of the client's DNS is known here already; the
		// rule of any other name applies to the application's next address.
		if d = e.decide(ctx, c, cfg); d.Terminal.Type != policy.TermDeny {
			if err = e.noWay(d, dst); err != nil {
				return nil, nil, d, nil, err
			}
		}
		peeked, waited = exit.PeekHello(client, nil)
	}
	up, d, via, err = e.dialByRules(ctx, cfg, c, f, func(ctx context.Context, route exit.RouteFunc, here dialHereFunc) (net.Conn, error) {
		return e.exit.DialSniffed(ctx, route, here, dst, peeked, waited, true)
	})
	return up, peeked, d, via, err
}

// DialUDP dials the UDP flow f (one Read or Write = one datagram) whose
// client side is client (nil: no name is looked for). When the destination
// may carry a name (QUIC), the client's first datagrams are read to recover it; they are returned and
// the caller must write them to the returned connection before relaying.
func (e *Engine) DialUDP(ctx context.Context, f Flow, client net.Conn) (up net.Conn, peeked [][]byte, d policy.Decision, via []string, err error) {
	c := e.conn(f)
	dst := f.Dst.String()
	cfg := e.cfg.Load()
	start := time.Now()
	defer func() {
		// a plain datagram stream opens without an answer of the exit
		if _, session := up.(*msess.Conn); session || err != nil {
			e.health.note(d, start, time.Now(), err)
		}
	}()
	if manager := e.members.Load(); cfg.Capture.Mode == CaptureGlobal || manager != nil && manager.ClaimsDestination(c.DstIP) {
		d = e.decide(ctx, c, cfg)
		up, via, err = e.dialDecided(ctx, d, f, dst)
		return up, nil, d, via, err
	}
	name := ""
	if client != nil && exit.WantSniffUDP(dst) {
		peeked, name = exit.PeekQUIC(client)
	}
	up, d, via, err = e.dialByRules(ctx, cfg, c, f, func(ctx context.Context, route exit.RouteFunc, here dialHereFunc) (net.Conn, error) {
		return e.exit.DialSniffedUDP(ctx, route, here, dst, name, true)
	})
	return up, peeked, d, via, err
}

// dialDecided dials f to target as d says.
func (e *Engine) dialDecided(ctx context.Context, d policy.Decision, f Flow, target string) (up net.Conn, via []string, err error) {
	switch {
	case d.Reason == reasonOverlay:
		up, err = e.dialOverlay(ctx, f)
	case d.Terminal.Type == policy.TermExit:
		return e.dialExit(policy.WithDecided(ctx), d, f.Network, target, f.Src.Port())
	default:
		up, err = e.dialHere(ctx, d.Terminal, f.Network, target)
	}
	return up, nil, err
}

type dialHereFunc = func(ctx context.Context, addr string) (net.Conn, error)

// dialByRules dials f as the rules say. dial (core's DialSniffed or
// DialSniffedUDP) asks route with the name the client's first bytes gave,
// then with the address; the first question decides, once.
func (e *Engine) dialByRules(ctx context.Context, cfg *Config, c *policy.Conn, f Flow,
	dial func(ctx context.Context, route exit.RouteFunc, here dialHereFunc) (net.Conn, error)) (up net.Conn, d policy.Decision, via []string, err error) {
	decided := false
	decide := func() policy.Decision {
		if !decided {
			d, decided = e.decide(ctx, c, cfg), true
		}
		return d
	}
	route := func(addr string) (exit.Route, error) {
		if !decided {
			if h, _, err := net.SplitHostPort(addr); err == nil && net.ParseIP(strings.Trim(h, "[]")) == nil {
				c.Sniffed = policy.NormalizeDomain(h)
			}
		}
		switch d := decide(); d.Terminal.Type {
		case policy.TermDeny:
			return exit.Route{}, deny(d)
		case policy.TermExit:
			if overlay.IsMemberPath(d.Terminal.Paths[0]) {
				return exit.Route{}, nil
			}
			// an address (no name sniffed) the exit cannot reach in its
			// family: refused now, not after the exit's own attempt
			if err := e.familyRefused(d, addr); err != nil {
				return exit.Route{}, err
			}
			return routeOf(d), nil
		}
		return exit.Route{}, nil
	}
	here := func(ctx context.Context, addr string) (net.Conn, error) {
		up, by, err := e.dialDecided(ctx, decide(), f, addr)
		via = by
		return up, err
	}
	up, err = dial(policy.WithDecided(ctx), route, here)
	d = withName(decide(), c.Sniffed)
	if err == nil && len(via) == 0 {
		via = e.dialVia(up, d)
	}
	return up, d, via, err
}

// withName adds the name the client gave to what the decision read, for the
// list of connections: rules that ask for no domain leave it out.
func withName(d policy.Decision, name string) policy.Decision {
	if name == "" || d.Fields["dst_domain"] != "" {
		return d
	}
	fields := maps.Clone(d.Fields)
	if fields == nil {
		fields = map[string]string{}
	}
	fields["dst_domain"] = name
	d.Fields = fields
	return d
}

// dialVia snapshots the data carriers of this connection, not the last
// winner reported by the exit engine for all connections to a node.
func (e *Engine) dialVia(conn net.Conn, decision policy.Decision) []string {
	if conn == nil || decision.Terminal.Type != policy.TermExit {
		return nil
	}
	if session, ok := conn.(*msess.Conn); ok {
		state := session.Live()
		var via []string
		seen := map[string]bool{}
		for _, carrier := range state.Paths {
			if !carrier.Active && !(state.Mode == msess.ModeBond && carrier.Live) {
				continue
			}
			path := proto.StripConnHints(carrier.Name)
			if path != "" && !seen[path] {
				via = append(via, path)
				seen[path] = true
			}
		}
		return via
	}

	// Legacy dials do not report a winning route. A single explicit chain
	// is fixed, but a bare node can resolve through a different chain.
	terminal := decision.Terminal
	if len(terminal.Paths) != 1 {
		return nil
	}
	var hops []string
	for hop := range strings.SplitSeq(terminal.Paths[0], "/") {
		if hop != "" {
			hops = append(hops, hop)
		}
	}
	if len(hops) > 0 && (hops[0] == e.node.Name() || hops[0] == e.cfg.Load().Instance) {
		hops = hops[1:]
	}
	if len(hops) < 2 {
		return nil
	}
	return []string{proto.StripConnHints(strings.Join(hops, "/"))}
}

// DialEcho opens an ICMP echo flow to dst when the decision is an exit:
// the exit node pings for real (hy2scale echo flows). Each datagram is a
// 2-byte sequence number followed by the echo data, both ways. A default
// decision returns (nil, d, nil): the caller pings from this device.
func (e *Engine) DialEcho(ctx context.Context, src, dst netip.Addr) (net.Conn, policy.Decision, error) {
	c := e.conn(Flow{Network: "icmp", Src: netip.AddrPortFrom(src, 0), Dst: netip.AddrPortFrom(dst, 0)})
	d := e.Decide(ctx, c)
	switch d.Terminal.Type {
	case policy.TermDeny:
		return nil, d, deny(d)
	case policy.TermExit:
		// marked on ctx, not on the target: core tags the target only for an
		// exit that answers echo flows, and fails the flow at an older one
		// (which would take the tagged target for a plain one and dial it)
		ctx = proto.ContextEcho(policy.WithDecided(ctx), true)
		conn, _, err := e.dialExit(ctx, d, "udp", net.JoinHostPort(dst.String(), "0"), 0)
		return conn, d, err
	}
	return nil, d, nil
}

// Explain decides a hypothetical flow without dialing it.
func (e *Engine) Explain(ctx context.Context, network, host string, ip netip.Addr, port uint16) policy.Decision {
	decision, _, _ := e.ExplainTarget(ctx, network, host, ip, port)
	return decision
}

// ExplainTarget returns the decision and the exact destination address it
// used, so callers can explain capture for the same hypothetical flow.
// A name is resolved once unless an address is already supplied. On a
// resolution error the decision can still match name-only rules.
func (e *Engine) ExplainTarget(ctx context.Context, network, host string, ip netip.Addr, port uint16) (policy.Decision, netip.Addr, error) {
	return e.explainTarget(ctx, network, host, ip, port, e.Decide)
}

// ExplainInGroup is ExplainTarget by one rule group's rules alone ("" =
// the default group), whatever the mode in use. An unknown group: error.
func (e *Engine) ExplainInGroup(ctx context.Context, group, network, host string, ip netip.Addr, port uint16) (policy.Decision, netip.Addr, error) {
	p := e.cfg.Load().GroupRules(group)
	if p == nil && group != "" {
		return policy.Decision{}, netip.Addr{}, fmt.Errorf("no rule group %q", group)
	}
	prog := policy.Compile(p)
	return e.explainTarget(ctx, network, host, ip, port, func(ctx context.Context, c *policy.Conn) policy.Decision {
		if manager := e.members.Load(); manager != nil && manager.ClaimsDestination(c.DstIP) {
			return policy.Decision{Reason: reasonOverlay}
		}
		return prog.Evaluate(ctx, c, policy.Direct)
	})
}

func (e *Engine) explainTarget(ctx context.Context, network, host string, ip netip.Addr, port uint16, decide func(context.Context, *policy.Conn) policy.Decision) (policy.Decision, netip.Addr, error) {
	var err error
	if !ip.IsValid() && host != "" {
		var addrs []netip.Addr
		addrs, err = e.LookupHost(ctx, host)
		if err == nil {
			if len(addrs) == 0 {
				err = errors.New(host + ": no address")
			} else {
				ip = addrs[0]
			}
		}
	}
	ip = ip.Unmap().WithZone("")
	conn := e.conn(Flow{Network: network, Dst: netip.AddrPortFrom(ip, port)})
	conn.DstHost = host
	return decide(ctx, conn), ip, err
}
