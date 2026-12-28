package exit

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/FrankoonG/hy2scale/core/audit"
	"github.com/FrankoonG/hy2scale/core/msess"
	relay "github.com/FrankoonG/hy2scale/core/node"
	"github.com/FrankoonG/hy2scale/core/pathorder"
	"github.com/FrankoonG/hy2scale/core/policy"
	"github.com/FrankoonG/hy2scale/core/proto"
)

// MsessMinVersion is the first release whose exit side speaks msess
// (lossless quality/aggregate). The UI flags older nodes against it.
const MsessMinVersion = "1.3.10"

// ConnHintMinVersion is the first release whose relay hops read a
// relay.ConnHint (carry the next hop over a chosen connection).
const ConnHintMinVersion = "1.3.12"

// msessLegacyTTL: an exit that refused a session is re-tried after this.
const msessLegacyTTL = 5 * time.Minute

type msessState struct {
	server *msess.Server
	// restricted: sessions whose subflows arrived with restrictions (an
	// access client's or a restricted user's); its targets are checked.
	restricted *msess.Server
	prober     *msess.Prober
	mu         sync.Mutex
	legacy     map[string]time.Time // exit → don't try msess before
	noted      map[string]time.Time // exit → last "needs update" log
	live       liveRegistry         // client sessions (live view)
}

// initMsess wires the exit side (subflows arriving on relay.StreamMsess)
// and the shared path prober used by this node's ingress sessions.
func (e *Engine) initMsess() {
	e.ms = &msessState{legacy: map[string]time.Time{}, noted: map[string]time.Time{}}
	server := func(r proto.Restrict) *msess.Server {
		return msess.NewServer(msess.ServerConfig{
			OpenContext: func(c net.Conn) context.Context {
				return e.withPolicySource(relay.WithSource(context.Background(), c), c)
			},
			DialTarget: func(ctx context.Context, addr string) (net.Conn, error) {
				return e.dialSessionTarget(ctx, r, "tcp", addr)
			},
			DialPacketTarget: func(ctx context.Context, addr string) (net.Conn, error) {
				return e.dialSessionTarget(ctx, r, "udp", addr)
			},
			Logf: log.Printf,
			Label: func(c net.Conn) string {
				_, peer := e.node.SourceOf(c)
				return peer
			},
		})
	}
	e.ms.server = server(0)
	e.ms.restricted = server(proto.DenyInternal)
	e.ms.prober = msess.NewProber(nil)
	e.node.SetOnPeerUp(e.directUp)
	e.node.SetMsessHandler(func(c net.Conn) {
		if relay.RestrictOf(c)&proto.DenyInternal != 0 {
			e.ms.restricted.Handle(c)
			return
		}
		e.ms.server.Handle(c)
	})
}

// dialSessionTarget dials the target of a session arriving here (this node
// is its exit); the flow is recorded as the relay flow of the peer whose
// subflow opened it.
func (e *Engine) dialSessionTarget(ctx context.Context, r proto.Restrict, network, addr string) (net.Conn, error) {
	addr, sel := proto.ParseEgress(addr) // the sender's choice of exit interface
	addr, echo := proto.ParseEcho(addr)  // an ICMP echo flow: answered by real pings
	nw := network
	if echo {
		nw = "icmp"
	}
	af := e.node.BeginRelayCtx(ctx, nw, addr)
	ctx = proto.ContextEcho(proto.ContextEgress(ctx, sel), echo)
	if sel != "" {
		// the chosen interface is the exit: no rewrite to this node's loopback
		c, err := e.dialLocal(audit.NewContext(WithRestrict(ctx, r), af), network, addr)
		if err != nil {
			af.End(err)
			return nil, err
		}
		return audit.Track(af, c, false), nil
	}
	c, err := e.dialLocal(audit.NewContext(WithRestrict(ctx, r), af), network, RewriteLocalAddr(addr))
	if err != nil {
		af.End(err)
		return nil, err
	}
	return audit.Track(af, c, false), nil
}

func (m *msessState) isLegacy(exit string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	until, ok := m.legacy[exit]
	if ok && time.Now().After(until) {
		delete(m.legacy, exit)
		return false
	}
	return ok
}

// noteLegacy logs (at most every 10 min per exit) that an exit is too old
// for lossless failover, so operators know which node to update.
func (m *msessState) noteLegacy(exit, version string) {
	m.mu.Lock()
	last := m.noted[exit]
	due := time.Since(last) > 10*time.Minute
	if due {
		m.noted[exit] = time.Now()
	}
	m.mu.Unlock()
	if due {
		log.Printf("[msess] exit %s runs %s: connections through it have no lossless failover until it is updated to %s+",
			exit, version, MsessMinVersion)
	}
}

func (m *msessState) markLegacy(exits []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range exits {
		m.legacy[e] = time.Now().Add(msessLegacyTTL)
	}
}

// dialMsess opens a lossless multi-path session for quality/aggregate.
// ok=false means "not applicable" (direct mode, local exit, legacy exit):
// the caller continues with the pre-1.3.10 dispatch.
func (e *Engine) dialMsess(ctx context.Context, exitVia string, exitPaths []string, exitMode, addr string) (net.Conn, bool, error) {
	return e.dialMsessKind(ctx, exitVia, exitPaths, exitMode, addr, false)
}

// dialMsessPacket: the UDP counterpart — one exit-side UDP socket per flow
// that survives path changes (a re-created flow changed the source port).
func (e *Engine) dialMsessPacket(ctx context.Context, exitVia string, exitPaths []string, exitMode, addr string) (net.Conn, bool, error) {
	return e.dialMsessKind(ctx, exitVia, exitPaths, exitMode, addr, true)
}

func (e *Engine) dialMsessKind(ctx context.Context, exitVia string, exitPaths []string, exitMode, addr string, packet bool) (net.Conn, bool, error) {
	var mode msess.Mode
	switch exitMode {
	case "quality", "stability":
		mode, exitMode = msess.ModeSelector, "quality"
	case "aggregate", "speed":
		mode, exitMode = msess.ModeAdaptive, "aggregate"
	default:
		return nil, false, nil
	}
	paths := e.msessPaths(exitVia, exitPaths, RestrictOf(ctx), expandOf(ctx), policy.PreferredOf(qualityOf(ctx)))
	if len(paths) == 0 {
		return nil, false, nil
	}
	if proto.EchoFrom(ctx) {
		// every exit the session may land on must answer pings
		for _, s := range append([]string{exitVia}, exitPaths...) {
			if s == "" {
				continue
			}
			parts, err := e.exitChain(s)
			if err == nil {
				err = e.echoAnswered(parts)
			}
			if err != nil {
				return nil, true, err
			}
		}
	}
	if egressOf(ctx) != "" || proto.EchoFrom(ctx) {
		spec := exitVia
		for _, s := range exitPaths {
			if s != "" {
				spec = s
				break
			}
		}
		parts, err := e.exitChain(spec)
		if err == nil {
			addr, err = e.egressTarget(ctx, parts, addr)
		}
		if err != nil {
			return nil, true, err
		}
	}
	cfg := msess.DialConfig{Mode: mode, Target: addr, Paths: paths, Prober: e.ms.prober,
		Grace: e.PathLossGrace(), Logf: log.Printf}
	cfg.Tuning = TuningOf(qualityOf(ctx))
	dial := msess.Dial
	if packet {
		dial = msess.DialPacket
	}
	c, err := dial(ctx, cfg)
	if errors.Is(err, msess.ErrUnsupported) {
		exits := map[string]bool{}
		var list []string
		for _, p := range paths {
			if !exits[p.Exit] {
				exits[p.Exit] = true
				list = append(list, p.Exit)
			}
		}
		e.markLegacyIf(err, list)
		return nil, false, nil
	}
	if errors.Is(err, msess.ErrBusy) {
		return nil, false, nil
	}
	if err != nil {
		return nil, true, err
	}
	active := c.Exit()
	for _, sf := range c.Subflows() {
		if sf.Active || mode != msess.ModeSelector {
			active, _, _ = strings.Cut(sf.Path, "@") // "x@1" is carrier 1 of path x
			break
		}
	}
	e.activePathMu.Lock()
	e.activePaths[exitVia] = active
	e.activePathMu.Unlock()
	audit.FromContext(ctx).SetExitPath(e.stripSelf(active))
	e.track(ctx, c, exitMode, exitVia, exitPaths)
	auditSummary(audit.FromContext(ctx), c)
	return c, true, nil
}

// msessPaths builds the candidate carriers: every configured exit path
// (or exit_via), a bare node name expanded with its one-intermediate
// alternatives as expand says (Route.Expand), split per QUIC connection for
// multi-address first hops, minus exits known not to speak msess.
func (e *Engine) msessPaths(exitVia string, exitPaths []string, r proto.Restrict, expand *bool, preferred []string) []msess.Path {
	specs := exitPaths
	if len(specs) == 0 {
		specs = []string{exitVia}
	}
	chains, fromPreferred := e.exitChains(specs, expand, preferred)
	// The preferred (first configured) exit can't do sessions: keep the
	// pre-1.3.10 behaviour for this user rather than silently moving them
	// to another exit while the mesh is only partly upgraded.
	if len(chains) > 0 && e.msessLegacy(chains[0]) {
		return nil
	}
	var out []msess.Path
	for _, parts := range chains {
		if !e.msessLegacy(parts) {
			carriers := e.msessCarriers(parts, r)
			for index := range carriers {
				carriers[index].Preferred = fromPreferred[strings.Join(parts, "/")]
			}
			out = append(out, carriers...)
		}
	}
	return out
}

// exitChains: the hop chains of an exit group usable now, in the order to
// use them (the preferred group first), and which come from a preferred
// path (by their joined name). A bare node name takes its one-intermediate
// alternatives as expand says, also while the node is no direct peer.
func (e *Engine) exitChains(specs []string, expand *bool, preferred []string) (chains [][]string, fromPreferred map[string]bool) {
	alts := expands(expand, specs)
	fromPreferred = map[string]bool{}
	seen := map[string]bool{}
	for _, sp := range pathorder.Order(specs, preferred) {
		if sp == "" || e.isExitPathDisabled(sp) {
			continue
		}
		parts, err := e.exitChain(sp)
		if err != nil || len(parts) == 0 {
			continue
		}
		add := func(parts []string) {
			if k := strings.Join(parts, "/"); !seen[k] {
				seen[k] = true
				chains = append(chains, parts)
				fromPreferred[k] = slices.Contains(preferred, sp)
			}
		}
		if e.node.HasPeer(parts[0]) {
			add(parts)
		}
		if alts && len(parts) == 1 {
			for _, alt := range e.msessAltPaths(parts[0]) {
				add(alt)
			}
		}
	}
	return chains, fromPreferred
}

// msessLegacy: the exit of parts is known not to speak msess (an older
// hy2scale, or a native hysteria server).
func (e *Engine) msessLegacy(parts []string) bool {
	v, native := e.nodeVersionAt(parts)
	if native {
		return true
	}
	if v != "" && !relay.VersionAtLeast(v, MsessMinVersion) {
		e.ms.noteLegacy(parts[len(parts)-1], v)
		return true
	}
	return e.ms.isLegacy(parts[len(parts)-1])
}

// msessCarriers: the subflow routes of one exit chain — one per address
// slot of every hop reached over several addresses. Carrier i takes slot i
// (modulo their number) at each such hop: the first hop locally, a later
// hop through a relay.ConnHint read by the node dialing it. A carrier is
// pinned to its addresses: it never moves to another connection, so its
// name keeps meaning the same route (the selector's order and probes).
func (e *Engine) msessCarriers(parts []string, r proto.Restrict) []msess.Path {
	exit := parts[len(parts)-1]
	name := strings.Join(parts, "/")
	hop := parts[0]
	v, _ := e.nodeVersionAt(parts)
	capable := v != "" && relay.VersionAtLeast(v, MsessMinVersion)
	// The flow's restrictions ride on every subflow address, when every
	// node on the chain understands the tag (access.go).
	if r != 0 && !e.chainTags(parts) {
		r = 0
	}
	subflow := func(hello []byte) string { return proto.WithRestrict(relay.MsessAddr(hello), r) }
	if len(parts) > 1 {
		first := e.node.PeerSlots(hop)
		conns := e.hopConns(parts)
		n := first
		for _, c := range conns {
			if c > n {
				n = c
			}
		}
		if n > msess.MaxSubflows {
			n = msess.MaxSubflows
		}
		if n <= 1 {
			chain := parts
			return []msess.Path{{Name: name, Exit: exit, Capable: capable,
				Dial: func(ctx context.Context) (net.Conn, error) {
					return e.node.DialVia(ctx, chain, relay.StreamMsess)
				},
				Open: func(ctx context.Context, hello []byte) (net.Conn, error) {
					c, err := e.node.DialVia(ctx, chain, subflow(hello))
					return c, msessOpenErr(err)
				}}}
		}
		out := make([]msess.Path, 0, n)
		for i := 0; i < n; i++ {
			chain := append([]string(nil), parts...)
			for j, c := range conns {
				if c > 1 {
					chain[j+1] = relay.ConnHint(parts[j+1], i%c)
				}
			}
			idx := -1
			if first > 1 {
				idx = i % first
			}
			out = append(out, msess.Path{Name: fmt.Sprintf("%s@%d", name, i), Exit: exit, Capable: capable,
				Dial: func(ctx context.Context) (net.Conn, error) {
					return e.node.DialViaSlot(ctx, chain, relay.StreamMsess, idx)
				},
				Open: func(ctx context.Context, hello []byte) (net.Conn, error) {
					c, err := e.node.DialViaSlot(ctx, chain, subflow(hello), idx)
					return c, msessOpenErr(err)
				}})
		}
		return out
	}
	if k := e.node.PeerSlots(hop); k > 1 {
		out := make([]msess.Path, 0, k)
		for i := 0; i < k; i++ {
			idx := i
			out = append(out, msess.Path{Name: fmt.Sprintf("%s@%d", name, i), Exit: exit, Capable: capable,
				Dial: func(ctx context.Context) (net.Conn, error) {
					return e.node.DialTCPSlot(ctx, hop, relay.StreamMsess, idx)
				},
				Open: func(ctx context.Context, hello []byte) (net.Conn, error) {
					c, err := e.node.DialTCPSlot(ctx, hop, subflow(hello), idx)
					return c, msessOpenErr(err)
				}})
		}
		return out
	}
	return []msess.Path{{Name: name, Exit: exit, Capable: capable,
		Dial: func(ctx context.Context) (net.Conn, error) {
			return e.node.DialTCP(ctx, hop, relay.StreamMsess)
		},
		Open: func(ctx context.Context, hello []byte) (net.Conn, error) {
			c, err := e.node.DialTCP(ctx, hop, subflow(hello))
			return c, msessOpenErr(err)
		}}}
}

// hopConns: for each hop after the first, the number of connections the
// node dialing it holds to it — 0 where that node can't take a ConnHint
// (older than ConnHintMinVersion) or the count isn't known.
func (e *Engine) hopConns(parts []string) []int {
	out := make([]int, len(parts)-1)
	for j := 1; j < len(parts); j++ {
		if v, _ := e.nodeVersionAt(parts[:j]); v == "" || !relay.VersionAtLeast(v, ConnHintMinVersion) {
			continue
		}
		kids, ok := e.node.PeersOfCached(strings.Join(parts[:j], "/"))
		if !ok {
			continue
		}
		for _, k := range kids {
			if k.Name == parts[j] {
				out[j-1] = k.Conns
				break
			}
		}
	}
	return out
}

// errSubflowDialed: the far end took the subflow address for a TCP target
// and tried to dial it — a definitive sign it predates msess.
var errSubflowDialed = errors.New("subflow address dialed as a target")

// msessOpenErr maps a remote dial error while opening a subflow.
func msessOpenErr(err error) error {
	if err != nil && errors.Is(err, relay.ErrRemoteDial) {
		return fmt.Errorf("%w: %w: %v", msess.ErrUnsupported, errSubflowDialed, err)
	}
	return err
}

// markLegacyIf remembers exits as legacy only on the definitive signal; a
// stream closed during the handshake of an exit whose version is not known
// yet (it just reconnected) only sends this one connection the old way.
func (e *Engine) markLegacyIf(err error, exits []string) {
	if errors.Is(err, errSubflowDialed) {
		log.Printf("[msess] %v: exits %v use the legacy dispatch for %s", err, exits, msessLegacyTTL)
		e.ms.markLegacy(exits)
	}
}

// dialMsessDirect carries a direct-mode connection over a session pinned
// to the configured exit chain: a lost carrier or a reconnected hop within
// the no-path grace is survived byte-exact, and with no path for longer
// the connection closes. ok=false: the exit predates msess.
func (e *Engine) dialMsessDirect(ctx context.Context, parts []string, addr string) (net.Conn, bool, error) {
	if e.msessLegacy(parts) {
		return nil, false, nil
	}
	exit := parts[len(parts)-1]
	addr, err := e.egressTarget(ctx, parts, addr)
	if err != nil {
		return nil, true, err
	}
	c, err := msess.Dial(ctx, msess.DialConfig{Mode: msess.ModeSelector, Target: addr,
		Paths: e.msessCarriers(parts, RestrictOf(ctx)), Prober: e.ms.prober, Grace: e.PathLossGrace(),
		NoProbeWait: true, Logf: log.Printf})
	if errors.Is(err, msess.ErrUnsupported) {
		e.markLegacyIf(err, []string{exit})
		return nil, false, nil
	}
	if errors.Is(err, msess.ErrBusy) {
		return nil, false, nil // this connection only: plain stream
	}
	if err != nil {
		return nil, true, err
	}
	via := strings.Join(parts, "/")
	if name := bareOf(ctx); name != "" && name == exit && len(parts) > 1 {
		// the route names the exit alone; via is how it is reached for now
		e.trackVia(ctx, c, modeDirect, name, nil, via)
	} else {
		e.track(ctx, c, modeDirect, via, nil)
	}
	return c, true, nil
}

// msessAltPaths: target reached through one intermediate direct peer,
// using only that peer's cached sub-peer list (iron rule 3) and the
// nested gate (rule 2). No live queries on the dial path.
func (e *Engine) msessAltPaths(target string) [][]string {
	self := map[string]bool{e.node.Name(): true, e.host.SelfID(): true}
	var out [][]string
	for _, p := range e.node.Peers() {
		if p.Name == target || p.Native || self[p.Name] {
			continue
		}
		if !e.authorised([]string{p.Name, target}) || e.isExitPathDisabled(p.Name+"/"+target) {
			continue
		}
		kids, ok := e.node.PeersOfCached(p.Name)
		if !ok {
			continue
		}
		for _, k := range kids {
			if k.Name == target {
				out = append(out, []string{p.Name, target})
				break
			}
		}
	}
	return out
}

// nodeVersionAt: advertised version of the last hop of parts ("" = unknown)
// and whether it is a native hysteria server.
func (e *Engine) nodeVersionAt(parts []string) (string, bool) {
	p, _ := e.nodeInfoAt(parts)
	return p.Version, p.Native
}

// nodeInfoAt: what this node knows of the last hop of parts (a direct
// peer's own report, or the parent's cached peer list). A parent reached
// over several paths has its list under some of them only, and under its
// own name.
func (e *Engine) nodeInfoAt(parts []string) (relay.PeerInfo, bool) {
	last := len(parts) - 1
	find := func(infos []relay.PeerInfo) (relay.PeerInfo, bool) {
		for _, p := range infos {
			if p.Name == parts[last] {
				return p, true
			}
		}
		return relay.PeerInfo{}, false
	}
	if last == 0 {
		return find(e.node.Peers())
	}
	kids, _ := e.node.PeersOfCached(strings.Join(parts[:last], "/"))
	if p, ok := find(kids); ok || last == 1 {
		return p, ok
	}
	kids, _ = e.node.PeersOfCached(parts[last-1])
	return find(kids)
}

// exitInfoOf: what this node knows of the exit of parts. A node named alone
// that is no direct peer is known from the nodes it is reached through.
func (e *Engine) exitInfoOf(parts []string) (relay.PeerInfo, bool) {
	info, ok := e.nodeInfoAt(parts)
	if ok || len(parts) != 1 {
		return info, ok
	}
	for _, p := range e.barePaths(parts[0]) {
		i, found := e.nodeInfoAt(p.parts)
		if found && i.Attrs != nil {
			return i, true
		}
		if found && !ok {
			info, ok = i, true
		}
	}
	return info, ok
}

// PathLossGrace is the effective no-path grace for new sessions.
func (e *Engine) PathLossGrace() time.Duration {
	return msess.ClampGrace(e.host.PathLossGrace())
}

// MsessPaths reports the ingress prober's per-path scores (diagnostics).
func (e *Engine) MsessPaths() []msess.PathScore { return e.ms.prober.Snapshot() }

// MsessStats reports session-layer counters for /api/diag/runtime.
func (e *Engine) MsessStats() map[string]int {
	st, rs := e.ms.server.Stats(), e.ms.restricted.Stats()
	return map[string]int{"exit_sessions": st.Sessions + rs.Sessions, "exit_subflows": st.Subflows + rs.Subflows,
		"exit_pending": st.Pending + rs.Pending, "probed_paths": e.ms.prober.Count(),
		"client_sessions": int(msess.ClientCount()), "standbys": int(msess.StandbyCount())}
}

// MsessBreakdown: the live exit sessions by opening peer and by target,
// the top n of each (diagnostics).
func (e *Engine) MsessBreakdown(n int) (bySrc, byTarget []msess.Count) {
	a, b := e.ms.server.Breakdown()
	c, d := e.ms.restricted.Breakdown()
	for k, v := range c {
		a["restricted:"+k] += v
	}
	for k, v := range d {
		b[k] += v
	}
	return msess.TopCounts(a, n), msess.TopCounts(b, n)
}

// withPolicySource records the source of a flow arriving on stream c (a
// peer's subflow, or a node-access user's) for the policy of its target.
func (e *Engine) withPolicySource(ctx context.Context, c net.Conn) context.Context {
	src, peer := e.node.SourceOf(c)
	s := policy.Source{Kind: policy.KindRelay, Node: peer, Addr: src}
	if inb, user, ok := audit.IdentityOf(c); ok && inb == audit.InAccess {
		s = policy.Source{Kind: policy.KindAccess, User: user, Addr: src}
	}
	return policy.WithSource(ctx, s)
}
