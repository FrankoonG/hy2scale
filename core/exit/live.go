package exit

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/FrankoonG/hy2scale/core/audit"
	"github.com/FrankoonG/hy2scale/core/msess"
	"github.com/FrankoonG/hy2scale/core/policy"
	"github.com/FrankoonG/hy2scale/core/proto"
)

// Owner: whose flow a session carries and how its exit group was decided
// (the live view groups sessions by it).
type Owner struct {
	Kind string // policy.Kind* of the source ("" = unknown)
	ID   string // the user's id, the WireGuard peer's name, ...
	Set  string // the policy set the flow entered ("" = the owner's exit group)
	// the rule (or default end) that gave the exit group
	Policy, PolicyName, Rule, RuleName string
}

type routeKey struct{}

type routeMeta struct {
	quality *policy.Quality
	owner   *Owner
	iface   string // the exit interface ("" = the exit's own choice)
	expand  *bool  // Route.Expand
	again   func() (Route, bool)
}

// withRoute carries a route's own settings and owner to its session dials.
func withRoute(ctx context.Context, r Route) context.Context {
	if r.Quality.Empty() && r.Owner == nil && r.Iface == "" && r.Expand == nil && r.Again == nil {
		return ctx
	}
	return context.WithValue(ctx, routeKey{}, routeMeta{quality: r.Quality, owner: r.Owner, iface: r.Iface, expand: r.Expand, again: r.Again})
}

// expandOf: the route's Expand.
func expandOf(ctx context.Context) *bool {
	m, _ := ctx.Value(routeKey{}).(routeMeta)
	return m.expand
}

type bareKey struct{}

// withBare: ctx dials a path found to node name, which the route names
// alone and is no direct peer.
func withBare(ctx context.Context, name string) context.Context {
	return context.WithValue(ctx, bareKey{}, name)
}

func bareOf(ctx context.Context) string {
	name, _ := ctx.Value(bareKey{}).(string)
	return name
}

func againOf(ctx context.Context) func() (Route, bool) {
	m, _ := ctx.Value(routeKey{}).(routeMeta)
	return m.again
}

// egressOf: the exit interface the flow's route names ("" = none).
func egressOf(ctx context.Context) string {
	m, _ := ctx.Value(routeKey{}).(routeMeta)
	return m.iface
}

func qualityOf(ctx context.Context) *policy.Quality {
	m, _ := ctx.Value(routeKey{}).(routeMeta)
	if m.quality.Empty() {
		return nil
	}
	return m.quality
}

func ownerOf(ctx context.Context) *Owner {
	m, _ := ctx.Value(routeKey{}).(routeMeta)
	return m.owner
}

// liveSession is a client session in the live registry.
type liveSession struct {
	conn  *msess.Conn
	owner Owner
	mode  string   // quality, aggregate, or modeDirect (not in the live view)
	paths []string // the exit group as configured
	since time.Time
	key   string            // its exit group (groupKey)
	seen  map[string]uint64 // bytes per carrier already counted as usage
	// Reroute: the route decided anew, the flow's restrictions and exit
	// interface
	again    func() (Route, bool)
	restrict proto.Restrict
	iface    string
	// its exit group's Route.Expand and preferred paths
	expand    *bool
	preferred []string
	// via: direct mode, the route names the exit alone: the path through
	// other nodes the session was opened on ("" = the direct connection)
	via  string
	move sync.Mutex // one change of its paths at a time
}

// modeDirect: a direct-mode connection's session (one pinned exit chain):
// rerouted like the others, not shown in the live view.
const modeDirect = "direct"

type liveRegistry struct {
	mu      sync.Mutex
	sess    map[*msess.Conn]*liveSession
	usage   map[string]*groupUsage // groupKey → bytes per path per hour
	ticking bool
}

// UsageWindow: the live view reports how much each path of an exit group
// carried over this long (hourly buckets, in memory).
const UsageWindow = 24 * time.Hour

// usageEvery: how often live sessions' bytes are added to the usage.
const usageEvery = 10 * time.Second

// groupUsage: the bytes an exit group's paths carried, per hour.
type groupUsage struct {
	owner    Owner
	mode     string
	exit     string
	carriers []string // first-seen order (the sessions' path order)
	hours    map[string][]hourBytes
	last     time.Time
}

type hourBytes struct {
	hour int64 // unix hour
	n    uint64
}

// groupKey: who (a user's flows, from any inbound, or a WireGuard peer's),
// how decided (policy set and rule) and which exit group (its paths and
// how their bare node names expand).
func groupKey(o Owner, mode string, paths []string, expand *bool) string {
	e := "-"
	if expand != nil {
		e = fmt.Sprint(*expand)
	}
	return fmt.Sprint(o.Kind == policy.KindWireGuard, "|", o.ID, "|", o.Set, "|", o.Policy, "|", o.Rule, "|",
		mode, "|", strings.Join(paths, ","), "|", e)
}

// track registers c until its session ends. A session still open when the
// engine ends is cut: closed by its application, it would go on looking for
// a path to say goodbye over.
func (e *Engine) track(ctx context.Context, c *msess.Conn, mode string, exitVia string, exitPaths []string) {
	e.trackVia(ctx, c, mode, exitVia, exitPaths, "")
}

func (e *Engine) trackVia(ctx context.Context, c *msess.Conn, mode string, exitVia string, exitPaths []string, via string) {
	o := ownerOf(ctx)
	if o == nil {
		o = &Owner{}
	}
	paths := exitPaths
	if len(paths) == 0 {
		paths = []string{exitVia}
	}
	ls := &liveSession{conn: c, owner: *o, mode: mode, paths: append([]string(nil), paths...), since: time.Now(),
		seen: map[string]uint64{}, again: againOf(ctx), restrict: RestrictOf(ctx), iface: egressOf(ctx),
		expand: expandOf(ctx), preferred: policy.PreferredOf(qualityOf(ctx)), via: via}
	ls.key = groupKey(ls.owner, mode, ls.paths, expandOf(ctx))
	r := &e.ms.live
	r.mu.Lock()
	if r.sess == nil {
		r.sess = map[*msess.Conn]*liveSession{}
		r.usage = map[string]*groupUsage{}
	}
	r.sess[c] = ls
	if !r.ticking {
		r.ticking = true
		go e.usageLoop()
	}
	r.mu.Unlock()
	go func() {
		select {
		case <-c.Done():
		case <-e.ctx.Done():
			c.Abort(net.ErrClosed)
			<-c.Done()
		}
		st := c.Live()
		r.mu.Lock()
		r.addLocked(ls, st, time.Now())
		delete(r.sess, c)
		r.mu.Unlock()
	}()
}

// usageLoop adds the live sessions' bytes to the usage and drops usage
// older than the window.
func (e *Engine) usageLoop() {
	t := time.NewTicker(usageEvery)
	defer t.Stop()
	r := &e.ms.live
	for {
		select {
		case <-e.ctx.Done():
			return
		case now := <-t.C:
			r.mu.Lock()
			list := make([]*liveSession, 0, len(r.sess))
			for _, ls := range r.sess {
				list = append(list, ls)
			}
			r.mu.Unlock()
			states := make([]msess.LiveState, len(list))
			for i, ls := range list {
				states[i] = ls.conn.Live()
			}
			r.mu.Lock()
			for i, ls := range list {
				if r.sess[ls.conn] == ls {
					r.addLocked(ls, states[i], now)
				}
			}
			for k, u := range r.usage {
				if now.Sub(u.last) > UsageWindow+time.Hour {
					delete(r.usage, k)
				}
			}
			r.mu.Unlock()
		}
	}
}

// addLocked adds what ls carried since it was last counted (r.mu held).
func (r *liveRegistry) addLocked(ls *liveSession, st msess.LiveState, now time.Time) {
	if ls.mode == modeDirect {
		for _, p := range st.Paths {
			ls.seen[p.Name] = p.Bytes // counted only once it is a quality / aggregate session
		}
		return
	}
	u := r.usage[ls.key]
	if u == nil {
		u = &groupUsage{mode: ls.mode, exit: st.Exit, hours: map[string][]hourBytes{}, last: now}
		r.usage[ls.key] = u
	}
	u.owner = ls.owner // the latest names of its policy set and rule
	h := now.Unix() / 3600
	for _, p := range st.Paths {
		b, ok := u.hours[p.Name]
		if !ok {
			u.carriers = append(u.carriers, p.Name)
		}
		d := uint64(0)
		if p.Bytes > ls.seen[p.Name] {
			d = p.Bytes - ls.seen[p.Name]
		}
		ls.seen[p.Name] = p.Bytes
		if d > 0 {
			if n := len(b); n > 0 && b[n-1].hour == h {
				b[n-1].n += d
			} else {
				b = append(b, hourBytes{h, d})
			}
			u.last = now
		}
		k := 0
		for k < len(b) && b[k].hour <= h-int64(UsageWindow/time.Hour) {
			k++
		}
		if k > 0 {
			b = append(b[:0], b[k:]...)
		}
		u.hours[p.Name] = b
	}
}

// within: the bytes of each carrier over the window (r.mu held).
func (u *groupUsage) within(now time.Time) map[string]uint64 {
	from := now.Unix()/3600 - int64(UsageWindow/time.Hour) + 1
	out := map[string]uint64{}
	for c, b := range u.hours {
		for _, x := range b {
			if x.hour >= from {
				out[c] += x.n
			}
		}
	}
	return out
}

// LivePath is one path of an exit group in the live view.
type LivePath struct {
	Carrier string  `json:"carrier"` // "x@1"
	Path    string  `json:"path"`    // "x"
	Slot    int     `json:"slot"`    // address slot (-1: the path has one carrier)
	Health  string  `json:"health"`  // unknown good slow bad ("" = not probed)
	CurMs   float64 `json:"cur_ms,omitempty"`
	BaseMs  float64 `json:"base_ms,omitempty"`
	Rate    float64 `json:"rate"`    // bytes/s
	Conns   int     `json:"conns"`   // sessions carrying data on it
	Standby int     `json:"standby"` // quality: sessions keeping a standby on it
	Backoff int     `json:"backoff"` // aggregate: sessions waiting to rejoin it
	Usage   uint64  `json:"usage"`   // bytes over UsageWindow
	// aggregate: the group's lowest-latency path (light connections' path)
	Interactive bool `json:"interactive,omitempty"`
	// Hops: the connections up on each hop of the path — [0] this node to
	// the first node, [i] node i-1 to node i — when one has several
	// (outbound and inbound both count); absent: one on every hop.
	Hops []int `json:"hops,omitempty"`
}

// LiveGroup: the sessions of one exit group (and decision): live ones, and
// the traffic its paths carried over UsageWindow.
type LiveGroup struct {
	Set        string     `json:"set,omitempty"`
	Policy     string     `json:"policy,omitempty"`
	PolicyName string     `json:"policy_name,omitempty"`
	Rule       string     `json:"rule,omitempty"`
	RuleName   string     `json:"rule_name,omitempty"`
	Mode       string     `json:"mode"`
	Exit       string     `json:"exit"`
	Conns      int        `json:"conns"`
	Rate       float64    `json:"rate"`
	Usage      uint64     `json:"usage"`          // bytes over UsageWindow
	Bulk       int        `json:"bulk,omitempty"` // aggregate: connections moved to bulk paths
	Paths      []LivePath `json:"paths"`
}

// Live groups the sessions whose owner match accepts: the live ones, and
// the exit groups that carried traffic within UsageWindow. idle adds an
// exit group with neither (its paths and their health only).
func (e *Engine) Live(match func(Owner) bool, idle *LiveIdle) []LiveGroup {
	r := &e.ms.live
	r.mu.Lock()
	var list []*liveSession
	for _, ls := range r.sess {
		if ls.mode != modeDirect && match(ls.owner) {
			list = append(list, ls)
		}
	}
	r.mu.Unlock()
	sort.Slice(list, func(i, j int) bool { return list[i].since.Before(list[j].since) })

	type acc struct {
		g      *LiveGroup
		idx    map[string]int
		tuning msess.Tuning
	}
	groups := map[string]*acc{}
	var order []string
	row := func(a *acc, name string) *LivePath {
		i, ok := a.idx[name]
		if !ok {
			i = len(a.g.Paths)
			a.idx[name] = i
			a.g.Paths = append(a.g.Paths, carrierRow(name))
		}
		return &a.g.Paths[i]
	}
	for _, ls := range list {
		st := ls.conn.Live()
		a := groups[ls.key]
		if a == nil {
			a = &acc{g: &LiveGroup{Set: ls.owner.Set, Policy: ls.owner.Policy, PolicyName: ls.owner.PolicyName,
				Rule: ls.owner.Rule, RuleName: ls.owner.RuleName, Mode: ls.mode, Exit: e.stripSelf(st.Exit)},
				idx: map[string]int{}, tuning: st.Tuning}
			groups[ls.key] = a
			order = append(order, ls.key)
		}
		a.g.Conns++
		if st.Stage == msess.StageBulk || st.Stage == msess.StageSpread {
			a.g.Bulk++
		}
		for _, p := range st.Paths {
			lp := row(a, p.Name)
			lp.Rate += p.Rate
			a.g.Rate += p.Rate
			if p.Active || st.Mode == msess.ModeBond && p.Live {
				lp.Conns++
			}
			if p.Interactive {
				lp.Interactive = true
			}
			if p.Standby && !p.Active {
				lp.Standby++
			}
			if p.Backoff {
				lp.Backoff++
			}
		}
	}
	// usage, and the groups that carried traffic lately without a live session
	now := time.Now()
	r.mu.Lock()
	var keys []string
	for k, u := range r.usage {
		if groups[k] == nil && match(u.owner) {
			keys = append(keys, k)
		}
	}
	sort.Slice(keys, func(i, j int) bool { return r.usage[keys[i]].last.After(r.usage[keys[j]].last) })
	for _, k := range keys {
		u := r.usage[k]
		if len(u.within(now)) == 0 {
			continue
		}
		groups[k] = &acc{g: &LiveGroup{Set: u.owner.Set, Policy: u.owner.Policy, PolicyName: u.owner.PolicyName,
			Rule: u.owner.Rule, RuleName: u.owner.RuleName, Mode: u.mode, Exit: e.stripSelf(u.exit)}, idx: map[string]int{}}
		order = append(order, k)
		for _, c := range u.carriers {
			row(groups[k], c)
		}
	}
	for _, k := range order {
		a := groups[k]
		if u := r.usage[k]; u != nil {
			for c, n := range u.within(now) {
				row(a, c).Usage = n
				a.g.Usage += n
			}
		}
	}
	r.mu.Unlock()
	if idle != nil && len(order) == 0 {
		if g := e.idleGroup(idle); g != nil {
			groups["idle"] = &acc{g: g}
			order = append(order, "idle")
		}
	}
	out := make([]LiveGroup, 0, len(order))
	for _, k := range order {
		a := groups[k]
		for i := range a.g.Paths {
			e.fillHealth(&a.g.Paths[i], &a.tuning)
			a.g.Paths[i].Hops = e.hopsUp(a.g.Paths[i].Path)
		}
		out = append(out, *a.g)
	}
	return out
}

// LiveIdle: an owner's own exit group, shown with its paths' health when
// none of its sessions is live.
type LiveIdle struct {
	ExitVia string
	Paths   []string
	Mode    string
	Quality *policy.Quality
	Expand  *bool
}

func (e *Engine) idleGroup(in *LiveIdle) *LiveGroup {
	switch in.Mode {
	case "quality", "stability", "aggregate", "speed":
	default:
		return nil
	}
	paths := e.msessPaths(in.ExitVia, in.Paths, 0, in.Expand, policy.PreferredOf(in.Quality))
	if len(paths) == 0 {
		return nil
	}
	g := &LiveGroup{Mode: in.Mode, Exit: e.stripSelf(paths[0].Exit), Paths: []LivePath{}}
	if g.Mode == "stability" {
		g.Mode = "quality"
	} else if g.Mode == "speed" {
		g.Mode = "aggregate"
	}
	for _, p := range paths {
		if p.Exit == paths[0].Exit {
			g.Paths = append(g.Paths, carrierRow(p.Name))
		}
	}
	t := TuningOf(in.Quality)
	for i := range g.Paths {
		e.fillHealth(&g.Paths[i], &t)
		g.Paths[i].Hops = e.hopsUp(g.Paths[i].Path)
	}
	return g
}

// carrierRow: a path row for carrier name ("x@1": path x, address slot 1).
func carrierRow(name string) LivePath {
	p := LivePath{Carrier: name, Path: name, Slot: -1}
	if base, n, ok := strings.Cut(name, "@"); ok {
		var i int
		if _, err := fmt.Sscan(n, &i); err == nil {
			p.Path, p.Slot = base, i
		}
	}
	return p
}

// carrierLabel: "x#2" for carrier x@1, else the name.
func carrierLabel(name string) string {
	if p := carrierRow(name); p.Slot >= 0 {
		return fmt.Sprintf("%s#%d", p.Path, p.Slot+1)
	}
	return name
}

func (e *Engine) fillHealth(p *LivePath, t *msess.Tuning) {
	if !e.ms.prober.Tracked(p.Carrier) {
		return
	}
	h := e.ms.prober.HealthFor(p.Carrier, t)
	p.Health = h.State.String()
	p.CurMs = float64(h.Cur.Microseconds()) / 1000
	p.BaseMs = float64(h.Base.Microseconds()) / 1000
}

// auditSummary: when the flow's audit record ends, it gets the path that
// carried most, the carrier changes and the split of bytes over the paths.
func auditSummary(af *audit.Flow, c *msess.Conn) {
	af.AtEnd(func(r *audit.Record) {
		st := c.Live()
		byPath := map[string]uint64{}
		var order []string
		var total uint64
		for _, p := range st.Paths {
			k := carrierLabel(p.Name)
			if _, ok := byPath[k]; !ok {
				order = append(order, k)
			}
			byPath[k] += p.Bytes
			total += p.Bytes
		}
		if total == 0 {
			return
		}
		main := ""
		var parts []string
		for _, k := range order {
			if byPath[k] == 0 {
				continue
			}
			if main == "" || byPath[k] > byPath[main] {
				main = k
			}
			parts = append(parts, fmt.Sprintf("%s %d%%", k, (byPath[k]*100+total/2)/total))
		}
		r.ExitPath = main
		r.ExitMoves = st.Switches
		if len(parts) > 1 {
			r.ExitSplit = strings.Join(parts, " · ")
		}
	})
}

// hopsUp: the connections up on each hop of path (nil: one on every hop).
// The first is this node's own (both ways); a later one, what the node
// before it reports (older nodes: its outbound connections only).
func (e *Engine) hopsUp(path string) []int {
	parts := strings.Split(path, "/")
	if len(parts) == 0 || parts[0] == "" {
		return nil
	}
	out := make([]int, len(parts))
	several := false
	if _, up := e.node.PeerConns(parts[0]); up > 0 {
		out[0] = up
	} else {
		out[0] = 1
	}
	for j := 1; j < len(parts); j++ {
		out[j] = 1
		kids, ok := e.node.PeersOfCached(strings.Join(parts[:j], "/"))
		if !ok {
			continue
		}
		for _, k := range kids {
			if k.Name == parts[j] {
				switch {
				case k.ConnsUp > 0:
					out[j] = k.ConnsUp
				case k.Conns > 0:
					out[j] = k.Conns
				}
				break
			}
		}
	}
	for _, n := range out {
		several = several || n > 1
	}
	if !several {
		return nil
	}
	return out
}
