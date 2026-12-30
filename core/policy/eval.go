package policy

import (
	"context"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
)

// Program is a compiled Config, safe for concurrent evaluation.
type Program struct {
	maxDepth int
	direct   string // the group direct flows enter (NoGroup = none)
	groups   map[string]*group
}

// group is a compiled rule group.
type group struct {
	direct   string // its primary set
	unusable bool   // the primary set cannot be used: every flow is rejected
	conds    map[string]*cset
	pols     map[string]*pset
}

type cnode struct {
	typ   string
	items []*cnode
	item  *cnode
	ref   string
	leaf  *leaf
}

// flow is a compiled rule list with its default (nil = fall through).
type flow struct {
	rules []frule
	def   *Terminal
}

type frule struct {
	id, name string
	enabled  bool
	when     *cnode
	then     Terminal // not TermFlow
	sub      *flow    // then is a nested flow
}

type cset struct {
	id, name string
	flow     *flow
}

type pset = cset

// Compile builds the program of cfg (nil = empty). Invalid values are
// skipped (validation rejects them on save); a leaf left without values
// never matches.
func Compile(cfg *Config) *Program {
	p := &Program{maxDepth: cfg.EffectiveMaxDepth(), direct: DefaultGroup, groups: map[string]*group{}}
	if cfg == nil {
		return p
	}
	if cfg.DirectGroup != "" {
		p.direct = cfg.DirectGroup
	}
	for _, id := range cfg.GroupIDs() {
		p.groups[id] = compileGroup(cfg.Group(id))
	}
	return p
}

func compileGroup(c *Config) *group {
	g := &group{direct: c.Direct, conds: map[string]*cset{}, pols: map[string]*pset{}}
	g.unusable = !c.KeepRunning && CheckSets(c).Unusable
	for i := range c.Conditions {
		g.conds[c.Conditions[i].ID] = compileSet(&c.Conditions[i], KindCondition)
	}
	for i := range c.Policies {
		g.pols[c.Policies[i].ID] = compileSet(&c.Policies[i], KindPolicy)
	}
	return g
}

func compileSet(s *Set, k SetKind) *cset {
	f := compileFlow(s.Rules, s.Default, 0)
	if f.def == nil {
		d := BuiltinDefault(k)
		f.def = &d
	}
	return &cset{id: s.ID, name: s.Name, flow: f}
}

func compileFlow(rules []Rule, def *Terminal, depth int) *flow {
	f := &flow{}
	if def != nil && def.Type != TermFlow {
		d := *def
		f.def = &d
	}
	for _, r := range rules {
		fr := frule{id: r.ID, name: r.Name, enabled: r.Enabled, when: compileCond(r.When), then: r.Then}
		if r.Then.Type == TermFlow {
			if depth >= MaxFlowDepth {
				continue
			}
			fr.sub = compileFlow(r.Then.Rules, r.Then.Default, depth+1)
		}
		f.rules = append(f.rules, fr)
	}
	return f
}

// end is the outcome of running a flow.
type end struct {
	t         Terminal
	rule      *frule // deciding rule (nil = a default)
	path      []int
	otherwise bool
}

// run evaluates f: the first enabled rule whose condition holds decides;
// a nested flow that decides nothing falls through to the next rule.
// ok=false: nothing decided (only for flows without a default).
func (ev *evaluator) run(f *flow, path []int, depth int) (end, bool) {
	for i := range f.rules {
		r := &f.rules[i]
		if !r.enabled || (r.when != nil && !ev.cond(r.when, depth)) {
			continue
		}
		p := append(append([]int(nil), path...), i+1)
		if r.sub != nil {
			if e, ok := ev.run(r.sub, p, depth); ok {
				return e, true
			}
			continue
		}
		return end{t: r.then, rule: r, path: p}, true
	}
	if f.def != nil {
		return end{t: *f.def, path: append([]int{}, path...), otherwise: true}, true
	}
	return end{}, false
}
func compileCond(c *Condition) *cnode {
	if c == nil {
		return nil
	}
	n := &cnode{typ: c.Type, ref: c.Ref}
	switch c.Type {
	case CondAll, CondAny:
		for i := range c.Items {
			n.items = append(n.items, compileCond(&c.Items[i]))
		}
	case CondNot:
		n.item = compileCond(c.Item)
	case CondMatch:
		l := &leaf{field: c.Field}
		for _, v := range c.Values {
			compileValue(l, v)
		}
		n.leaf = l
	}
	return n
}

// MaxDepth is the effective call depth limit.
func (p *Program) MaxDepth() int { return p.maxDepth }

// Direct is the group flows without an exit of their own enter ("" = they
// enter no rules: none is chosen, or it has no primary set).
func (p *Program) Direct() string {
	if g := p.groups[p.direct]; g != nil && g.pols[g.direct] != nil {
		return p.direct
	}
	return ""
}

// HasGroup reports whether a rule group exists (DefaultGroup does).
func (p *Program) HasGroup(id string) bool { return p.groups[id] != nil }

// maxRefDepth bounds nested condition-set references (cycles are refused
// on save; this is the backstop).
const maxRefDepth = 64

type evaluator struct {
	g    *group
	ctx  context.Context
	c    *Conn
	memo map[string]bool
}

// Evaluate decides where c goes, starting at s.
func (p *Program) Evaluate(ctx context.Context, c *Conn, s Start) Decision {
	if s.Exit != nil {
		return Decision{Terminal: *s.Exit, Reason: ReasonExit}
	}
	gid := s.Group
	if gid == "" {
		if gid = p.Direct(); gid == "" {
			return Decision{Terminal: Terminal{Type: TermDefault}, Reason: ReasonDirect}
		}
	}
	g := p.groups[gid]
	switch {
	case g == nil:
		return Decision{Terminal: Terminal{Type: TermDefault}, Group: gid, Reason: ReasonMissing}
	case g.unusable:
		return Decision{Terminal: Terminal{Type: TermDeny, Reject: true}, Group: gid, Reason: ReasonUnusable}
	case g.direct == "":
		return Decision{Terminal: Terminal{Type: TermDefault}, Group: gid, Reason: ReasonDirect}
	}
	id := g.direct
	ev := &evaluator{g: g, ctx: ctx, c: c}
	d := Decision{Group: gid}
	for depth := 1; ; depth++ {
		if depth > p.maxDepth {
			d.Terminal = Terminal{Type: TermDeny, Reject: true}
			d.Reason = ReasonDepth
			return ev.finish(d)
		}
		ps := g.pols[id]
		if ps == nil {
			d.Terminal = Terminal{Type: TermDefault}
			d.Policy = id
			d.Reason = ReasonMissing
			return ev.finish(d)
		}
		e, _ := ev.run(ps.flow, nil, 0) // a set's flow always has a default
		d.Policy = id
		h := Hop{Policy: id, PolicyName: ps.name, Path: e.path, Otherwise: e.otherwise, Depth: depth}
		if e.rule != nil {
			h.Rule, h.RuleName = e.rule.id, e.rule.name
		}
		d.Chain = append(d.Chain, h)
		if e.t.Type == TermCall {
			id = e.t.Policy
			continue
		}
		d.Terminal = e.t
		d.Reason = ReasonRule
		if e.otherwise {
			d.Reason = ReasonDefault
		}
		return ev.finish(d)
	}
}
func (ev *evaluator) finish(d Decision) Decision {
	if u := ev.c.lazy.used; len(u) > 0 {
		d.Fields = make(map[string]string, len(u))
		for k, v := range u {
			d.Fields[k] = v
		}
	}
	return d
}

func (ev *evaluator) cond(n *cnode, depth int) bool {
	if n == nil {
		return true
	}
	switch n.typ {
	case CondAll:
		for _, it := range n.items {
			if !ev.cond(it, depth) {
				return false
			}
		}
		return true
	case CondAny:
		for _, it := range n.items {
			if ev.cond(it, depth) {
				return true
			}
		}
		return false
	case CondNot:
		return !ev.cond(n.item, depth)
	case CondRef:
		return ev.condSet(n.ref, depth+1)
	case CondMatch:
		return ev.leaf(n.leaf)
	}
	return false
}

// condSet evaluates a condition set's flow; its end gives the result.
// Memoised per evaluation.
func (ev *evaluator) condSet(id string, depth int) bool {
	if depth > maxRefDepth {
		return false
	}
	if v, ok := ev.memo[id]; ok {
		return v
	}
	cs := ev.g.conds[id]
	res := false
	if cs != nil {
		if e, ok := ev.run(cs.flow, nil, depth); ok {
			res = e.t.Type == TermResult && e.t.Result
		}
	}
	if ev.memo == nil {
		ev.memo = map[string]bool{}
	}
	ev.memo[id] = res
	return res
}

func (ev *evaluator) note(field, v string) {
	if v == "" {
		return
	}
	if ev.c.lazy.used == nil {
		ev.c.lazy.used = map[string]string{}
	}
	ev.c.lazy.used[field] = v
}

func (ev *evaluator) str(field, v string, l *leaf) bool {
	if v == "" {
		return false
	}
	ev.note(field, v)
	return l.strs[v]
}

func (ev *evaluator) leaf(l *leaf) bool {
	if l == nil {
		return false
	}
	c := ev.c
	switch l.field {
	case FieldSrcKind:
		return ev.str(l.field, strings.ToLower(c.SrcKind), l)
	case FieldUser:
		return ev.str(l.field, c.User, l)
	case FieldSrcNode:
		return ev.str(l.field, c.SrcNode, l)
	case FieldInIface:
		return ev.str(l.field, c.InIface, l)
	case FieldSrcMAC:
		return ev.str(l.field, NormalizeMAC(c.SrcMAC), l)
	case FieldProto:
		return ev.str(l.field, strings.ToLower(c.Proto), l)
	case FieldSrcIP:
		if c.SrcIP.IsValid() {
			ev.note(l.field, c.SrcIP.Unmap().String())
		}
		return matchIP(l.ips, c.SrcIP)
	case FieldDstIP:
		ip := ev.dstIP()
		if ip.IsValid() {
			ev.note(l.field, ip.String())
		}
		return matchIP(l.ips, ip)
	case FieldSrcPort:
		if c.SrcPort != 0 {
			ev.note(l.field, strconv.Itoa(int(c.SrcPort)))
		}
		return matchPort(l.ports, c.SrcPort, c.SrcPort != 0)
	case FieldDstPort:
		if c.DstPort != 0 {
			ev.note(l.field, strconv.Itoa(int(c.DstPort)))
		}
		return matchPort(l.ports, c.DstPort, c.DstPort != 0)
	case FieldDstDomain:
		name := ev.domain()
		if name == "" {
			return false
		}
		ev.note(l.field, name)
		for _, p := range l.domains {
			if p.match(name) {
				return true
			}
		}
		return false
	case FieldDstGeo:
		return ev.geoMatch(l)
	case FieldDstASN:
		_, asn := ev.geo()
		if asn == 0 {
			return false
		}
		ev.note(l.field, strconv.FormatUint(uint64(asn), 10))
		return l.asns[asn]
	}
	if l.host != nil {
		return ev.hostMatch(l)
	}
	return false
}

// dstIP: the destination address, resolving a requested name on demand.
func (ev *evaluator) dstIP() netip.Addr {
	c := ev.c
	if c.DstIP.IsValid() {
		return c.DstIP.Unmap()
	}
	if c.lazy.ipDone {
		return c.lazy.ip
	}
	c.lazy.ipDone = true
	if c.DstHost == "" {
		return netip.Addr{}
	}
	if a, err := netip.ParseAddr(strings.Trim(c.DstHost, "[]")); err == nil {
		c.lazy.ip = a.Unmap().WithZone("")
		return c.lazy.ip
	}
	if c.Resolve != nil {
		if a, err := c.Resolve(ev.ctx, c.DstHost); err == nil && a.IsValid() {
			c.lazy.ip = a.Unmap().WithZone("")
		}
	}
	return c.lazy.ip
}

// domain: the requested name, else the sniffed name, else a DNS record,
// else (once) sniffing.
func (ev *evaluator) domain() string {
	c := ev.c
	if c.DstHost != "" {
		if _, err := netip.ParseAddr(strings.Trim(c.DstHost, "[]")); err != nil {
			return NormalizeDomain(c.DstHost)
		}
	}
	if c.Sniffed != "" {
		return NormalizeDomain(c.Sniffed)
	}
	if !c.lazy.domainDone {
		c.lazy.domainDone = true
		if c.DomainOf != nil {
			if ip := ev.dstIP(); ip.IsValid() {
				c.lazy.domain = NormalizeDomain(c.DomainOf(ip))
			}
		}
	}
	if c.lazy.domain != "" {
		return c.lazy.domain
	}
	if c.Sniff != nil && !c.lazy.sniffDone {
		c.lazy.sniffDone = true
		c.Sniffed = NormalizeDomain(c.Sniff(ev.ctx))
		return c.Sniffed
	}
	return ""
}

func (ev *evaluator) geo() (string, uint) {
	c := ev.c
	if c.lazy.geoDone {
		return c.lazy.country, c.lazy.asn
	}
	c.lazy.geoDone = true
	if c.GeoIP == nil && c.GeoPlace == nil {
		return "", 0
	}
	ip := ev.dstIP()
	if !ip.IsValid() {
		return "", 0
	}
	var country, region, city string
	var asn uint
	if c.GeoPlace != nil {
		country, region, city, asn = c.GeoPlace(ip)
	} else {
		country, asn = c.GeoIP(ip)
	}
	c.lazy.country, c.lazy.asn = strings.ToUpper(strings.TrimSpace(country)), asn
	if c.lazy.country != "" {
		c.lazy.region, c.lazy.city = strings.TrimSpace(region), strings.TrimSpace(city)
	}
	return c.lazy.country, c.lazy.asn
}

// geoMatch: dst_geo against the destination's place — its country, its
// country/region and its country/region/city keys (geoKey).
func (ev *evaluator) geoMatch(l *leaf) bool {
	country, _ := ev.geo()
	if country == "" {
		return false
	}
	c := ev.c
	place := country
	if c.lazy.region != "" {
		place += "/" + c.lazy.region
		if c.lazy.city != "" {
			place += "/" + c.lazy.city
		}
	}
	ev.note(l.field, place)
	if l.strs[country] {
		return true
	}
	if c.lazy.region == "" {
		return false
	}
	reg := geoKey(country, c.lazy.region)
	return l.strs[reg] || c.lazy.city != "" && l.strs[geoKey(country, c.lazy.region, c.lazy.city)]
}

// Engine holds the current program (hot-swapped on every config change).
type Engine struct{ p atomic.Pointer[Program] }

// NewEngine returns an engine with an empty program.
func NewEngine() *Engine {
	e := &Engine{}
	e.p.Store(Compile(nil))
	return e
}

// Load compiles cfg and makes it current.
func (e *Engine) Load(cfg *Config) { e.p.Store(Compile(cfg)) }

// Program is the current program.
func (e *Engine) Program() *Program { return e.p.Load() }

// Evaluate evaluates c on the current program.
func (e *Engine) Evaluate(ctx context.Context, c *Conn, s Start) Decision {
	return e.p.Load().Evaluate(ctx, c, s)
}

// ChainText renders a chain as "name/rule > name/rule": the rule's name,
// else its position ("#2.1"); a default end as "default" ("#2.default"
// for a nested flow's).
func ChainText(chain []Hop) string {
	var b strings.Builder
	for i, h := range chain {
		if i > 0 {
			b.WriteString(" > ")
		}
		n := h.PolicyName
		if n == "" {
			n = h.Policy
		}
		b.WriteString(n)
		b.WriteByte('/')
		switch {
		case h.RuleName != "" && !h.Otherwise:
			b.WriteString(h.RuleName)
		case h.Otherwise && len(h.Path) == 0:
			b.WriteString("default")
		default:
			b.WriteByte('#')
			for j, x := range h.Path {
				if j > 0 {
					b.WriteByte('.')
				}
				b.WriteString(strconv.Itoa(x))
			}
			if h.Otherwise {
				b.WriteString(".default")
			}
		}
	}
	return b.String()
}
