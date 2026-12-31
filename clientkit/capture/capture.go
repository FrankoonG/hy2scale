// Package capture derives, from a policy, which destinations the client
// must see at all. The kernel only decides whether a flow is handed to the
// client; where it goes is always decided by the full policy
// (policy.Program.Evaluate) in user space.
//
// The capture set S holds every destination d for which some value of the
// fields unknown at routing time (port, protocol, process, sniffed name,
// ...) makes the policy end anywhere but the default route:
//
//	S = { d | exists f: Evaluate(d, f) != default }
//
// S may be larger than that (capturing more only costs a detour through
// user space) but never smaller.
//
// Names are not known at routing time, and a flow only carries one when
// its name was resolved through the client's DNS (the DNS record names
// the address) or is sniffed after capture. So Set evaluates as if the
// flow had no name (dst_domain conditions are false, their negations
// true), and Domain decides names when they are known: for a DNS answer
// (name and resolved addresses) it says whether those addresses must be
// captured, as host routes, before the answer is returned. Flows whose
// name the client never sees (DNS over HTTPS in a browser, addresses
// cached before the client started, hard-coded addresses) are outside
// this guarantee; the plan documents how they are reduced.
//
// Fields that are fixed for the client's own traffic (source kind
// "local", no user, no source node, no inbound interface, no source MAC)
// take their real value; every other field the policy reads is unknown.
//
// # Method
//
// The analysis never matches a condition itself: it drives the real
// policy.Program.Evaluate with concrete connections. The value space of
// every unknown field is cut into classes by the literals of the
// configuration (parsed with the policy's own ParseIPValue /
// ParsePortValue / ParseASNValue): two values in one class lie in exactly
// the same leaves, so Evaluate cannot tell them apart and one
// representative per class is exact. Address and port classes group the
// pieces of the line that lie in the same set of leaves, so a list of
// thousands of CIDRs in one leaf gives two classes, not thousands.
//
// The combinations of classes are explored lazily: a connection is
// evaluated with a default class for every field not yet fixed, and
// Decision.Fields tells which fields the evaluation read. Only a field
// that was read is split into its classes (each class explored the same
// way); a result that read none of the free fields holds for all their
// values. Every non-default result is a witness for its destination
// class; one that did not read dst_ip holds for every destination. The
// exploration is exact; a budget bounds it, and when the budget runs out
// every destination not yet decided is captured.
//
// Semantics relied on (the vendored core/policy; New probes the first):
//   - Evaluate is deterministic in the Conn and its hooks, and records in
//     Decision.Fields every unknown field a leaf read, whenever the value
//     is non-empty / non-zero / valid. Default class representatives are
//     chosen to be such values. If the probe fails, every field counts as
//     read (full enumeration within the budget).
//   - An IP leaf answers "does one of my ranges (ParseIPValue, after
//     unmapping) contain the address"; a port leaf the same for
//     ParsePortValue ranges, and port 0 never matches; proto compares the
//     lower-cased value with literals limited to tcp/udp/icmp; dst_geo
//     compares the upper-cased country with ToUpper(TrimSpace(literal));
//     dst_asn compares with ParseASNValue(literal).
//   - With a GeoIP database, the country and ASN of an address are treated
//     as free in Set (any literal, or none, for any address): the database
//     cannot be expanded into ranges here. Domain knows its addresses and
//     uses the real lookup.
package capture

import (
	"context"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/FrankoonG/hy2scale/core/policy"
)

// Cause reasons beyond policy.Reason*.
const (
	// ReasonBudget: the exploration budget ran out; everything undecided
	// was captured.
	ReasonBudget = "budget"
	// ReasonUnmodeled: the configuration uses a construct this analysis
	// does not know (a newer hy2scale); everything is captured.
	ReasonUnmodeled = "unmodeled"
)

// Cause names a rule that made part of S, for the user interface. Every
// captured part has at least one cause; a part several rules would
// capture names the first one found.
type Cause struct {
	Policy string // policy set id ("" = none: Reason says why)
	// Path: rule position, as policy reports it ("2.1", "2.default",
	// "default"); for ReasonUnmodeled, the construct not understood.
	Path string
	Rule string // rule id ("" = a default end)
	// Reason: the decision's reason (policy.ReasonRule, ReasonDefault,
	// ReasonDepth, ReasonExit, ReasonUnusable) or ReasonBudget /
	// ReasonUnmodeled.
	Reason string
	// Full: this rule alone makes S the whole address space (it decides
	// without looking at the destination address).
	Full bool
}

// Set is a capture set.
type Set struct {
	// Prefixes: the destinations to capture, merged, IPv4 then IPv6.
	// IPv4-mapped IPv6 addresses are covered by their IPv4 address (the
	// policy unmaps them; on the wire they are IPv4).
	Prefixes []netip.Prefix
	// Full4, Full6: the whole family is captured.
	Full4, Full6 bool
	// Causes: the rules that contributed.
	Causes []Cause
	// Dynamic: the rule mode's dynamic analysis of the same rules, when
	// this set is another (full, or members only); nil when this set is it.
	Dynamic *Set
}

// Contains reports whether addr (unmapped) is captured.
func (s *Set) Contains(addr netip.Addr) bool {
	addr = addr.Unmap().WithZone("")
	for _, p := range s.Prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// Default budgets.
const (
	DefaultMaxEvaluations       = 1 << 20
	DefaultMaxDomainEvaluations = 1 << 14
)

// Options tune the analysis.
type Options struct {
	// MaxPrefixes caps len(Set.Prefixes) per family: beyond it, prefixes
	// are merged into larger ones (still a superset, Never holes kept;
	// when the holes alone need more, the result exceeds the cap).
	// 0 = no cap.
	MaxPrefixes int
	// Always: prefixes always captured (the overlay network, DNS
	// addresses of the client itself). Always wins over Never.
	Always []netip.Prefix
	// Never: prefixes never captured (the gateways' own addresses are
	// excluded by the bypass binding instead; this is for local subnets
	// the user keeps out). A Never prefix wins over the policy, in Set
	// and in Domain.
	Never []netip.Prefix
	// GeoPlace is the same place lookup the runtime gives policy.Conn
	// (region and city conditions); nil = none.
	GeoPlace func(netip.Addr) (country, region, city string, asn uint)
	// GeoIP is the same lookup the runtime gives policy.Conn (nil = no
	// geo database: dst_geo / dst_asn conditions are false, as they are at
	// runtime). With a database, Set treats geo conditions as unknown.
	GeoIP func(ip netip.Addr) (country string, asn uint)
	// MaxEvaluations bounds the evaluations of one Set call
	// (0 = DefaultMaxEvaluations); MaxDomainEvaluations those of one
	// Domain call (0 = DefaultMaxDomainEvaluations). Running out captures.
	MaxEvaluations       int
	MaxDomainEvaluations int
}

// Unknown fields, in the order the analysis splits them (dst last).
const (
	fSrcIP = iota
	fSrcPort
	fDstPort
	fProto
	fGeo
	fASN
	fDst
	nField
)

var fieldNames = [nField]string{
	fSrcIP: policy.FieldSrcIP, fSrcPort: policy.FieldSrcPort, fDstPort: policy.FieldDstPort,
	fProto: policy.FieldProto, fGeo: policy.FieldDstGeo, fASN: policy.FieldDstASN,
	fDst: policy.FieldDstIP,
}

// val is one class representative.
type val struct {
	a netip.Addr // src_ip, dst_ip
	p uint16     // ports
	s string     // proto, country
	n uint       // asn
}

// Analyzer is a compiled analysis of one policy configuration. It is
// immutable after New; Set and Domain may run concurrently.
type Analyzer struct {
	prog      *policy.Program
	start     policy.Start
	opts      Options
	unmodeled string
	notesOK   bool
	classes   [nField][]val
	def       [nField]int // default class: one whose value Evaluate records
	dst       []lineClass // the classes of fDst
	never     [2][]ival
	always    [2][]ival
}

// New prepares an analysis of cfg for flows that start at start (the
// client's own traffic starts at policy.Direct). cfg is one rule group's
// rules (policy.Config.Group); further groups in it are not looked at.
func New(cfg *policy.Config, start policy.Start, opts Options) (*Analyzer, error) {
	a := &Analyzer{prog: policy.Compile(cfg), start: start, opts: opts, notesOK: notesWork()}
	col := newCollector()
	col.config(cfg)
	a.unmodeled = col.unmodeled

	// src_ip: address classes, plus "no address" when every address lies
	// in some leaf (no address never matches).
	zero := false
	for _, c := range lineClasses([]int{famV4, famV6}, col.ip[policy.FieldSrcIP], isMapped) {
		a.classes[fSrcIP] = append(a.classes[fSrcIP], val{a: uAddr(c.fam, c.rep)})
		zero = zero || c.zero
	}
	if !zero {
		a.classes[fSrcIP] = append(a.classes[fSrcIP], val{})
	}
	// ports: classes over 1-65535, plus 0 unless it equals a class.
	for _, f := range []int{fSrcPort, fDstPort} {
		zero := false
		for _, c := range lineClasses([]int{famPort}, col.port[fieldNames[f]], nil) {
			a.classes[f] = append(a.classes[f], val{p: uint16(c.rep.lo)})
			zero = zero || c.zero
		}
		if !zero {
			a.classes[f] = append(a.classes[f], val{p: 0})
		}
	}
	// proto: the compiled literals are a subset of tcp/udp/icmp; any other
	// value (including none) is a fourth class.
	for _, s := range []string{"tcp", "udp", "icmp", ""} {
		a.classes[fProto] = append(a.classes[fProto], val{s: s})
	}
	// geo: free only with a database.
	a.classes[fGeo] = []val{{s: ""}}
	a.classes[fASN] = []val{{n: 0}}
	if opts.GeoIP != nil || opts.GeoPlace != nil {
		a.classes[fGeo] = geoClasses(col.countries)
		a.classes[fASN] = asnClasses(col.asns)
	}
	// dst_ip
	a.dst = lineClasses([]int{famV4, famV6}, col.ip[policy.FieldDstIP], isMapped)
	for _, c := range a.dst {
		a.classes[fDst] = append(a.classes[fDst], val{a: uAddr(c.fam, c.rep)})
	}
	for f := range a.def {
		a.def[f] = 0 // every list above starts with a recorded value
	}
	for _, p := range opts.Never {
		if r, ok := ipRange(p.String()); ok {
			a.never[r.fam] = append(a.never[r.fam], ival{r.lo, r.hi})
		}
	}
	for _, p := range opts.Always {
		if r, ok := ipRange(p.String()); ok {
			a.always[r.fam] = append(a.always[r.fam], ival{r.lo, r.hi})
		}
	}
	for f := 0; f < 2; f++ {
		a.never[f] = mergeIvals(a.never[f])
		a.always[f] = mergeIvals(a.always[f])
	}
	return a, nil
}

// geoClasses: the places a lookup can give that the literals tell apart.
// A literal is a match key (CC, CC/region, CC/region/city); each is a
// class itself, with, below it, the same country in a region none names
// and the same region in a city none names; and first (the default), a
// country that is none of them. If all 676 codes are named, "" (no
// country) is that one; it is not recorded, so a literal is the default.
// A class is "CC/region/city" with missing parts empty.
func geoClasses(lits map[string]bool) []val {
	const elsewhere = "\x00elsewhere" // a name no database has
	countries := map[string]bool{}
	seen := map[string]bool{}
	var ls []string
	add := func(cc, region, city string) {
		k := cc + "/" + region + "/" + city
		if !seen[k] {
			seen[k] = true
			ls = append(ls, k)
		}
	}
	for lit := range lits {
		p := strings.SplitN(lit, "/", 3)
		countries[p[0]] = true
		switch len(p) {
		case 1:
			add(p[0], "", "")
		case 2:
			add(p[0], p[1], "")
			add(p[0], elsewhere, "")
		default:
			add(p[0], p[1], p[2])
			add(p[0], p[1], elsewhere)
			add(p[0], elsewhere, "")
		}
	}
	sort.Strings(ls)
	var other string
	for x := 'A'; x <= 'Z' && other == ""; x++ {
		for y := 'A'; y <= 'Z'; y++ {
			if s := string([]rune{x, y}); !countries[s] {
				other = s
				break
			}
		}
	}
	out := []val{}
	if other != "" {
		out = append(out, val{s: other + "//"})
	}
	for _, s := range ls {
		out = append(out, val{s: s})
	}
	if other == "" {
		out = append(out, val{s: "//"})
	}
	return out
}

// splitPlace: a geo class's country, region and city.
func splitPlace(s string) (country, region, city string) {
	p := strings.SplitN(s, "/", 3)
	for len(p) < 3 {
		p = append(p, "")
	}
	return p[0], p[1], p[2]
}

func asnClasses(lits map[uint]bool) []val {
	var ls []uint
	for n := range lits {
		ls = append(ls, n)
	}
	sort.Slice(ls, func(i, j int) bool { return ls[i] < ls[j] })
	other := uint(1)
	for lits[other] {
		other++
	}
	out := []val{{n: other}}
	for _, n := range ls {
		out = append(out, val{n: n})
	}
	return out
}

var (
	probeOnce sync.Once
	probeOK   bool
)

// notesWork checks that Evaluate records every unknown field it reads in
// Decision.Fields (the lazy exploration depends on it).
func notesWork() bool {
	probeOnce.Do(func() {
		leaf := func(f, v string) policy.Condition {
			return policy.Condition{Type: policy.CondMatch, Field: f, Values: []string{v}}
		}
		when := &policy.Condition{Type: policy.CondAny, Items: []policy.Condition{
			leaf(policy.FieldSrcIP, "198.51.100.0/24"), leaf(policy.FieldSrcPort, "2"),
			leaf(policy.FieldDstPort, "2"), leaf(policy.FieldProto, "udp"),
			leaf(policy.FieldDstGeo, "AA"), leaf(policy.FieldDstASN, "2"),
			leaf(policy.FieldDstIP, "198.51.100.0/24"),
		}}
		cfg := &policy.Config{Direct: "p", Policies: []policy.PolicySet{{ID: "p", Rules: []policy.Rule{
			{ID: "r", Enabled: true, When: when, Then: policy.Terminal{Type: policy.TermDeny}}}}}}
		c := &policy.Conn{SrcKind: policy.KindLocal, SrcIP: netip.MustParseAddr("192.0.2.1"), SrcPort: 1,
			DstIP: netip.MustParseAddr("192.0.2.2"), DstPort: 1, Proto: "tcp",
			GeoIP: func(netip.Addr) (string, uint) { return "ZZ", 1 }}
		d := policy.Compile(cfg).Evaluate(context.Background(), c, policy.Direct)
		ok := d.Terminal.Type == policy.TermDefault
		for _, f := range fieldNames {
			if _, seen := d.Fields[f]; !seen {
				ok = false
			}
		}
		probeOK = ok
	})
	return probeOK
}

// outcome of one evaluation.
type outcome struct {
	nonDefault bool
	reads      uint // bit f: fieldNames[f] was read
	d          policy.Decision
}

type explorer struct {
	a      *Analyzer
	budget int
	evals  int
	over   bool

	// Set
	capd   []bool
	nCap   int
	causes []Cause
	byKey  map[string]int

	// Domain
	domain bool
	addr   netip.Addr
	name   string
	found  bool
}

func (x *explorer) done() bool {
	if x.over {
		return true
	}
	if x.domain {
		return x.found
	}
	return x.nCap == len(x.capd)
}

func (x *explorer) run(v [nField]int) outcome {
	a := x.a
	cl := &a.classes
	c := &policy.Conn{
		SrcKind: policy.KindLocal,
		SrcIP:   cl[fSrcIP][v[fSrcIP]].a,
		SrcPort: cl[fSrcPort][v[fSrcPort]].p,
		DstPort: cl[fDstPort][v[fDstPort]].p,
		Proto:   cl[fProto][v[fProto]].s,
	}
	if x.domain {
		name := x.name
		c.DstIP = x.addr
		c.DomainOf = func(netip.Addr) string { return name }
		c.GeoIP = a.opts.GeoIP
		c.GeoPlace = a.opts.GeoPlace
	} else {
		c.DstIP = cl[fDst][v[fDst]].a
		if a.opts.GeoIP != nil || a.opts.GeoPlace != nil {
			country, region, city := splitPlace(cl[fGeo][v[fGeo]].s)
			asn := cl[fASN][v[fASN]].n
			c.GeoIP = func(netip.Addr) (string, uint) { return country, asn }
			c.GeoPlace = func(netip.Addr) (string, string, string, uint) { return country, region, city, asn }
		}
	}
	d := a.prog.Evaluate(context.Background(), c, a.start)
	o := outcome{nonDefault: d.Terminal.Type != policy.TermDefault, d: d}
	for f, name := range fieldNames {
		if _, ok := d.Fields[name]; ok || !a.notesOK {
			o.reads |= 1 << f
		}
	}
	return o
}

// explore covers every completion of the fixed fields of as (-1 = free).
// pre: the outcome of as with its free fields at their defaults, when
// already known.
func (x *explorer) explore(as [nField]int, pre *outcome) {
	if x.done() || (!x.domain && as[fDst] >= 0 && x.capd[as[fDst]]) {
		return
	}
	v := as
	var fixed uint
	for f := range v {
		if v[f] < 0 {
			v[f] = x.a.def[f]
		} else {
			fixed |= 1 << f
		}
	}
	var o outcome
	if pre != nil {
		o = *pre
	} else {
		if x.evals >= x.budget {
			x.over = true
			return
		}
		x.evals++
		o = x.run(v)
	}
	if o.nonDefault {
		x.witness(fixed, v, &o)
		if x.done() {
			return
		}
	}
	free := o.reads &^ fixed
	if free == 0 {
		return // no free field was read: o holds for all their values
	}
	// Split one read field: the one with the fewest classes, dst last (a
	// split that leaves dst_ip unread then decides every destination).
	split := -1
	for f := 0; f < nField; f++ {
		if free&(1<<f) == 0 || f == fDst {
			continue
		}
		if split < 0 || len(x.a.classes[f]) < len(x.a.classes[split]) {
			split = f
		}
	}
	if split < 0 {
		split = fDst
	}
	for c := range x.a.classes[split] {
		next := as
		next[split] = c
		if c == v[split] {
			x.explore(next, &o) // same connection as o
		} else {
			x.explore(next, nil)
		}
		if x.done() {
			return
		}
	}
}

func (x *explorer) witness(fixed uint, v [nField]int, o *outcome) {
	if x.domain {
		x.found = true
		return
	}
	all := fixed&(1<<fDst) == 0 && o.reads&(1<<fDst) == 0
	if all {
		for i := range x.capd {
			x.mark(i)
		}
	} else {
		x.mark(v[fDst])
	}
	x.cause(causeOf(o.d), all)
}

func (x *explorer) mark(i int) {
	if !x.capd[i] {
		x.capd[i] = true
		x.nCap++
	}
}

func (x *explorer) cause(c Cause, full bool) {
	key := c.Policy + "\x00" + c.Path + "\x00" + c.Rule + "\x00" + c.Reason
	if i, ok := x.byKey[key]; ok {
		x.causes[i].Full = x.causes[i].Full || full
		return
	}
	c.Full = full
	x.byKey[key] = len(x.causes)
	x.causes = append(x.causes, c)
}

// causeOf names the hop that decided d.
func causeOf(d policy.Decision) Cause {
	if len(d.Chain) == 0 {
		return Cause{Policy: d.Policy, Reason: d.Reason}
	}
	h := d.Chain[len(d.Chain)-1]
	parts := make([]string, 0, len(h.Path)+1)
	for _, p := range h.Path {
		parts = append(parts, strconv.Itoa(p))
	}
	if h.Otherwise {
		parts = append(parts, "default")
	}
	return Cause{Policy: h.Policy, Path: strings.Join(parts, "."), Rule: h.Rule, Reason: d.Reason}
}

func free() [nField]int {
	var as [nField]int
	for f := range as {
		as[f] = -1
	}
	return as
}

// Set computes the capture set for flows without a name (see the package
// comment); names are captured through Domain at DNS time.
func (a *Analyzer) Set() (*Set, error) {
	x := &explorer{a: a, budget: a.opts.MaxEvaluations, capd: make([]bool, len(a.dst)), byKey: map[string]int{}}
	if x.budget <= 0 {
		x.budget = DefaultMaxEvaluations
	}
	if a.unmodeled != "" {
		for i := range x.capd {
			x.mark(i)
		}
		x.cause(Cause{Reason: ReasonUnmodeled, Path: a.unmodeled}, true)
	} else {
		x.explore(free(), nil)
		if x.over {
			for i := range x.capd {
				x.mark(i)
			}
			x.cause(Cause{Reason: ReasonBudget}, false)
		}
	}

	var pol [2][]ival
	for i, c := range a.dst {
		if !x.capd[i] {
			continue
		}
		for j, iv := range c.ivs {
			pol[c.fams[j]] = append(pol[c.fams[j]], iv)
		}
	}
	s := &Set{Causes: x.causes}
	for fam := 0; fam < 2; fam++ {
		p := mergeIvals(pol[fam])
		if fam == famV6 && containsU(p, mappedLo.dec()) && containsU(p, mappedHi.inc()) {
			// the mapped block is never routed as IPv6; fill it when both
			// neighbours are captured so the prefixes stay few
			p = mergeIvals(append(p, ival{mappedLo, mappedHi}))
		}
		final := mergeIvals(append(subIvals(p, a.never[fam]), a.always[fam]...))
		ps := prefixes(fam, final)
		if a.opts.MaxPrefixes > 0 && len(ps) > a.opts.MaxPrefixes {
			ps, final = a.cap(fam, ps)
		}
		s.Prefixes = append(s.Prefixes, ps...)
		if whole(fam, final) {
			if fam == famV4 {
				s.Full4 = true
			} else {
				s.Full6 = true
			}
		}
	}
	return s, nil
}

// cap merges ps (one family) until at most MaxPrefixes remain; see
// capPrefixes.
func (a *Analyzer) cap(fam int, ps []netip.Prefix) ([]netip.Prefix, []ival) {
	return capPrefixes(fam, ps, a.opts.MaxPrefixes, subIvals(a.never[fam], a.always[fam]))
}

func containsU(ivs []ival, v u128) bool {
	i := sort.Search(len(ivs), func(i int) bool { return ivs[i].hi.cmp(v) >= 0 })
	return i < len(ivs) && ivs[i].lo.cmp(v) <= 0
}

// Domain reports whether a DNS answer for name with addrs must be captured
// (as host routes) because, with the name known, the policy may end
// anywhere but the default route for some of the addresses (as the
// policy sees the name through Conn.DomainOf). Addresses in Options.Never
// are left out (never captured); the caller must not route them either.
func (a *Analyzer) Domain(name string, addrs []netip.Addr) bool {
	if a.unmodeled != "" {
		return true
	}
	budget := a.opts.MaxDomainEvaluations
	if budget <= 0 {
		budget = DefaultMaxDomainEvaluations
	}
	evals := 0
	for _, addr := range addrs {
		addr = addr.Unmap().WithZone("")
		if !addr.IsValid() {
			continue
		}
		fam, u := addrU(addr)
		if containsU(a.never[fam], u) && !containsU(a.always[fam], u) {
			continue
		}
		x := &explorer{a: a, budget: budget - evals, domain: true, addr: addr, name: name}
		as := free()
		as[fGeo], as[fASN], as[fDst] = 0, 0, 0 // known: the real lookup, the address
		x.explore(as, nil)
		evals += x.evals
		if x.found || x.over {
			return true
		}
	}
	return false
}
