package capture

import (
	"slices"
	"sort"
	"strings"

	"github.com/FrankoonG/hy2scale/core/policy"
)

// collector gathers, from every condition of a configuration (all sets,
// enabled or not, nested flows included), the literals that cut the value
// space of each field the analysis does not know. Collecting more
// literals than the reachable ones only makes the partition finer, which
// never makes it wrong.
type collector struct {
	ip        map[string][][]rng // src_ip / dst_ip: one entry per leaf
	port      map[string][][]rng // src_port / dst_port: one entry per leaf
	countries map[string]bool
	asns      map[uint]bool
	unmodeled string // a construct the analysis does not know ("" = none)
}

func newCollector() *collector {
	return &collector{ip: map[string][][]rng{}, port: map[string][][]rng{},
		countries: map[string]bool{}, asns: map[uint]bool{}}
}

func (c *collector) config(cfg *policy.Config) {
	if cfg == nil {
		return
	}
	for i := range cfg.Conditions {
		c.rules(cfg.Conditions[i].Rules)
	}
	for i := range cfg.Policies {
		c.rules(cfg.Policies[i].Rules)
	}
}

func (c *collector) rules(rs []policy.Rule) {
	for i := range rs {
		c.cond(rs[i].When)
		if rs[i].Then.Type == policy.TermFlow {
			c.rules(rs[i].Then.Rules)
		}
	}
}

// modeled: the fields this analysis knows how to partition or fix. A
// field the policy package knows but this list does not (added to
// hy2scale after this analysis was written) makes the analysis give up
// (capture everything) when a configuration uses it.
var modeled = map[string]bool{
	policy.FieldSrcKind: true, policy.FieldUser: true, policy.FieldSrcNode: true,
	policy.FieldSrcIP: true, policy.FieldSrcPort: true, policy.FieldInIface: true,
	policy.FieldSrcMAC: true, policy.FieldProto: true, policy.FieldDstIP: true,
	policy.FieldDstPort: true, policy.FieldDstDomain: true, policy.FieldDstGeo: true,
	policy.FieldDstASN: true,
}

func knownField(f string) bool {
	for _, x := range policy.Fields {
		if x == f {
			return true
		}
	}
	return false
}

func (c *collector) cond(x *policy.Condition) {
	if x == nil {
		return
	}
	switch x.Type {
	case policy.CondAll, policy.CondAny:
		for i := range x.Items {
			c.cond(&x.Items[i])
		}
	case policy.CondNot:
		c.cond(x.Item)
	case policy.CondRef:
	case policy.CondMatch:
		c.leaf(x.Field, x.Values)
	default:
		// The vendored evaluator treats an unknown node as false; a later
		// one may not, and its children are not walked here.
		if c.unmodeled == "" {
			c.unmodeled = "condition type " + x.Type
		}
	}
}

func (c *collector) leaf(field string, values []string) {
	switch field {
	case policy.FieldSrcIP, policy.FieldDstIP:
		var rs []rng
		for _, v := range values {
			if r, ok := ipRange(v); ok {
				rs = append(rs, r)
			}
		}
		c.ip[field] = append(c.ip[field], rs)
	case policy.FieldSrcPort, policy.FieldDstPort:
		var rs []rng
		for _, v := range values {
			lo, hi, err := policy.ParsePortValue(v)
			if err != nil || hi == 0 {
				continue
			}
			if lo == 0 {
				lo = 1 // port 0 never matches: it is its own class
			}
			rs = append(rs, rng{famPort, u128{0, uint64(lo)}, u128{0, uint64(hi)}})
		}
		c.port[field] = append(c.port[field], rs)
	case policy.FieldDstGeo:
		for _, v := range values {
			// the match key the compiled leaf holds: CC, CC/region or
			// CC/region/city (names lower-cased)
			if s, err := policy.ParseGeoValue(v); err == nil {
				c.countries[s] = true
			}
		}
	case policy.FieldDstASN:
		for _, v := range values {
			if n, err := policy.ParseASNValue(v); err == nil {
				c.asns[n] = true
			}
		}
	default:
		// A host field (the app that opened a flow) is known only when the
		// flow is there: any destination may match, so nothing can be left
		// out of the capture.
		if !modeled[field] && (knownField(field) || slices.Contains(policy.HostFields(), field)) && c.unmodeled == "" {
			c.unmodeled = "field " + field
		}
		// Fixed fields (src_kind, user, ...), proto (four fixed classes),
		// dst_domain (no name / the known name): no cuts. A field the
		// policy does not know never matches.
	}
}

// lineClass is a class of a line field: the intervals on which every leaf
// of that field gives the same answer.
type lineClass struct {
	fam  int    // family of rep
	rep  u128   // representative: the start of its first interval
	ivs  []ival // its intervals, in increasing order per family
	fams []int  // family of each interval
	zero bool   // no leaf contains it
}

// lineClasses partitions the families fams by the ranges of the leaves:
// cut the line at every range bound, then group the pieces that lie in
// exactly the same leaves (a leaf only asks "is the value in one of my
// ranges"). skip removes pieces from the analysis.
func lineClasses(fams []int, leaves [][]rng, skip func(fam int, v ival) bool) []lineClass {
	words := (len(leaves) + 63) / 64
	type piece struct {
		fam int
		iv  ival
		sig []uint64
	}
	var pieces []piece
	for _, fam := range fams {
		sp := spaces[fam]
		cuts := map[u128]bool{sp.min: true}
		if fam == famV6 {
			cuts[mappedLo] = true
			cuts[mappedHi.inc()] = true
		}
		for _, l := range leaves {
			for _, r := range l {
				if r.fam != fam {
					continue
				}
				cuts[r.lo] = true
				if r.hi != sp.max {
					cuts[r.hi.inc()] = true
				}
			}
		}
		starts := make([]u128, 0, len(cuts))
		for k := range cuts {
			starts = append(starts, k)
		}
		sort.Slice(starts, func(i, j int) bool { return starts[i].cmp(starts[j]) < 0 })
		ivs := make([]ival, len(starts))
		for i, s := range starts {
			hi := sp.max
			if i+1 < len(starts) {
				hi = starts[i+1].dec()
			}
			ivs[i] = ival{s, hi}
		}
		sigs := make([][]uint64, len(ivs))
		for i := range sigs {
			sigs[i] = make([]uint64, words)
		}
		for j, l := range leaves {
			for _, r := range l {
				if r.fam != fam {
					continue
				}
				i := sort.Search(len(ivs), func(i int) bool { return ivs[i].lo.cmp(r.lo) >= 0 })
				for ; i < len(ivs) && ivs[i].lo.cmp(r.hi) <= 0; i++ {
					sigs[i][j/64] |= 1 << (j % 64)
				}
			}
		}
		for i, iv := range ivs {
			if skip != nil && skip(fam, iv) {
				continue
			}
			pieces = append(pieces, piece{fam, iv, sigs[i]})
		}
	}
	var out []lineClass
	byKey := map[string]int{}
	var b strings.Builder
	for _, p := range pieces {
		b.Reset()
		zero := true
		for _, w := range p.sig {
			if w != 0 {
				zero = false
			}
			for k := 0; k < 8; k++ {
				b.WriteByte(byte(w >> (8 * k)))
			}
		}
		key := b.String()
		i, ok := byKey[key]
		if !ok {
			i = len(out)
			byKey[key] = i
			out = append(out, lineClass{fam: p.fam, rep: p.iv.lo, zero: zero})
		}
		out[i].ivs = append(out[i].ivs, p.iv)
		out[i].fams = append(out[i].fams, p.fam)
	}
	return out
}

func isMapped(fam int, v ival) bool {
	return fam == famV6 && v.lo == mappedLo && v.hi == mappedHi
}
