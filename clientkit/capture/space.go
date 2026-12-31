package capture

import (
	"encoding/binary"
	"math/bits"
	"net/netip"
	"sort"

	"github.com/FrankoonG/hy2scale/core/policy"
)

// u128 is an unsigned 128-bit integer: an address (IPv4 in the low 32
// bits) or a port.
type u128 struct{ hi, lo uint64 }

func (a u128) cmp(b u128) int {
	switch {
	case a.hi < b.hi:
		return -1
	case a.hi > b.hi:
		return 1
	case a.lo < b.lo:
		return -1
	case a.lo > b.lo:
		return 1
	}
	return 0
}

func (a u128) add(b u128) (u128, bool) {
	lo, c := bits.Add64(a.lo, b.lo, 0)
	hi, c := bits.Add64(a.hi, b.hi, c)
	return u128{hi, lo}, c != 0
}

func (a u128) sub(b u128) u128 {
	lo, br := bits.Sub64(a.lo, b.lo, 0)
	hi, _ := bits.Sub64(a.hi, b.hi, br)
	return u128{hi, lo}
}

func (a u128) inc() u128 { r, _ := a.add(u128{0, 1}); return r }
func (a u128) dec() u128 { return a.sub(u128{0, 1}) }

// tz: trailing zero bits (128 for zero).
func (a u128) tz() int {
	if a.lo != 0 {
		return bits.TrailingZeros64(a.lo)
	}
	if a.hi != 0 {
		return 64 + bits.TrailingZeros64(a.hi)
	}
	return 128
}

// pow2 is 1<<k, k < 128.
func pow2(k int) u128 {
	if k >= 64 {
		return u128{1 << (k - 64), 0}
	}
	return u128{0, 1 << k}
}

// Families of the line spaces the analysis cuts into intervals.
const (
	famV4 = iota
	famV6
	famPort
	nFam
)

type space struct {
	min, max u128
	bits     int // address width (prefix arithmetic); 0 = not an address
}

var spaces = [nFam]space{
	famV4:   {u128{}, u128{0, 1<<32 - 1}, 32},
	famV6:   {u128{}, u128{^uint64(0), ^uint64(0)}, 128},
	famPort: {u128{0, 1}, u128{0, 65535}, 0}, // port 0 never matches (own class)
}

// The IPv4-mapped IPv6 block (RFC 4291, section 2.5.5): the policy unmaps such
// addresses before matching, so as IPv6 destinations they are never
// evaluated; the IPv4 part of the analysis covers them (see Set.Contains).
var (
	mappedLo = u128{0, 0xffff_0000_0000}
	mappedHi = u128{0, 0xffff_ffff_ffff}
)

func addrU(a netip.Addr) (int, u128) {
	a = a.Unmap()
	if a.Is4() {
		b := a.As4()
		return famV4, u128{0, uint64(binary.BigEndian.Uint32(b[:]))}
	}
	b := a.As16()
	return famV6, u128{binary.BigEndian.Uint64(b[:8]), binary.BigEndian.Uint64(b[8:])}
}

// rawU is addrU without unmapping: the address's own family.
func rawU(a netip.Addr) (int, u128) {
	if a.Is4() {
		b := a.As4()
		return famV4, u128{0, uint64(binary.BigEndian.Uint32(b[:]))}
	}
	b := a.As16()
	return famV6, u128{binary.BigEndian.Uint64(b[:8]), binary.BigEndian.Uint64(b[8:])}
}

func uAddr(fam int, v u128) netip.Addr {
	if fam == famV4 {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(v.lo))
		return netip.AddrFrom4(b)
	}
	var b [16]byte
	binary.BigEndian.PutUint64(b[:8], v.hi)
	binary.BigEndian.PutUint64(b[8:], v.lo)
	return netip.AddrFrom16(b)
}

// rng is an inclusive range of one family.
type rng struct {
	fam    int
	lo, hi u128
}

// ival is an inclusive interval (family implied by its list).
type ival struct{ lo, hi u128 }

// ipRange parses an IP leaf value with the policy's own parser.
func ipRange(v string) (rng, bool) {
	lo, hi, err := policy.ParseIPValue(v)
	if err != nil {
		return rng{}, false
	}
	// The policy compares a range in the family ParseIPValue returns it
	// in: an IPv6 CIDR may end inside the IPv4-mapped block (::/80) and
	// still match native IPv6 destinations, so the endpoints must not be
	// unmapped here (only flow addresses are). The partition cuts the
	// mapped block out of IPv6 space.
	f1, l := rawU(lo)
	f2, h := rawU(hi)
	if f1 != f2 || l.cmp(h) > 0 {
		return rng{}, false
	}
	return rng{f1, l, h}, true
}

// mergeIvals sorts and merges overlapping or adjacent intervals.
func mergeIvals(in []ival) []ival {
	if len(in) == 0 {
		return nil
	}
	s := append([]ival(nil), in...)
	sort.Slice(s, func(i, j int) bool { return s[i].lo.cmp(s[j].lo) < 0 })
	out := []ival{s[0]}
	for _, v := range s[1:] {
		last := &out[len(out)-1]
		if n, ovf := last.hi.add(u128{0, 1}); ovf || v.lo.cmp(n) <= 0 {
			if v.hi.cmp(last.hi) > 0 {
				last.hi = v.hi
			}
			continue
		}
		out = append(out, v)
	}
	return out
}

// subIvals is a minus b (both merged).
func subIvals(a, b []ival) []ival {
	var out []ival
	for _, x := range a {
		cur := x
		alive := true
		for _, y := range b {
			if !alive {
				break
			}
			if y.hi.cmp(cur.lo) < 0 || y.lo.cmp(cur.hi) > 0 {
				continue
			}
			if y.lo.cmp(cur.lo) > 0 {
				out = append(out, ival{cur.lo, y.lo.dec()})
			}
			if y.hi.cmp(cur.hi) >= 0 {
				alive = false
				break
			}
			cur.lo = y.hi.inc()
		}
		if alive {
			out = append(out, cur)
		}
	}
	return out
}

// prefixes decomposes merged intervals of an address family into the
// fewest prefixes.
func prefixes(fam int, ivs []ival) []netip.Prefix {
	sp := spaces[fam]
	var out []netip.Prefix
	for _, v := range ivs {
		lo := v.lo
		for {
			k := lo.tz()
			if k > sp.bits {
				k = sp.bits
			}
			for k > 0 {
				// end of the 2^k block at lo
				end := lo.add1(pow2k(k)).dec()
				if end.cmp(v.hi) <= 0 {
					break
				}
				k--
			}
			out = append(out, netip.PrefixFrom(uAddr(fam, lo), sp.bits-k))
			end := lo.add1(pow2k(k)).dec()
			if end.cmp(v.hi) >= 0 {
				break
			}
			lo = end.inc()
		}
	}
	return out
}

// pow2k is 1<<k for k <= 128 (128 = the whole IPv6 space; its value is
// represented as 0 and add1 handles the wrap).
func pow2k(k int) u128 {
	if k == 128 {
		return u128{}
	}
	return pow2(k)
}

// add1 adds a block size where 0 stands for 2^128.
func (a u128) add1(n u128) u128 {
	r, _ := a.add(n)
	return r
}

// prefixIvals turns merged prefixes of fam into intervals.
func prefixIval(fam int, p netip.Prefix) ival {
	_, lo := addrU(p.Addr())
	k := spaces[fam].bits - p.Bits()
	return ival{lo, lo.add1(pow2k(k)).dec()}
}

func whole(fam int, ivs []ival) bool {
	sp := spaces[fam]
	return len(ivs) == 1 && ivs[0].lo == sp.min && ivs[0].hi == sp.max
}
