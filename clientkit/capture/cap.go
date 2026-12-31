package capture

import (
	"container/heap"
	"net/netip"
	"sort"
)

// capPrefixes merges the sorted, disjoint prefixes ps of fam until at most
// max remain: it repeatedly replaces two neighbours by the smallest prefix
// holding both (absorbing whatever else it holds), choosing the merge that
// adds the fewest addresses, and never a merge whose prefix touches a
// hole. The result is a superset of ps that avoids the holes; when no
// allowed merge is left it may exceed max.
func capPrefixes(fam int, ps []netip.Prefix, max int, holes []ival) ([]netip.Prefix, []ival) {
	type node struct {
		iv         ival
		bits       int
		prev, next int
		gen        int
		dead       bool
	}
	bitsN := spaces[fam].bits
	nodes := make([]node, len(ps))
	for i, p := range ps {
		nodes[i] = node{iv: prefixIval(fam, p), bits: p.Bits(), prev: i - 1, next: i + 1}
	}
	if len(nodes) > 0 {
		nodes[len(nodes)-1].next = -1
	}
	size := func(iv ival) u128 { return iv.hi.sub(iv.lo).inc() } // 0 = 2^128
	// supernet: the smallest prefix holding both intervals.
	supernet := func(a, b ival) (ival, int) {
		l := bitsN
		for l > 0 {
			k := bitsN - l
			lo := a.lo
			if k > 0 {
				lo = maskLow(lo, k)
			}
			hi := lo.add1(pow2k(k)).dec()
			if lo.cmp(a.lo) <= 0 && hi.cmp(b.hi) >= 0 {
				return ival{lo, hi}, l
			}
			l--
		}
		return ival{spaces[fam].min, spaces[fam].max}, 0
	}
	touchesHole := func(iv ival) bool {
		i := sort.Search(len(holes), func(i int) bool { return holes[i].hi.cmp(iv.lo) >= 0 })
		return i < len(holes) && holes[i].lo.cmp(iv.hi) <= 0
	}
	h := &candHeap{}
	push := func(i int) {
		j := nodes[i].next
		if i < 0 || j < 0 {
			return
		}
		s, l := supernet(nodes[i].iv, nodes[j].iv)
		if touchesHole(s) {
			return
		}
		// extra = |s| - covered; covered is computed when merging, the
		// estimate |s| - |i| - |j| orders candidates (absorbed nodes only
		// lower the real extra)
		extra := size(s).sub(size(nodes[i].iv)).sub(size(nodes[j].iv))
		heap.Push(h, cand{extra: extra, bits: l, a: i, b: j, ga: nodes[i].gen, gb: nodes[j].gen, iv: s})
	}
	for i := 0; i+1 < len(nodes); i++ {
		push(i)
	}
	count := len(nodes)
	for count > max && h.Len() > 0 {
		c := heap.Pop(h).(cand)
		if nodes[c.a].dead || nodes[c.b].dead || nodes[c.a].gen != c.ga || nodes[c.b].gen != c.gb {
			continue
		}
		// a becomes the supernet; b and every other node inside it die
		n := &nodes[c.a]
		n.iv, n.bits = c.iv, c.bits
		n.gen++
		for p := n.prev; p >= 0 && nodes[p].iv.lo.cmp(c.iv.lo) >= 0; p = nodes[p].prev {
			nodes[p].dead = true
			n.prev = nodes[p].prev
			count--
		}
		for q := n.next; q >= 0 && nodes[q].iv.hi.cmp(c.iv.hi) <= 0; q = nodes[q].next {
			nodes[q].dead = true
			n.next = nodes[q].next
			count--
		}
		if n.prev >= 0 {
			nodes[n.prev].next = c.a
		}
		if n.next >= 0 {
			nodes[n.next].prev = c.a
		}
		if n.prev >= 0 {
			push(n.prev)
		}
		push(c.a)
	}
	var ivs []ival
	for i := range nodes {
		if !nodes[i].dead {
			ivs = append(ivs, nodes[i].iv)
		}
	}
	ivs = mergeIvals(ivs)
	return prefixes(fam, ivs), ivs
}

// maskLow clears the k low bits of v.
func maskLow(v u128, k int) u128 {
	switch {
	case k >= 128:
		return u128{}
	case k >= 64:
		return u128{v.hi &^ (1<<(k-64) - 1), 0}
	default:
		return u128{v.hi, v.lo &^ (1<<k - 1)}
	}
}

type cand struct {
	extra  u128
	bits   int
	a, b   int
	ga, gb int
	iv     ival
}

type candHeap []cand

func (h candHeap) Len() int { return len(h) }
func (h candHeap) Less(i, j int) bool {
	if c := h[i].extra.cmp(h[j].extra); c != 0 {
		return c < 0
	}
	return h[i].a < h[j].a
}
func (h candHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *candHeap) Push(x any)   { *h = append(*h, x.(cand)) }
func (h *candHeap) Pop() any {
	old := *h
	x := old[len(old)-1]
	*h = old[:len(old)-1]
	return x
}
