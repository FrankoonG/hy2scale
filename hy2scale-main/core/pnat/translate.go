package pnat

import (
	"math/rand/v2"
	"net/netip"
	"time"
)

// ---------------------------------------------------------------- outbound

// outbound translates one packet from s's side and sends it out of the link
// (p is owned by the call).
func (n *NAT) outbound(s *Session, p []byte) {
	h, ok := parse(p, true)
	if !ok {
		n.drop()
		return
	}
	p = p[:h.tot]
	if !h.dst.IsGlobalUnicast() {
		n.drop() // multicast, broadcast, loopback, unspecified, link-local
		return
	}
	addr := n.link.Addr(h.v6)
	var b batch
	n.mu.Lock()
	n.outboundLocked(s, p, &h, addr, &b)
	n.mu.Unlock()
	if b.need != nil {
		// a new flow: the owner's checks run unlocked, then the packet again
		d := b.need.decide()
		b.need, b.dec = nil, &d
		n.mu.Lock()
		n.outboundLocked(s, p, &h, addr, &b)
		n.mu.Unlock()
	}
	n.startFlows(b.started)
	for _, q := range b.pkts {
		if n.link.Send(q) != nil {
			n.drop()
		}
	}
	runEnds(b.ends)
}

// batch: what a translation sends and the callbacks it runs, after the lock
// is released (owner callbacks never run under it: they may read anything).
type batch struct {
	pkts    [][]byte
	ends    []func()
	started []started // new entries to tell OnFlow about
	need    *pending  // a new flow waits for the owner's checks
	dec     *decision // their outcome (second pass)
}

// pending: the owner's checks of a new flow.
type pending struct {
	allow func() error
	deny  func(netip.Addr) bool
	dst   netip.Addr
}

type decision struct{ allowed, denied bool }

func (p *pending) decide() decision {
	d := decision{allowed: true}
	if p.allow != nil && p.allow() != nil {
		d.allowed = false
	}
	if d.allowed && p.deny != nil && p.deny(p.dst) {
		d.denied = true
	}
	return d
}

type started struct {
	e      *entry
	f      Flow
	onFlow func(Flow) func(up, down int64)
}

// startFlows tells OnFlow about new entries (unlocked); an entry that ended
// meanwhile reports its end at once.
func (n *NAT) startFlows(st []started) {
	for _, x := range st {
		end := x.onFlow(x.f)
		if end == nil {
			continue
		}
		n.mu.Lock()
		if !x.e.dead {
			x.e.end = end
			n.mu.Unlock()
			continue
		}
		up, down := x.e.up, x.e.down
		n.mu.Unlock()
		end(up, down)
	}
}

// ICMP errors this NAT sends its sessions, per family.
type icmpCode struct{ typ, code byte }

var (
	errTimeExceeded = [2]icmpCode{{11, 0}, {3, 0}}
	errTooBig       = [2]icmpCode{{3, 4}, {2, 0}}
	errProhibited   = [2]icmpCode{{3, 13}, {1, 1}}
)

func (n *NAT) outboundLocked(s *Session, p []byte, hp *hdr, addr netip.Addr, b *batch) {
	h := *hp
	f := fam(h.v6)
	o := s.o
	if n.closed || o == nil || o.sess != s {
		return
	}
	if !addr.IsValid() || addr.Is6() != h.v6 {
		n.drop()
		return
	}
	if addr != n.addr[f] {
		b.ends = n.resetLocked(h.v6, addr)
	}
	if h.dst == addr {
		n.drop()
		return
	}
	if h.ttl <= 1 {
		n.replyErrorLocked(o, p, &h, errTimeExceeded[f], 0)
		return
	}
	mtu := n.link.MTU()
	if h.tot > mtu && h.df() {
		n.replyErrorLocked(o, p, &h, errTooBig[f], uint32(mtu))
		return
	}
	var e *entry
	if h.off() > 0 {
		// a later fragment: the entry its first fragment used
		fr, ok := n.frags[fragKey{owner: o, src: h.src, dst: h.dst, proto: h.proto, id: h.id}]
		if !ok || fr.e.dead {
			n.drop()
			return
		}
		e = fr.e
	} else {
		l4 := p[h.ihl:]
		if isICMP(&h) && len(l4) >= 8 && icmpErr(h.v6, l4[0]) {
			n.outboundErrorLocked(o, p, &h, b)
			return
		}
		e = n.outEntryLocked(o, p, &h, b)
		if e == nil {
			return
		}
		if h.mf() {
			n.frags[fragKey{owner: o, src: h.src, dst: h.dst, proto: h.proto, id: h.id}] =
				fragRef{e: e, until: time.Now().Add(fragTimeout).UnixNano()}
		}
	}
	e.last = time.Now().UnixNano()
	e.up += int64(h.tot)
	decTTL(p, h.v6)
	rewrite(p, &h, true, e.m.natAddr, e.m.natPort)
	b.send(p, &h, mtu)
}

func (b *batch) send(p []byte, h *hdr, mtu int) {
	if h.tot <= mtu || h.v6 {
		b.pkts = append(b.pkts, p)
		return
	}
	fragment(p, h, mtu, func(f []byte) { b.pkts = append(b.pkts, f) })
}

// outEntryLocked finds or creates the entry of an outgoing packet (nil:
// dropped).
func (n *NAT) outEntryLocked(o *owner, p []byte, h *hdr, b *batch) *entry {
	l4 := p[h.ihl:h.tot]
	var sp, dp uint16
	switch {
	case h.proto == protoTCP || h.proto == protoUDP:
		var ok bool
		if sp, dp, ok = ports(l4, h.proto); !ok || h.proto == protoTCP && len(l4) < 20 {
			n.drop()
			return nil
		}
	case isICMP(h):
		if len(l4) < 8 || l4[0] != echoRequest(h.v6) {
			n.drop()
			return nil
		}
		sp = be.Uint16(l4[4:])
	default:
		n.drop()
		return nil
	}
	mk := mapKey{proto: h.proto, owner: o, src: h.src, port: sp}
	r := remote{addr: h.dst, port: dp}
	m := n.maps[mk]
	var e *entry
	if m != nil {
		e = m.entries[r]
	}
	if e == nil {
		if e = n.newEntryLocked(o, mk, m, r, p, h, b); e == nil {
			return nil
		}
	}
	if h.proto == protoTCP {
		f := l4[13]
		if f&tcpFIN != 0 {
			e.fin = true
		}
		if f&tcpRST != 0 {
			e.rst = true
		}
		if f&tcpSYN != 0 && f&tcpACK == 0 && (e.fin || e.rst) {
			// a new connection on the same ports
			e.fin, e.rst, e.estab, e.replied = false, false, false, false
		}
	}
	return e
}

func (n *NAT) newEntryLocked(o *owner, mk mapKey, m *mapping, r remote, p []byte, h *hdr, b *batch) *entry {
	l4 := p[h.ihl:h.tot]
	if h.proto == protoTCP && l4[13]&tcpRST != 0 {
		n.drop()
		return nil
	}
	if o.count >= o.opts.MaxEntries {
		n.drop()
		return nil
	}
	if o.opts.Allow != nil || o.opts.Deny != nil {
		if b.dec == nil {
			b.need = &pending{allow: o.opts.Allow, deny: o.opts.Deny, dst: r.addr}
			return nil
		}
		if !b.dec.allowed {
			n.drop()
			return nil
		}
		if b.dec.denied {
			n.replyErrorLocked(o, p, h, errProhibited[fam(h.v6)], 0)
			return nil
		}
	}
	if m == nil {
		nat := n.addr[fam(h.v6)]
		port, ok := n.allocLocked(nat, mk.proto, mk.port)
		if !ok {
			n.drop()
			return nil
		}
		m = &mapping{key: mk, natAddr: nat, natPort: port, entries: map[remote]*entry{}}
		n.maps[mk] = m
		n.byPort[pkey(nat, mk.proto, port)] = m
	}
	e := &entry{m: m, r: r, last: time.Now().UnixNano()}
	m.entries[r] = e
	n.setEntriesLocked(1)
	o.count++
	if o.opts.OnFlow != nil {
		b.started = append(b.started, started{e: e, onFlow: o.opts.OnFlow, f: Flow{Proto: mk.proto,
			Src: netip.AddrPortFrom(mk.src, mk.port), Dst: netip.AddrPortFrom(r.addr, r.port),
			Mapped: netip.AddrPortFrom(m.natAddr, m.natPort)}})
	}
	return e
}

// outboundErrorLocked translates an ICMP error the owner's side sends about
// a packet that reached it through the NAT (it quotes that packet: remote ->
// internal address).
func (n *NAT) outboundErrorLocked(o *owner, p []byte, h *hdr, b *batch) {
	inner := p[h.ihl+8 : h.tot]
	ih, ok := parseQuoted(inner, h.v6)
	if !ok || ih.dst != h.src {
		n.drop()
		return
	}
	il4 := inner[ih.ihl:]
	sp, dp, ok := ports(il4, ih.proto)
	if !ok {
		n.drop()
		return
	}
	rp := sp
	if isICMP(&ih) {
		rp = 0 // a quoted echo reply: dp is its identifier
	}
	m := n.maps[mapKey{proto: ih.proto, owner: o, src: ih.dst, port: dp}]
	if m == nil {
		n.drop()
		return
	}
	if _, ok := m.entries[remote{addr: ih.src, port: rp}]; !ok {
		n.drop()
		return
	}
	decTTL(p, h.v6)
	setAddr(p, h, true, m.natAddr)
	rewriteQuoted(inner, &ih, false, m.natAddr, m.natPort)
	fixICMPChecksum(p, h)
	b.send(p, h, n.link.MTU())
}

// setAddr sets the source (src) or destination address of p (IPv4 header
// checksum updated; the transport checksum is the caller's).
func setAddr(p []byte, h *hdr, src bool, a netip.Addr) {
	aoff, alen := addrOff(h.v6, src)
	nb := addrBytes(a)
	old := append([]byte(nil), p[aoff:aoff+alen]...)
	copy(p[aoff:], nb)
	if !h.v6 {
		be.PutUint16(p[10:], adjust(be.Uint16(p[10:]), old, nb))
	}
}

// replyErrorLocked sends the owner's side an ICMP error about its packet p,
// from the link address (as the router in between).
func (n *NAT) replyErrorLocked(o *owner, p []byte, h *hdr, c icmpCode, rest uint32) {
	if h.off() > 0 || o.sess == nil {
		return
	}
	if l4 := p[h.ihl:h.tot]; isICMP(h) && (len(l4) < 1 || icmpErr(h.v6, l4[0])) {
		return
	}
	if !n.icmpTokenLocked() {
		return
	}
	src := n.addr[fam(h.v6)]
	if !src.IsValid() {
		src = netip.AddrFrom4([4]byte{192, 0, 0, 8}) // the IPv4 dummy address (RFC 7600)
		if h.v6 {
			return
		}
	}
	o.sess.deliver(icmpError(src, c.typ, c.code, rest, p, h, uint16(rand.Uint32())))
}

// parseQuoted reads the IP header quoted in an ICMP error (it may be cut
// after its first 8 transport bytes): the header must be complete, the
// packet a first fragment.
func parseQuoted(b []byte, v6 bool) (h hdr, ok bool) {
	h.v6 = v6
	if !v6 {
		if len(b) < 20 || b[0]>>4 != 4 {
			return h, false
		}
		h.ihl = int(b[0]&0x0f) * 4
		if h.ihl < 20 {
			return h, false
		}
		fl := be.Uint16(b[6:8])
		h.foff, h.more = int(fl&0x1fff)*8, fl&flagMF != 0
		h.proto = b[9]
		h.src = netip.AddrFrom4([4]byte(b[12:16]))
		h.dst = netip.AddrFrom4([4]byte(b[16:20]))
	} else {
		if len(b) < 40 || b[0]>>4 != 6 {
			return h, false
		}
		h.src = netip.AddrFrom16([16]byte(b[8:24]))
		h.dst = netip.AddrFrom16([16]byte(b[24:40]))
		if h.ihl, h.proto, ok = walk6(b, 40, b[6], &h); !ok {
			return h, false
		}
	}
	h.tot = len(b)
	return h, len(b) >= h.ihl+8 && h.off() == 0
}

// rewriteQuoted changes the source (src) or destination address and port of
// a quoted packet; its IPv4 header checksum is recomputed, a transport
// checksum within the quote updated.
func rewriteQuoted(b []byte, h *hdr, src bool, addr netip.Addr, port uint16) {
	poff := 2
	if src {
		poff = 0
	}
	if isICMP(h) {
		poff = 4
	}
	aoff, alen := addrOff(h.v6, src)
	nb := addrBytes(addr)
	old := append([]byte(nil), b[aoff:aoff+alen]...)
	copy(b[aoff:], nb)
	if !h.v6 {
		setIPChecksum(b, h.ihl)
	}
	l4 := b[h.ihl:]
	oldPort := be.Uint16(l4[poff:])
	be.PutUint16(l4[poff:], port)
	co := l4Csum(h.proto)
	if co < 0 || len(l4) < co+2 {
		return
	}
	c := be.Uint16(l4[co:])
	if h.proto == protoUDP && c == 0 && !h.v6 {
		return
	}
	if h.proto != protoICMP {
		c = adjust(c, old, nb)
	}
	c = adjust16(c, oldPort, port)
	if h.proto == protoUDP && c == 0 {
		c = 0xffff
	}
	be.PutUint16(l4[co:], c)
}

// ---------------------------------------------------------------- inbound

// Inbound takes a packet the link received when it belongs to a translated
// flow (true: consumed; the caller must not hand it on). p is only read
// during the call. gso is the segment size of a TCP receive aggregate (0:
// none / unknown).
func (n *NAT) Inbound(p []byte, gso int) bool {
	if !n.active.Load() {
		return false
	}
	h, ok := parse(p, false)
	if !ok {
		return false
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if h.dst != n.addr[fam(h.v6)] || n.closed {
		return false
	}
	var e *entry
	switch {
	case h.off() > 0:
		f, ok := n.frags[fragKey{src: h.src, dst: h.dst, proto: h.proto, id: h.id}]
		if !ok || f.e.dead {
			return false
		}
		e = f.e
	case isICMP(&h):
		l4 := p[h.ihl:h.tot]
		if len(l4) < 8 {
			return false
		}
		if icmpErr(h.v6, l4[0]) {
			return n.inboundErrorLocked(p, &h)
		}
		if l4[0] != echoReply(h.v6) {
			return false
		}
		m := n.byPort[pkey(h.dst, h.proto, be.Uint16(l4[4:]))]
		if m == nil {
			return false
		}
		if e = m.entries[remote{addr: h.src}]; e == nil {
			return false
		}
	case h.proto == protoTCP || h.proto == protoUDP:
		l4 := p[h.ihl:h.tot]
		sp, dp, ok := ports(l4, h.proto)
		if !ok {
			return false
		}
		m := n.byPort[pkey(h.dst, h.proto, dp)]
		if m == nil {
			return false
		}
		if e = m.entries[remote{addr: h.src, port: sp}]; e == nil {
			return false
		}
		if h.proto == protoTCP && len(l4) >= 20 {
			f := l4[13]
			switch {
			case f&tcpRST != 0:
				e.rst = true
			case f&tcpFIN != 0:
				e.fin = true
			}
			if !e.rst && f&tcpACK != 0 {
				e.estab = true
			}
		}
	default:
		return false
	}
	o := e.m.key.owner
	if h.ttl <= 1 {
		return true // expired here
	}
	e.replied = true
	e.last = time.Now().UnixNano()
	e.down += int64(h.tot)
	if o.sess == nil {
		n.drop()
		return true
	}
	if h.mf() && h.off() == 0 {
		n.frags[fragKey{src: h.src, dst: h.dst, proto: h.proto, id: h.id}] =
			fragRef{e: e, until: time.Now().Add(fragTimeout).UnixNano()}
	}
	c := make([]byte, h.tot)
	copy(c, p)
	decTTL(c, h.v6)
	rewrite(c, &h, false, e.m.key.src, e.m.key.port)
	mtu := o.opts.MTU
	switch {
	case h.proto == protoTCP && !h.isFrag() && (gso > 0 || h.tot > mtu):
		thl := tcpHdrLen(c, &h)
		mss := gso
		if mss <= 0 || mss > mtu-h.ihl-thl {
			mss = mtu - h.ihl - thl
		}
		if h.tot-h.ihl-thl <= mss {
			fixTCPChecksum(c, &h)
			o.sess.deliver(c)
			break
		}
		segmentTCP(c, &h, mss, o.sess.deliver)
	case h.tot > mtu:
		if h.df() {
			n.drop()
			break
		}
		fragment(c, &h, mtu, o.sess.deliver)
	default:
		o.sess.deliver(c)
	}
	return true
}

func tcpHdrLen(p []byte, h *hdr) int {
	if t := p[h.ihl:h.tot]; len(t) >= 20 {
		return int(t[12]>>4) * 4
	}
	return 0
}

// inboundErrorLocked translates an ICMP error about a packet the NAT sent
// (it quotes that packet: link address -> remote).
func (n *NAT) inboundErrorLocked(p []byte, h *hdr) bool {
	inner := p[h.ihl+8 : h.tot]
	ih, ok := parseQuoted(inner, h.v6)
	if !ok || ih.src != n.addr[fam(h.v6)] {
		return false
	}
	il4 := inner[ih.ihl:]
	sp, dp, ok := ports(il4, ih.proto)
	if !ok {
		return false
	}
	if isICMP(&ih) {
		if il4[0] != echoRequest(h.v6) {
			return false
		}
		dp = 0
	}
	m := n.byPort[pkey(ih.src, ih.proto, sp)]
	if m == nil {
		return false
	}
	if _, ok := m.entries[remote{addr: ih.dst, port: dp}]; !ok {
		return false
	}
	o := m.key.owner
	if h.ttl <= 1 {
		return true
	}
	if o.sess == nil {
		n.drop()
		return true
	}
	c := make([]byte, h.tot)
	copy(c, p)
	decTTL(c, h.v6)
	setAddr(c, h, false, m.key.src)
	rewriteQuoted(c[h.ihl+8:h.tot], &ih, true, m.key.src, m.key.port)
	fixICMPChecksum(c, h)
	o.sess.deliver(c)
	return true
}
