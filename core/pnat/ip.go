package pnat

import (
	"encoding/binary"
	"net/netip"
)

// IPv4 / IPv6 header helpers. A packet is a byte slice holding exactly one
// IP packet (trailing bytes beyond its length are cut by parse).

const (
	protoICMP  = 1
	protoTCP   = 6
	protoUDP   = 17
	protoICMP6 = 58

	flagDF = 0x4000
	flagMF = 0x2000

	tcpFIN = 0x01
	tcpSYN = 0x02
	tcpRST = 0x04
	tcpPSH = 0x08
	tcpACK = 0x10
	tcpCWR = 0x80
)

var be = binary.BigEndian

// hdr is a parsed IP packet.
type hdr struct {
	v6    bool
	ihl   int // offset of the transport header (IPv6: after the extension headers)
	tot   int
	proto uint8 // transport protocol
	src   netip.Addr
	dst   netip.Addr
	foff  int  // fragment offset in bytes
	more  bool // more fragments follow
	dfb   bool // IPv4 DF
	id    uint32
	ttl   uint8 // TTL / hop limit
}

func (h *hdr) off() int     { return h.foff }
func (h *hdr) mf() bool     { return h.more }
func (h *hdr) df() bool     { return h.v6 || h.dfb } // IPv6 is never fragmented on the way
func (h *hdr) isFrag() bool { return h.more || h.foff > 0 }

// parse reads the IP header of p; ok=false for anything that is not a
// well-formed IPv4 / IPv6 packet (the IPv4 header checksum is checked when
// verify).
func parse(p []byte, verify bool) (h hdr, ok bool) {
	if len(p) < 20 {
		return h, false
	}
	switch p[0] >> 4 {
	case 4:
		h.ihl = int(p[0]&0x0f) * 4
		h.tot = int(be.Uint16(p[2:4]))
		if h.ihl < 20 || h.tot < h.ihl || h.tot > len(p) {
			return h, false
		}
		if verify && fold(sum(p[:h.ihl], 0)) != 0xffff {
			return h, false
		}
		h.id = uint32(be.Uint16(p[4:6]))
		fl := be.Uint16(p[6:8])
		h.foff, h.more, h.dfb = int(fl&0x1fff)*8, fl&flagMF != 0, fl&flagDF != 0
		h.ttl = p[8]
		h.proto = p[9]
		h.src = netip.AddrFrom4([4]byte(p[12:16]))
		h.dst = netip.AddrFrom4([4]byte(p[16:20]))
		return h, true
	case 6:
		if len(p) < 40 {
			return h, false
		}
		h.v6 = true
		h.tot = 40 + int(be.Uint16(p[4:6]))
		if h.tot > len(p) || h.tot == 40 && p[6] == 0 { // (a jumbogram)
			return h, false
		}
		h.ttl = p[7]
		h.src = netip.AddrFrom16([16]byte(p[8:24]))
		h.dst = netip.AddrFrom16([16]byte(p[24:40]))
		var ok bool
		h.ihl, h.proto, ok = walk6(p[:h.tot], 40, p[6], &h)
		return h, ok
	}
	return h, false
}

// walk6 follows IPv6 extension headers from off (next header nh) to the
// transport header; a fragment header fills h's fragment fields (a later
// fragment ends the walk at its data).
func walk6(p []byte, off int, nh uint8, h *hdr) (int, uint8, bool) {
	for range 8 {
		switch nh {
		case 0, 43, 60: // hop-by-hop, routing, destination options
			if off+2 > len(p) {
				return 0, 0, false
			}
			next, l := p[off], (int(p[off+1])+1)*8
			if off+l > len(p) {
				return 0, 0, false
			}
			off, nh = off+l, next
		case 44: // fragment
			if off+8 > len(p) {
				return 0, 0, false
			}
			fo := be.Uint16(p[off+2:])
			h.foff, h.more, h.id = int(fo>>3)*8, fo&1 != 0, be.Uint32(p[off+4:])
			off, nh = off+8, p[off]
			if h.foff > 0 {
				return off, nh, true
			}
		default:
			return off, nh, true
		}
	}
	return 0, 0, false
}

// sum adds b to the one's complement sum s (b of any length).
func sum(b []byte, s uint32) uint32 {
	n := len(b) &^ 1
	for i := 0; i < n; i += 2 {
		s += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)&1 != 0 {
		s += uint32(b[len(b)-1]) << 8
	}
	return s
}

func fold(s uint32) uint16 {
	for s > 0xffff {
		s = s>>16 + s&0xffff
	}
	return uint16(s)
}

// checksum: the Internet checksum of b over the initial sum s.
func checksum(b []byte, s uint32) uint16 { return ^fold(sum(b, s)) }

// adjust updates the checksum c for a change of the bytes old to new (equal
// even lengths; RFC 1624).
func adjust(c uint16, old, new []byte) uint16 {
	s := uint32(^c)
	for i := 0; i+1 < len(old); i += 2 {
		s += uint32(^be.Uint16(old[i:]))
		s += uint32(be.Uint16(new[i:]))
	}
	return ^fold(s)
}

// adjust16 updates the checksum c for one 16-bit field going from old to new.
func adjust16(c, old, new uint16) uint16 {
	s := uint32(^c) + uint32(^old) + uint32(new)
	return ^fold(s)
}

// setIPChecksum recomputes the header checksum of an IPv4 packet.
func setIPChecksum(p []byte, ihl int) {
	be.PutUint16(p[10:], 0)
	be.PutUint16(p[10:], checksum(p[:ihl], 0))
}

// decTTL lowers the TTL (hop limit) of p by one.
func decTTL(p []byte, v6 bool) {
	if v6 {
		p[7]--
		return
	}
	old := be.Uint16(p[8:10])
	p[8]--
	be.PutUint16(p[10:], adjust16(be.Uint16(p[10:]), old, be.Uint16(p[8:10])))
}

// addrOff: where the source (src) or destination address is in an IP header,
// and its length.
func addrOff(v6, src bool) (int, int) {
	switch {
	case v6 && src:
		return 8, 16
	case v6:
		return 24, 16
	case src:
		return 12, 4
	}
	return 16, 4
}

func addrBytes(a netip.Addr) []byte {
	if a.Is4() {
		b := a.As4()
		return b[:]
	}
	b := a.As16()
	return b[:]
}

// pseudo is the transport pseudo-header sum (IPv4 and IPv6).
func pseudo(src, dst []byte, proto uint8, length int) uint32 {
	s := sum(src, 0)
	s = sum(dst, s)
	return s + uint32(proto) + uint32(length)
}

// l4Csum is the offset of the transport checksum within the transport header
// (-1: none).
func l4Csum(proto uint8) int {
	switch proto {
	case protoTCP:
		return 16
	case protoUDP:
		return 6
	case protoICMP, protoICMP6:
		return 2
	}
	return -1
}

// isICMP: the ICMP protocol of the packet's family.
func isICMP(h *hdr) bool {
	return h.proto == protoICMP && !h.v6 || h.proto == protoICMP6 && h.v6
}

// icmpErr: an ICMP type that reports an error about another packet.
func icmpErr(v6 bool, t byte) bool {
	if v6 {
		return t < 128
	}
	return t == 3 || t == 4 || t == 5 || t == 11 || t == 12
}

func echoRequest(v6 bool) byte {
	if v6 {
		return 128
	}
	return 8
}

func echoReply(v6 bool) byte {
	if v6 {
		return 129
	}
	return 0
}

// rewrite changes the source (out) or destination (!out) address of p and the
// matching port (ICMP: the echo identifier) to addr / port, updating the IPv4
// header checksum and, when the transport header is in p (not a later
// fragment), the transport checksum (a zero IPv4 UDP checksum stays zero).
func rewrite(p []byte, h *hdr, out bool, addr netip.Addr, port uint16) {
	aoff, alen := addrOff(h.v6, out)
	nb := addrBytes(addr)
	old := append([]byte(nil), p[aoff:aoff+alen]...)
	copy(p[aoff:], nb)
	if !h.v6 {
		be.PutUint16(p[10:], adjust(be.Uint16(p[10:]), old, nb))
	}
	if h.off() > 0 {
		return
	}
	l4 := p[h.ihl:h.tot]
	co := l4Csum(h.proto)
	poff := 2
	if out {
		poff = 0
	}
	if h.proto == protoICMP || h.proto == protoICMP6 {
		poff = 4 // echo identifier
	}
	if co < 0 || len(l4) < co+2 || len(l4) < poff+2 {
		return
	}
	c := be.Uint16(l4[co:])
	zeroUDP := h.proto == protoUDP && c == 0 && !h.v6
	if h.proto != protoICMP { // ICMPv4 has no pseudo-header
		c = adjust(c, old, nb)
	}
	oldPort := be.Uint16(l4[poff:])
	be.PutUint16(l4[poff:], port)
	c = adjust16(c, oldPort, port)
	if zeroUDP {
		return
	}
	if h.proto == protoUDP && c == 0 {
		c = 0xffff
	}
	be.PutUint16(l4[co:], c)
}

// ports: the source and destination ports of a TCP/UDP header, or for an ICMP
// echo message its identifier (as both).
func ports(l4 []byte, proto uint8) (sp, dp uint16, ok bool) {
	if len(l4) < 8 {
		return 0, 0, false
	}
	switch proto {
	case protoTCP, protoUDP:
		return be.Uint16(l4[0:]), be.Uint16(l4[2:]), true
	case protoICMP, protoICMP6:
		return be.Uint16(l4[4:]), be.Uint16(l4[4:]), true
	}
	return 0, 0, false
}

// fragment splits an IPv4 packet p (no DF) into fragments of at most mtu
// bytes; emit gets each one (a fresh slice).
func fragment(p []byte, h *hdr, mtu int, emit func([]byte)) {
	data := p[h.ihl:h.tot]
	per := (mtu - h.ihl) &^ 7
	if per <= 0 || h.v6 {
		return
	}
	base := h.off()
	for off := 0; off < len(data); off += per {
		n := min(per, len(data)-off)
		f := make([]byte, h.ihl+n)
		copy(f, p[:h.ihl])
		copy(f[h.ihl:], data[off:off+n])
		be.PutUint16(f[2:], uint16(len(f)))
		fl := uint16((base + off) / 8)
		if off+n < len(data) || h.mf() {
			fl |= flagMF
		}
		be.PutUint16(f[6:], fl)
		setIPChecksum(f, h.ihl)
		emit(f)
	}
}

// setLen sets the length field of an IP packet of n bytes.
func setLen(p []byte, v6 bool, n int) {
	if v6 {
		be.PutUint16(p[4:], uint16(n-40))
		return
	}
	be.PutUint16(p[2:], uint16(n))
}

// segmentTCP splits a TCP packet larger than one segment (a receive
// aggregate: GRO) into segments of at most mss payload bytes, each with its
// own length, IPv4 ID, sequence number and checksums; FIN / PSH stay on the
// last segment, CWR on the first. emit gets each one (a fresh slice).
func segmentTCP(p []byte, h *hdr, mss int, emit func([]byte)) {
	l4 := p[h.ihl:h.tot]
	if len(l4) < 20 {
		return
	}
	thl := int(l4[12]>>4) * 4
	if thl < 20 || thl > len(l4) {
		return
	}
	payload := l4[thl:]
	if mss <= 0 {
		mss = len(payload)
	}
	hl := h.ihl + thl
	seq := be.Uint32(l4[4:])
	flags := l4[13]
	sa, sl := addrOff(h.v6, true)
	da, _ := addrOff(h.v6, false)
	for off, i := 0, 0; off < len(payload) || off == 0; i++ {
		n := min(mss, len(payload)-off)
		s := make([]byte, hl+n)
		copy(s, p[:hl])
		copy(s[hl:], payload[off:off+n])
		setLen(s, h.v6, len(s))
		if !h.v6 {
			be.PutUint16(s[4:], uint16(h.id)+uint16(i))
			setIPChecksum(s, h.ihl)
		}
		t := s[h.ihl:]
		be.PutUint32(t[4:], seq+uint32(off))
		f := flags
		if off+n < len(payload) {
			f &^= tcpFIN | tcpPSH
		}
		if off > 0 {
			f &^= tcpCWR
		}
		t[13] = f
		be.PutUint16(t[16:], 0)
		be.PutUint16(t[16:], checksum(t, pseudo(s[sa:sa+sl], s[da:da+sl], protoTCP, len(t))))
		emit(s)
		off += n
		if n == 0 {
			break
		}
	}
}

// fixTCPChecksum recomputes the TCP checksum of a whole (unfragmented) packet.
func fixTCPChecksum(p []byte, h *hdr) {
	t := p[h.ihl:h.tot]
	if len(t) < 20 {
		return
	}
	sa, sl := addrOff(h.v6, true)
	da, _ := addrOff(h.v6, false)
	be.PutUint16(t[16:], 0)
	be.PutUint16(t[16:], checksum(t, pseudo(p[sa:sa+sl], p[da:da+sl], protoTCP, len(t))))
}

// icmpError builds an ICMP (ICMPv6 for an IPv6 orig) error typ/code with the
// 32-bit field rest about orig, sent from src to orig's source: the original
// packet as far as it fits a 576-byte (IPv6: 1280-byte) packet.
func icmpError(src netip.Addr, typ, code byte, rest uint32, orig []byte, oh *hdr, id uint16) []byte {
	quote := orig[:oh.tot]
	hl, limit := 20, 576
	if oh.v6 {
		hl, limit = 40, 1280
	}
	if len(quote) > limit-hl-8 {
		quote = quote[:limit-hl-8]
	}
	p := make([]byte, hl+8+len(quote))
	if oh.v6 {
		p[0] = 0x60
		be.PutUint16(p[4:], uint16(8+len(quote)))
		p[6], p[7] = protoICMP6, 64
		s := src.As16()
		copy(p[8:], s[:])
		copy(p[24:], orig[8:24])
	} else {
		p[0] = 0x45
		be.PutUint16(p[2:], uint16(len(p)))
		be.PutUint16(p[4:], id)
		p[8] = 64
		p[9] = protoICMP
		s := src.As4()
		copy(p[12:], s[:])
		copy(p[16:], orig[12:16])
		setIPChecksum(p, 20)
	}
	m := p[hl:]
	m[0], m[1] = typ, code
	be.PutUint32(m[4:], rest)
	copy(m[8:], quote)
	var ps uint32
	if oh.v6 {
		ps = pseudo(p[8:24], p[24:40], protoICMP6, len(m))
	}
	be.PutUint16(m[2:], checksum(m, ps))
	return p
}

// fixICMPChecksum recomputes the checksum of the ICMP message at p[ihl:tot].
func fixICMPChecksum(p []byte, h *hdr) {
	m := p[h.ihl:h.tot]
	be.PutUint16(m[2:], 0)
	var ps uint32
	if h.v6 {
		ps = pseudo(p[8:24], p[24:40], protoICMP6, len(m))
	}
	be.PutUint16(m[2:], checksum(m, ps))
}
