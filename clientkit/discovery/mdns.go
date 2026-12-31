package discovery

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"strconv"
	"strings"
)

// Resource record types with a name or an address in their data.
const (
	typeA     = 1
	typeNS    = 2
	typeCNAME = 5
	typePTR   = 12
	typeAAAA  = 28
	typeSRV   = 33
	typeOPT   = 41
	typeNSEC  = 47
)

// droppedTypes are left out: OPT carries hardware addresses (the sleep proxy
// owner option), SVCB and HTTPS address hints; the others have names in
// their data and no use in mDNS.
var droppedTypes = map[uint16]bool{typeOPT: true, 64: true, 65: true,
	3: true, 4: true, 6: true, 7: true, 8: true, 9: true, 14: true, 15: true, 17: true, 18: true, 21: true, 24: true, 26: true, 30: true, 36: true, 39: true}

var errMessage = errors.New("discovery: malformed DNS message")

// name is a domain name's labels, without the root.
type name []string

func (n name) key() string { return strings.ToLower(strings.Join(n, "\x00")) }

type question struct {
	name        name
	kind, class uint16
}

type record struct {
	name        name
	kind, class uint16
	ttl         uint32
	// data without the name in it: before (SRV's numbers), after (NSEC's
	// types); the whole data for a type without a name
	before, after []byte
	target        name
	hasTarget     bool
}

type message struct {
	id, flags uint16
	questions []question
	sections  [3][]record // answers, authorities, additionals
}

type reader struct {
	msg []byte
	off int
}

func (r *reader) take(n int) ([]byte, error) {
	if n < 0 || r.off+n > len(r.msg) {
		return nil, errMessage
	}
	b := r.msg[r.off : r.off+n]
	r.off += n
	return b, nil
}

func (r *reader) u16() (uint16, error) {
	b, err := r.take(2)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint16(b), nil
}

// name reads a name, compressed or not. A pointer must point before the
// name it is in, so that it ends.
func (r *reader) name() (name, error) {
	var out name
	off, end, size, limit := r.off, -1, 0, r.off
	for {
		if off >= len(r.msg) {
			return nil, errMessage
		}
		c := int(r.msg[off])
		off++
		switch c & 0xc0 {
		case 0:
			if c == 0 {
				if end < 0 {
					end = off
				}
				r.off = end
				return out, nil
			}
			if size += c + 1; size > 254 || off+c > len(r.msg) {
				return nil, errMessage
			}
			out = append(out, string(r.msg[off:off+c]))
			off += c
		case 0xc0:
			if off >= len(r.msg) {
				return nil, errMessage
			}
			to := (c&0x3f)<<8 | int(r.msg[off])
			if end < 0 {
				end = off + 1
			}
			if to >= limit {
				return nil, errMessage
			}
			off, limit = to, to
		default:
			return nil, errMessage
		}
	}
}

func parseMessage(msg []byte) (*message, error) {
	r := &reader{msg: msg}
	head, err := r.take(12)
	if err != nil {
		return nil, err
	}
	m := &message{id: binary.BigEndian.Uint16(head), flags: binary.BigEndian.Uint16(head[2:])}
	for range binary.BigEndian.Uint16(head[4:]) {
		var q question
		if q.name, err = r.name(); err != nil {
			return nil, err
		}
		if q.kind, err = r.u16(); err != nil {
			return nil, err
		}
		if q.class, err = r.u16(); err != nil {
			return nil, err
		}
		m.questions = append(m.questions, q)
	}
	for s := range m.sections {
		for range binary.BigEndian.Uint16(head[6+2*s:]) {
			rec, err := r.record()
			if err != nil {
				return nil, err
			}
			m.sections[s] = append(m.sections[s], rec)
		}
	}
	if r.off != len(msg) {
		return nil, errMessage
	}
	return m, nil
}

func (r *reader) record() (rec record, err error) {
	if rec.name, err = r.name(); err != nil {
		return rec, err
	}
	fixed, err := r.take(10)
	if err != nil {
		return rec, err
	}
	rec.kind, rec.class = binary.BigEndian.Uint16(fixed), binary.BigEndian.Uint16(fixed[2:])
	rec.ttl = binary.BigEndian.Uint32(fixed[4:])
	end := r.off + int(binary.BigEndian.Uint16(fixed[8:]))
	if end > len(r.msg) {
		return rec, errMessage
	}
	switch rec.kind {
	case typeNS, typeCNAME, typePTR, typeSRV, typeNSEC:
		if rec.kind == typeSRV {
			if rec.before, err = r.take(6); err != nil {
				return rec, err
			}
		}
		if rec.target, err = r.name(); err != nil {
			return rec, err
		}
		rec.hasTarget = true
		if r.off > end || rec.kind != typeNSEC && r.off != end {
			return rec, errMessage
		}
	}
	rec.after, err = r.take(end - r.off)
	return rec, err
}

// writer packs a message, compressing the names.
type writer struct {
	b  []byte
	at map[string]int
}

func (w *writer) u16(v uint16) { w.b = binary.BigEndian.AppendUint16(w.b, v) }

func (w *writer) name(n name) {
	for i := range n {
		k := n[i:].key()
		if off, ok := w.at[k]; ok {
			w.u16(0xc000 | uint16(off))
			return
		}
		if len(w.b) < 0x4000 {
			w.at[k] = len(w.b)
		}
		w.b = append(w.b, byte(len(n[i])))
		w.b = append(w.b, n[i]...)
	}
	w.b = append(w.b, 0)
}

func (m *message) pack() []byte {
	w := &writer{at: map[string]int{}}
	w.u16(m.id)
	w.u16(m.flags)
	w.u16(uint16(len(m.questions)))
	for _, s := range m.sections {
		w.u16(uint16(len(s)))
	}
	for _, q := range m.questions {
		w.name(q.name)
		w.u16(q.kind)
		w.u16(q.class)
	}
	for _, s := range m.sections {
		for _, rec := range s {
			w.name(rec.name)
			w.u16(rec.kind)
			w.u16(rec.class)
			w.b = binary.BigEndian.AppendUint32(w.b, rec.ttl)
			w.u16(0)
			from := len(w.b)
			w.b = append(w.b, rec.before...)
			if rec.hasTarget {
				w.name(rec.target)
			}
			w.b = append(w.b, rec.after...)
			binary.BigEndian.PutUint16(w.b[from-2:], uint16(len(w.b)-from))
		}
	}
	return w.b
}

const (
	flagResponse = 0x8000
	opcodeMask   = 0x7800
	classQU      = 0x8000 // a question's: answer by unicast
)

// mdns leaves in a message only the addresses of this device in network.
func (f *Filter) mdns(network Network, payload []byte, fromMDNS bool) ([]byte, bool) {
	m, err := parseMessage(payload)
	if err != nil || m.flags&opcodeMask != 0 {
		return nil, false
	}
	response := m.flags&flagResponse != 0
	questions := m.questions[:0]
	for _, q := range m.questions {
		if addr, reverse := reverseAddr(q.name); reverse && !network.contains(addr) {
			continue
		}
		if fromMDNS {
			// answered by unicast, the answer would not pass here
			q.class &^= classQU
		}
		questions = append(questions, q)
	}
	m.questions = questions
	for s, records := range m.sections {
		// a query's answers are the ones it knows already: any member's
		known := s == 0 && !response
		kept := records[:0]
		seen := map[string]bool{}
		for _, rec := range records {
			if droppedTypes[rec.kind] || !f.record(network, &rec, known) {
				continue
			}
			k := rec.identity()
			if seen[k] {
				continue
			}
			seen[k] = true
			kept = append(kept, rec)
		}
		m.sections[s] = kept
	}
	if response && len(m.sections[0]) == 0 || !response && len(m.questions) == 0 {
		return nil, false
	}
	return m.pack(), true
}

func (rec *record) identity() string {
	return rec.name.key() + "\x01" + strconv.Itoa(int(rec.kind)) + "\x01" + string(rec.before) + "\x01" + rec.target.key() + "\x01" + string(rec.after)
}

// record puts this device's address in network into rec; false when rec
// is about an address that has no place there.
func (f *Filter) record(network Network, rec *record, known bool) bool {
	if addr, reverse := reverseAddr(rec.name); reverse {
		to, ok := f.address(network, addr, known)
		if !ok {
			return false
		}
		if to != addr {
			rec.name = reverseName(to)
		}
		if rec.kind == typeNSEC {
			rec.target = rec.name // an mDNS NSEC names itself
		}
	} else if _, reverse := reverseAddr(rec.target); reverse {
		return false
	}
	switch rec.kind {
	case typeA, typeAAAA:
		addr, ok := netip.AddrFromSlice(rec.after)
		if !ok || addr.Is4() != (rec.kind == typeA) {
			return false
		}
		to, ok := f.address(network, addr, known)
		if !ok {
			return false
		}
		if to != addr {
			rec.after = bytes.Clone(to.AsSlice())
		}
	}
	return true
}

// reverseAddr reads the address a name under in-addr.arpa or ip6.arpa is
// for; the zero address for another name there (a range's).
func reverseAddr(n name) (netip.Addr, bool) {
	if len(n) < 2 || !strings.EqualFold(n[len(n)-1], "arpa") {
		return netip.Addr{}, false
	}
	labels := n[:len(n)-2]
	switch strings.ToLower(n[len(n)-2]) {
	case "in-addr":
		var b [4]byte
		if len(labels) != len(b) {
			return netip.Addr{}, true
		}
		for i, l := range labels {
			v, err := strconv.ParseUint(l, 10, 8)
			if err != nil {
				return netip.Addr{}, true
			}
			b[3-i] = byte(v)
		}
		return netip.AddrFrom4(b), true
	case "ip6":
		var b [16]byte
		if len(labels) != 2*len(b) {
			return netip.Addr{}, true
		}
		for i, l := range labels {
			v, err := strconv.ParseUint(l, 16, 4)
			if err != nil {
				return netip.Addr{}, true
			}
			b[15-i/2] |= byte(v) << (4 * (i % 2))
		}
		return netip.AddrFrom16(b), true
	}
	return netip.Addr{}, false
}

func reverseName(a netip.Addr) name {
	var n name
	b := a.AsSlice()
	for i := len(b) - 1; i >= 0; i-- {
		if a.Is4() {
			n = append(n, strconv.Itoa(int(b[i])))
		} else {
			n = append(n, strconv.FormatUint(uint64(b[i]&15), 16), strconv.FormatUint(uint64(b[i]>>4), 16))
		}
	}
	if a.Is4() {
		return append(n, "in-addr", "arpa")
	}
	return append(n, "ip6", "arpa")
}
