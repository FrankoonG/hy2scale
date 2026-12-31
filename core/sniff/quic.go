package sniff

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"slices"
)

// The host name of a QUIC flow is in the ClientHello of the client's first
// packets. Those (Initial packets) are encrypted with keys anyone can derive
// from the packet's own destination connection ID (RFC 9001 section 5.2, RFC
// 9369 for version 2), so reading it needs nothing from the server. The hello
// may span several datagrams (a post-quantum key share does not fit one) and
// its pieces may come in any order.

const (
	// MaxQUICDatagrams bounds the datagrams a flow holds back while its
	// hello is incomplete.
	MaxQUICDatagrams = 8
	// maxQUICHello bounds the hello put together.
	maxQUICHello = 16384

	quicV1 = 0x00000001
	quicV2 = 0x6b3343cf
)

var (
	quicSaltV1 = []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
		0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}
	quicSaltV2 = []byte{0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93,
		0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9}
)

// QUIC reads the host name from a client's first datagrams, given to Add in
// the order they came. The zero value is ready to use.
type QUIC struct {
	datagrams int
	done      bool
	name      string

	version uint32
	dcid    []byte
	aead    cipher.AEAD
	iv      []byte
	hp      cipher.Block
	largest int64

	data []byte
	have []span // of data, sorted, apart from each other
}

type span struct{ from, to int }

// Add takes the next datagram (it is not kept or changed) and reports
// whether more of them would not help: the name was found, or this is no
// QUIC or a hello without one. A flow that is not QUIC is known by its first
// datagram.
func (q *QUIC) Add(d []byte) (done bool) {
	if q.done {
		return true
	}
	q.datagrams++
	if !q.add(d) || q.datagrams >= MaxQUICDatagrams {
		q.done = true
	}
	return q.done
}

// Host is the name found so far, "" for none.
func (q *QUIC) Host() string { return q.name }

// add reports whether another datagram may bring the name.
func (q *QUIC) add(d []byte) bool {
	first := q.datagrams == 1
	if len(d) == 0 {
		return !first
	}
	for n := 0; len(d) > 0; n++ {
		p, rest, ok := parseLong(d)
		if !ok {
			// padding or a short-header packet behind the others
			return n > 0 || !first
		}
		d = rest
		if !p.initial {
			continue
		}
		if q.aead == nil {
			if !q.derive(p.version, p.dcid) {
				return false
			}
		} else if p.version != q.version || !slices.Equal(p.dcid, q.dcid) {
			continue
		}
		plain, ok := q.open(p)
		if !ok {
			if q.largest < 0 {
				return false // not even the first packet: not what it looks like
			}
			continue
		}
		if !q.frames(plain) {
			return false
		}
		if more := q.hello(); !more {
			return false
		}
	}
	return true
}

// longPacket is one long-header packet of a datagram.
type longPacket struct {
	version uint32
	initial bool
	dcid    []byte
	raw     []byte // the whole packet
	pn      int    // offset of the packet number
}

// parseLong splits the first packet off d; !ok: it is no long-header packet
// of a version known here.
func parseLong(d []byte) (p longPacket, rest []byte, ok bool) {
	if len(d) < 7 || d[0]&0x80 == 0 {
		return p, nil, false
	}
	p.version = binary.BigEndian.Uint32(d[1:5])
	typ := d[0] >> 4 & 3
	switch p.version {
	case quicV1:
	case quicV2:
		typ = (typ + 3) & 3 // Initial, 0-RTT, Handshake, Retry are 1, 2, 3, 0
	default:
		return p, nil, false
	}
	if typ == 3 { // Retry: a server's
		return p, nil, false
	}
	p.initial = typ == 0
	i := 5
	n := int(d[i])
	i++
	if n > 20 || i+n+1 > len(d) {
		return p, nil, false
	}
	p.dcid = d[i : i+n]
	i += n
	n = int(d[i])
	i++
	if n > 20 || i+n > len(d) {
		return p, nil, false
	}
	i += n
	if p.initial {
		tok, k := quicVarint(d[i:])
		if k == 0 || tok > uint64(len(d)-i-k) {
			return p, nil, false
		}
		i += k + int(tok)
	}
	size, k := quicVarint(d[i:])
	if k == 0 || size > uint64(len(d)-i-k) {
		return p, nil, false
	}
	p.pn = i + k
	end := p.pn + int(size)
	p.raw = d[:end]
	return p, d[end:], true
}

func (q *QUIC) derive(version uint32, dcid []byte) bool {
	salt, prefix := quicSaltV1, "quic "
	if version == quicV2 {
		salt, prefix = quicSaltV2, "quicv2 "
	}
	initial, err := hkdf.Extract(sha256.New, dcid, salt)
	if err != nil {
		return false
	}
	secret := expandLabel(initial, "client in", 32)
	key := expandLabel(secret, prefix+"key", 16)
	q.iv = expandLabel(secret, prefix+"iv", 12)
	hp := expandLabel(secret, prefix+"hp", 16)
	if key == nil || q.iv == nil || hp == nil {
		return false
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return false
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return false
	}
	if q.hp, err = aes.NewCipher(hp); err != nil {
		return false
	}
	q.aead, q.version, q.dcid, q.largest = aead, version, slices.Clone(dcid), -1
	return true
}

// expandLabel is TLS 1.3's HKDF-Expand-Label with an empty context.
func expandLabel(secret []byte, label string, n int) []byte {
	label = "tls13 " + label
	info := make([]byte, 0, 4+len(label))
	info = binary.BigEndian.AppendUint16(info, uint16(n))
	info = append(info, byte(len(label)))
	info = append(info, label...)
	info = append(info, 0)
	out, err := hkdf.Expand(sha256.New, secret, string(info), n)
	if err != nil {
		return nil
	}
	return out
}

// open removes the packet's header protection and decrypts it.
func (q *QUIC) open(p longPacket) ([]byte, bool) {
	if len(p.raw) < p.pn+4+aes.BlockSize {
		return nil, false
	}
	var mask [aes.BlockSize]byte
	q.hp.Encrypt(mask[:], p.raw[p.pn+4:p.pn+4+aes.BlockSize])
	head := slices.Clone(p.raw[:p.pn+4])
	head[0] ^= mask[0] & 0x0f
	size := int(head[0]&3) + 1
	head = head[:p.pn+size]
	var pn int64
	for i := p.pn; i < len(head); i++ {
		head[i] ^= mask[1+i-p.pn]
		pn = pn<<8 | int64(head[i])
	}
	pn = fullPacketNumber(q.largest, pn, size*8)
	nonce := slices.Clone(q.iv)
	for i := range 8 {
		nonce[len(nonce)-1-i] ^= byte(pn >> (8 * i))
	}
	plain, err := q.aead.Open(nil, nonce, p.raw[len(head):], head)
	if err != nil {
		return nil, false
	}
	q.largest = max(q.largest, pn)
	return plain, true
}

// fullPacketNumber completes a truncated packet number (RFC 9000 A.3).
func fullPacketNumber(largest, truncated int64, bits int) int64 {
	expected := largest + 1
	win := int64(1) << bits
	pn := expected&^(win-1) | truncated
	switch {
	case pn <= expected-win/2 && pn < 1<<62-win:
		return pn + win
	case pn > expected+win/2 && pn >= win:
		return pn - win
	}
	return pn
}

// frames collects the CRYPTO frames of a client's Initial packet; false: a
// frame that has no place there, or a hello larger than any real one.
func (q *QUIC) frames(p []byte) bool {
	for len(p) > 0 {
		typ := p[0]
		p = p[1:]
		var fields [2]uint64
		switch typ {
		case 0x00, 0x01: // PADDING, PING
			continue
		case 0x02, 0x03: // ACK
			var head [4]uint64 // largest, delay, range count, first range
			if !varints(&p, head[:]) {
				return false
			}
			for range head[2] {
				if !varints(&p, fields[:]) {
					return false
				}
			}
			if typ == 0x03 {
				var ecn [3]uint64
				if !varints(&p, ecn[:]) {
					return false
				}
			}
		case 0x06: // CRYPTO: offset, length
			if !varints(&p, fields[:]) {
				return false
			}
			off, n := fields[0], fields[1]
			if n > uint64(len(p)) || off > maxQUICHello || off+n > maxQUICHello {
				return false
			}
			q.put(int(off), p[:n])
			p = p[n:]
		default: // CONNECTION_CLOSE, or nothing allowed here
			return false
		}
	}
	return true
}

func (q *QUIC) put(off int, b []byte) {
	if len(b) == 0 {
		return
	}
	end := off + len(b)
	if end > len(q.data) {
		q.data = append(q.data, make([]byte, end-len(q.data))...)
	}
	copy(q.data[off:end], b)
	s := span{off, end}
	i := 0
	for i < len(q.have) && q.have[i].to < s.from {
		i++
	}
	j := i
	for j < len(q.have) && q.have[j].from <= s.to {
		s.from, s.to = min(s.from, q.have[j].from), max(s.to, q.have[j].to)
		j++
	}
	q.have = slices.Replace(q.have, i, j, s)
}

// hello looks for the name in what came in without a gap from the start;
// more: the rest of the hello may still bring it.
func (q *QUIC) hello() (more bool) {
	if len(q.have) == 0 || q.have[0].from != 0 {
		return true
	}
	b := q.data[:q.have[0].to]
	if b[0] != 0x01 {
		return false
	}
	if q.name = clientHelloSNI(b); q.name != "" {
		return false
	}
	return len(b) < 4 || len(b) < 4+(int(b[1])<<16|int(b[2])<<8|int(b[3]))
}

// quicVarint reads a variable-length integer and its size (0: cut short).
func quicVarint(b []byte) (v uint64, n int) {
	if len(b) == 0 {
		return 0, 0
	}
	n = 1 << (b[0] >> 6)
	if len(b) < n {
		return 0, 0
	}
	v = uint64(b[0] & 0x3f)
	for _, c := range b[1:n] {
		v = v<<8 | uint64(c)
	}
	return v, n
}

func varints(p *[]byte, out []uint64) bool {
	for i := range out {
		v, n := quicVarint(*p)
		if n == 0 {
			return false
		}
		out[i], *p = v, (*p)[n:]
	}
	return true
}
