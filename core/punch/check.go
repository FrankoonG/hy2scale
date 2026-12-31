package punch

import (
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash/crc32"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"
)

// Check packets are ICE connectivity checks (RFC 8445) exactly as pion/ice
// v4 sends them: STUN (RFC 5389) Binding requests carrying USERNAME
// ("<their ufrag>:<our ufrag>"), USE-CANDIDATE when the controlling side
// nominates, ICE-CONTROLLING or ICE-CONTROLLED with the side's tie-breaker,
// PRIORITY (a peer-reflexive candidate's: type preference 110, local
// preference 65535, component 1), MESSAGE-INTEGRITY (HMAC-SHA1 keyed with
// the receiver's password) and FINGERPRINT; answered by Binding success
// responses with XOR-MAPPED-ADDRESS (the source the request came from),
// MESSAGE-INTEGRITY (the responder's password) and FINGERPRINT. Each
// side's ufrag (16 letters) and password (32 letters) and tie-breaker come
// from the attempt's nonce, which only travels in signalling, so the
// checks are genuinely valid ICE and nobody else can make one. The
// transaction ID is 4 random bytes and a MAC over the direction, the
// address the request is bound to and those bytes: no two packets share
// it, and a request moved to another destination is refused.
//
// The initiator is the controlling agent: it checks the target's
// candidates, the target answers each and (as the controlled agent) checks
// a few of the initiator's own, which the initiator answers; at the first
// answer or check that arrives, the initiator nominates that pair (a check
// with USE-CANDIDATE), the target answers it and serves; hy2 follows on the
// pair. Pacing is pion's: every pair is checked every 200 ms, at most 8
// times.
//
// When both sides take part (Msg.Ufrag), an attempt may instead take
// libwebrtc's shape on both sides (UfragLens): ufrag 4 and password 24
// ice-chars, GOOG-NETWORK-INFO after USERNAME, USE-CANDIDATE after
// ICE-CONTROLLING, Chrome's peer-reflexive PRIORITY. Each attempt keeps one
// shape and one length throughout, as a real session does.

// Check packet directions (part of the transaction ID's MAC).
const (
	DirToTarget    byte = 1 // initiator → target: its checks
	DirToInitiator byte = 2 // target → initiator: its checks
	DirGo          byte = 4 // initiator → target: the nominating check
	DirResponse    byte = 5 // target → initiator: the answer to a check
)

// STUN (RFC 5389) and ICE (RFC 8445) values.
const (
	stunCookie        = 0x2112a442
	stunHeader        = 20
	stunBindingReq    = 0x0001
	stunBindingOK     = 0x0101
	attrUsername      = 0x0006
	attrIntegrity     = 0x0008
	attrXORMapped     = 0x0020
	attrPriority      = 0x0024
	attrUseCandidate  = 0x0025
	attrFingerprint   = 0x8028
	attrICEControlled = 0x8029
	attrICEControl    = 0x802a
	fingerprintXOR    = 0x5354554e
	// pion: a Binding request's PRIORITY: a peer-reflexive candidate's
	// (type preference 110), local preference 65535, component 1
	checkPriority = 110<<24 | 65535<<8 | (256 - 1)
	// pion: ufrag and password lengths, letters only
	iceUfragLen = 16
	icePwdLen   = 32
	iceAlpha    = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	// libwebrtc: ufrag 4 and password 24 ice-chars; GOOG-NETWORK-INFO; a
	// peer-reflexive PRIORITY with Chrome's local preference 0x7f1e
	webrtcUfragLen  = 4
	webrtcPwdLen    = 24
	webrtcChars     = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	attrGoogNetInfo = 0xc057
	webrtcPriority  = 110<<24 | 0x7f1e<<8 | (256 - 1)
	checkMinLen     = stunHeader
	checkMaxLen     = 548
)

// CheckKey keys the check packets of one attempt.
type CheckKey struct {
	k [32]byte
	// the initiator's (controlling) and the target's (controlled) ICE
	// credentials and tie-breakers
	ufragI, pwdI, ufragT, pwdT string
	tieI, tieT                 [8]byte
	// webrtc: the checks are shaped as libwebrtc sends them
	// (GOOG-NETWORK-INFO netInfo, its PRIORITY), else as pion/ice does
	webrtc  bool
	netInfo [4]byte
}

// NewCheckKey is the key of the attempt marked by nonce (hex, as signalled):
// pion/ice's shape.
func NewCheckKey(nonce string) (*CheckKey, error) {
	return NewCheckKeyUfrag(nonce, iceUfragLen)
}

// UfragLens are the ICE shapes an attempt's checks may take, by their ufrag
// length (Msg.Ufrag, Reply.Ufrag): 16, pion/ice's (letters, password 32);
// 4, libwebrtc's (ice-chars, password 24, GOOG-NETWORK-INFO, its PRIORITY).
// An attempt's checks keep one shape on both sides, as an ICE session
// between two agents of one kind does; another attempt's may differ.
var UfragLens = []int{iceUfragLen, webrtcUfragLen}

// PickUfragLen picks the shape of an attempt (the initiator's pick).
func PickUfragLen() int { return UfragLens[randN(len(UfragLens))] }

// ValidUfragLen reports whether n is one of UfragLens.
func ValidUfragLen(n int) bool { return slices.Contains(UfragLens, n) }

// NewCheckKeyUfrag is NewCheckKey in the shape of ufrag (UfragLens; any
// other: 16).
func NewCheckKeyUfrag(nonce string, ufrag int) (*CheckKey, error) {
	nb, err := hex.DecodeString(nonce)
	if err != nil || len(nb) < 16 {
		return nil, errors.New("punch: bad nonce")
	}
	k, err := hkdf.Key(sha256.New, nb, nil, "hy2scale punch check 7", 32)
	if err != nil {
		return nil, err
	}
	key := &CheckKey{k: [32]byte(k)}
	if ufrag == webrtcUfragLen {
		key.webrtc = true
		key.ufragI, key.pwdI = key.letters("ufrag i", webrtcUfragLen, webrtcChars), key.letters("pwd i", webrtcPwdLen, webrtcChars)
		key.ufragT, key.pwdT = key.letters("ufrag t", webrtcUfragLen, webrtcChars), key.letters("pwd t", webrtcPwdLen, webrtcChars)
		// network id 1-4, cost unknown (0) or wifi (10), the same all attempt
		ni := key.derive("net", 2)
		binary.BigEndian.PutUint16(key.netInfo[:2], uint16(1+ni[0]%4))
		binary.BigEndian.PutUint16(key.netInfo[2:], uint16(10*(ni[1]%2)))
	} else {
		key.ufragI, key.pwdI = key.letters("ufrag i", iceUfragLen, iceAlpha), key.letters("pwd i", icePwdLen, iceAlpha)
		key.ufragT, key.pwdT = key.letters("ufrag t", iceUfragLen, iceAlpha), key.letters("pwd t", icePwdLen, iceAlpha)
	}
	copy(key.tieI[:], key.derive("tie i", 8))
	copy(key.tieT[:], key.derive("tie t", 8))
	return key, nil
}

// Credentials: the attempt's ICE credentials, the initiator's (the
// controlling agent's) and the target's.
func (k *CheckKey) Credentials() (initiatorUfrag, initiatorPwd, targetUfrag, targetPwd string) {
	return k.ufragI, k.pwdI, k.ufragT, k.pwdT
}

func (k *CheckKey) derive(label string, n int) []byte {
	b, _ := hkdf.Expand(sha256.New, k.k[:], label, n)
	return b
}

// letters: n characters of set, uniform (bytes past the last whole multiple
// of len(set) skipped).
func (k *CheckKey) letters(label string, n int, set string) string {
	limit := 256 / len(set) * len(set)
	src := k.derive(label, 4*n)
	out := make([]byte, 0, n)
	for i := 0; len(out) < n; i++ {
		if i == len(src) {
			src, i = k.derive(label+string(rune('0'+len(out))), 4*n), 0
		}
		if v := int(src[i]); v < limit {
			out = append(out, set[v%len(set)])
		}
	}
	return string(out)
}

func checkDst(a netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(a.Addr().Unmap().WithZone(""), a.Port())
}

// tidMAC: the last 8 bytes of a transaction ID whose first 4 are salt, for
// dir's packets bound to dst.
func (k *CheckKey) tidMAC(dir byte, dst netip.AddrPort, salt []byte) []byte {
	dst = checkDst(dst)
	m := hmac.New(sha256.New, k.k[:])
	ip := dst.Addr().As16()
	m.Write([]byte{dir})
	m.Write(ip[:])
	m.Write([]byte{byte(dst.Port() >> 8), byte(dst.Port())})
	m.Write(salt)
	return m.Sum(nil)[:8]
}

// toTarget: dir's packets go from the initiator (controlling).
func toTarget(dir byte) bool { return dir == DirToTarget || dir == DirGo }

// randN is a uniform random number in [0, n).
func randN(n int) int {
	var b [8]byte
	rand.Read(b[:])
	return int(binary.BigEndian.Uint64(b[:]) % uint64(n))
}

// stunAttr appends attribute typ with value v (padded to 4 bytes with
// zeros).
func stunAttr(b []byte, typ uint16, v []byte) []byte {
	b = binary.BigEndian.AppendUint16(b, typ)
	b = binary.BigEndian.AppendUint16(b, uint16(len(v)))
	b = append(b, v...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

// stunFinish adds MESSAGE-INTEGRITY (keyed with pwd) and FINGERPRINT to a
// message whose header and other attributes are in b, as pion/stun does:
// each computed over the message with its length field already counting
// the attribute.
func stunFinish(b []byte, pwd string) []byte {
	binary.BigEndian.PutUint16(b[2:4], uint16(len(b)-stunHeader+24))
	m := hmac.New(sha1.New, []byte(pwd))
	m.Write(b)
	b = stunAttr(b, attrIntegrity, m.Sum(nil))
	binary.BigEndian.PutUint16(b[2:4], uint16(len(b)-stunHeader+8))
	fp := crc32.ChecksumIEEE(b) ^ fingerprintXOR
	return stunAttr(b, attrFingerprint, binary.BigEndian.AppendUint32(nil, fp))
}

func stunStart(typ uint16, tid []byte) []byte {
	b := make([]byte, stunHeader, 128)
	binary.BigEndian.PutUint16(b, typ)
	binary.BigEndian.PutUint32(b[4:], stunCookie)
	copy(b[8:20], tid)
	return b
}

// request is a Binding request of dir bound to dst (a birthday spray's: the
// hard side's IP with port 0, whichever port it goes to).
func (k *CheckKey) request(dir byte, dst netip.AddrPort) []byte {
	tid := make([]byte, 12)
	rand.Read(tid[:4])
	copy(tid[4:], k.tidMAC(dir, dst, tid[:4]))
	b := stunStart(stunBindingReq, tid)
	if k.webrtc {
		// libwebrtc's: USERNAME, GOOG-NETWORK-INFO, ICE-CONTROLLING with
		// USE-CANDIDATE after it, or ICE-CONTROLLED; PRIORITY
		if toTarget(dir) {
			b = stunAttr(b, attrUsername, []byte(k.ufragT+":"+k.ufragI))
			b = stunAttr(b, attrGoogNetInfo, k.netInfo[:])
			b = stunAttr(b, attrICEControl, k.tieI[:])
			if dir == DirGo {
				b = stunAttr(b, attrUseCandidate, nil)
			}
		} else {
			b = stunAttr(b, attrUsername, []byte(k.ufragI+":"+k.ufragT))
			b = stunAttr(b, attrGoogNetInfo, k.netInfo[:])
			b = stunAttr(b, attrICEControlled, k.tieT[:])
		}
		b = stunAttr(b, attrPriority, binary.BigEndian.AppendUint32(nil, webrtcPriority))
		pwd := k.pwdT
		if !toTarget(dir) {
			pwd = k.pwdI
		}
		return stunFinish(b, pwd)
	}
	if toTarget(dir) {
		b = stunAttr(b, attrUsername, []byte(k.ufragT+":"+k.ufragI))
		if dir == DirGo {
			b = stunAttr(b, attrUseCandidate, nil)
		}
		b = stunAttr(b, attrICEControl, k.tieI[:])
	} else {
		b = stunAttr(b, attrUsername, []byte(k.ufragI+":"+k.ufragT))
		b = stunAttr(b, attrICEControlled, k.tieT[:])
	}
	b = stunAttr(b, attrPriority, binary.BigEndian.AppendUint32(nil, checkPriority))
	pwd := k.pwdT // keyed with the receiver's password
	if !toTarget(dir) {
		pwd = k.pwdI
	}
	return stunFinish(b, pwd)
}

// response is the Binding success response to the request with tid that
// came from src, sent by the target (fromTarget) or the initiator.
func (k *CheckKey) response(tid []byte, src netip.AddrPort, fromTarget bool) []byte {
	b := stunStart(stunBindingOK, tid)
	src = checkDst(src)
	port := src.Port() ^ uint16(stunCookie>>16)
	v := []byte{0, 1, byte(port >> 8), byte(port)}
	if src.Addr().Is4() {
		a := src.Addr().As4()
		x := binary.BigEndian.Uint32(a[:]) ^ stunCookie
		v = binary.BigEndian.AppendUint32(v, x)
	} else {
		v[1] = 2
		a := src.Addr().As16()
		mask := binary.BigEndian.AppendUint32(nil, stunCookie)
		mask = append(mask, tid...)
		for i := range a {
			a[i] ^= mask[i]
		}
		v = append(v, a[:]...)
	}
	b = stunAttr(b, attrXORMapped, v)
	pwd := k.pwdT // keyed with the responder's own password
	if !fromTarget {
		pwd = k.pwdI
	}
	return stunFinish(b, pwd)
}

// Packet is a check packet of dir bound to dst: a Binding request; for
// DirResponse the target's success response to a request bound to dst,
// as if it came from dst.
func (k *CheckKey) Packet(dir byte, dst netip.AddrPort) []byte {
	if dir == DirResponse {
		tid := make([]byte, 12)
		rand.Read(tid[:4])
		copy(tid[4:], k.tidMAC(DirToTarget, dst, tid[:4]))
		return k.response(tid, dst, true)
	}
	return k.request(dir, dst)
}

// stunMsg is a parsed STUN message whose FINGERPRINT checked out.
type stunMsg struct {
	typ   uint16
	tid   []byte
	attrs map[uint16][]byte
	order []uint16
	mi    int // offset of MESSAGE-INTEGRITY (-1: none)
	raw   []byte
}

// parseSTUN parses b as one STUN message with a valid FINGERPRINT last.
func parseSTUN(b []byte) (stunMsg, bool) {
	m := stunMsg{mi: -1, raw: b, attrs: map[uint16][]byte{}}
	if len(b) < stunHeader || len(b) > checkMaxLen || b[0]&0xc0 != 0 || binary.BigEndian.Uint32(b[4:8]) != stunCookie ||
		int(binary.BigEndian.Uint16(b[2:4])) != len(b)-stunHeader || len(b)%4 != 0 {
		return m, false
	}
	m.typ, m.tid = binary.BigEndian.Uint16(b), b[8:20]
	for o := stunHeader; o < len(b); {
		if o+4 > len(b) {
			return m, false
		}
		typ, n := binary.BigEndian.Uint16(b[o:]), int(binary.BigEndian.Uint16(b[o+2:]))
		end := o + 4 + n
		if end > len(b) {
			return m, false
		}
		if typ == attrIntegrity {
			m.mi = o
		}
		if typ == attrFingerprint {
			// FINGERPRINT is last; its CRC covers everything before it
			if n != 4 || end != len(b) || binary.BigEndian.Uint32(b[o+4:]) != crc32.ChecksumIEEE(b[:o])^fingerprintXOR {
				return m, false
			}
		}
		m.attrs[typ] = b[o+4 : end]
		m.order = append(m.order, typ)
		o = end + (4-n%4)%4
	}
	if _, ok := m.attrs[attrFingerprint]; !ok {
		return m, false
	}
	return m, true
}

// integrity reports whether m's MESSAGE-INTEGRITY checks out with pwd.
func (m stunMsg) integrity(pwd string) bool {
	if m.mi < 0 || len(m.attrs[attrIntegrity]) != 20 {
		return false
	}
	head := append([]byte(nil), m.raw[:m.mi]...)
	binary.BigEndian.PutUint16(head[2:4], uint16(m.mi-stunHeader+24))
	h := hmac.New(sha1.New, []byte(pwd))
	h.Write(head)
	return hmac.Equal(h.Sum(nil), m.attrs[attrIntegrity])
}

// match returns the address of to that b, a check packet of dir, is bound
// to (ok = false: none, or not a check packet of this attempt).
func (k *CheckKey) match(b []byte, dir byte, to []netip.AddrPort) (netip.AddrPort, bool) {
	m, ok := parseSTUN(b)
	if !ok {
		return netip.AddrPort{}, false
	}
	var macDirs []byte
	switch dir {
	case DirResponse:
		if m.typ != stunBindingOK || !m.integrity(k.pwdT) {
			return netip.AddrPort{}, false
		}
		macDirs = []byte{DirToTarget, DirGo}
	case DirToTarget, DirGo:
		_, use := m.attrs[attrUseCandidate]
		if m.typ != stunBindingReq || string(m.attrs[attrUsername]) != k.ufragT+":"+k.ufragI || use != (dir == DirGo) ||
			!m.integrity(k.pwdT) {
			return netip.AddrPort{}, false
		}
		macDirs = []byte{dir}
	case DirToInitiator:
		if m.typ != stunBindingReq || string(m.attrs[attrUsername]) != k.ufragI+":"+k.ufragT || !m.integrity(k.pwdI) {
			return netip.AddrPort{}, false
		}
		macDirs = []byte{dir}
	default:
		return netip.AddrPort{}, false
	}
	for _, d := range macDirs {
		for _, dst := range to {
			if hmac.Equal(m.tid[4:], k.tidMAC(d, dst, m.tid[:4])) {
				return checkDst(dst), true
			}
		}
	}
	return netip.AddrPort{}, false
}

// Verify reports whether b is a check packet of dir bound to one of to.
func (k *CheckKey) Verify(b []byte, dir byte, to []netip.AddrPort) bool {
	_, ok := k.match(b, dir, to)
	return ok
}

// answer: the success response to b if it is a request of this attempt's
// other side, as sent by this side (fromTarget), to src (nil: not one).
func (k *CheckKey) answer(b []byte, src netip.AddrPort, fromTarget bool) []byte {
	m, ok := parseSTUN(b)
	if !ok || m.typ != stunBindingReq {
		return nil
	}
	pwd := k.pwdI
	if fromTarget {
		pwd = k.pwdT
	}
	if !m.integrity(pwd) {
		return nil
	}
	return k.response(m.tid, src, fromTarget)
}

// isResponse reports whether b is a success response of this attempt sent
// by the target (fromTarget) or the initiator.
func (k *CheckKey) isResponse(b []byte, fromTarget bool) bool {
	m, ok := parseSTUN(b)
	pwd := k.pwdI
	if fromTarget {
		pwd = k.pwdT
	}
	return ok && m.typ == stunBindingOK && m.integrity(pwd)
}

// Packets builds the packet sent to one destination.
type Packets func(dst *net.UDPAddr) []byte

// packets: k's packets of dir, to each destination as addressed.
func (k *CheckKey) packets(dir byte) Packets {
	return func(dst *net.UDPAddr) []byte { return k.Packet(dir, dst.AddrPort()) }
}

// packetsTo: k's packets of dir, all bound to one destination (a birthday
// spray: the hard side's IP, port 0).
func (k *CheckKey) packetsTo(dir byte, dst netip.AddrPort) Packets {
	return func(*net.UDPAddr) []byte { return k.Packet(dir, dst) }
}

// Fixed sends the same bytes to every destination.
func Fixed(b []byte) Packets { return func(*net.UDPAddr) []byte { return b } }

// Check pacing, pion/ice's: every pair checked each checkInterval, at most
// checkMax times (then it has failed).
const (
	checkInterval = 200 * time.Millisecond
	checkMax      = 8
)

// jitter: d scaled by a random factor in [0.5, 1.5).
func jitter(d time.Duration) time.Duration {
	if d <= 1 {
		return d
	}
	return d/2 + time.Duration(randN(int(d)))
}

// Spray checks every address in to from sock as pion/ice does: all of them
// every 200 ms, at most 8 times each, for window or until stop closes.
func Spray(sock net.PacketConn, to []*net.UDPAddr, pkt Packets, window time.Duration, stop <-chan struct{}) {
	if len(to) == 0 {
		return
	}
	end := time.Now().Add(window)
	for n := 0; n < checkMax && time.Now().Before(end); n++ {
		for _, a := range to {
			sock.WriteTo(pkt(a), a)
		}
		t := time.NewTimer(checkInterval)
		select {
		case <-stop:
			t.Stop()
			return
		case <-t.C:
		}
	}
}

// opening is the target's own checks (the controlled agent's) of the
// initiator's best candidates (openingDests), on pion's schedule from
// about 0.3 s on: after the initiator's first checks (the target is never
// first on the flow); its NAT then lets the initiator's checks in.
func opening(sock net.PacketConn, to []*net.UDPAddr, pkt Packets, stop <-chan struct{}) {
	t := time.NewTimer(jitter(300 * time.Millisecond))
	select {
	case <-stop:
		t.Stop()
		return
	case <-t.C:
	}
	Spray(sock, to, pkt, time.Duration(checkMax)*checkInterval, stop)
}

// Expect describes the check packets a side waits for.
type Expect struct {
	Key *CheckKey
	Dir byte // the direction of the packets awaited
	// To: this side's own addresses the other side sends to (the candidates
	// it signalled; a birthday spray's: the hard IP, port 0).
	To []netip.AddrPort
	// Answers: the other side's addresses this side's checks were bound to:
	// an answer (DirResponse) bound to one of them is taken too.
	Answers []netip.AddrPort
	// From: the IPs packets may come from (the other side's signalled
	// candidates and hard address; any port: a NAT may rewrite it). Empty:
	// any source.
	From []netip.Addr
}

func (e Expect) fromOK(a netip.Addr) bool {
	if len(e.From) == 0 {
		return true
	}
	return slices.Contains(e.From, a.Unmap().WithZone(""))
}

// Await reads socks until a valid check packet arrives on one of them from
// an expected source, and returns that socket's index and the packet's
// source: the address the other side's packets come from, which is open
// both ways. Other packets are ignored. When it returns, nothing reads the
// sockets any more and their deadlines are cleared.
func Await(ctx context.Context, socks []net.PacketConn, e Expect, window time.Duration) (int, *net.UDPAddr, error) {
	i, from, _, err := await(ctx, socks, e, window)
	return i, from, err
}

// await is Await that also returns the address of the other side an answer
// was bound to (invalid: the hit was not an answer).
func await(ctx context.Context, socks []net.PacketConn, e Expect, window time.Duration) (int, *net.UDPAddr, netip.AddrPort, error) {
	if e.Key == nil {
		return -1, nil, netip.AddrPort{}, errors.New("punch: no check key")
	}
	ctx, cancel := context.WithTimeout(ctx, window)
	defer cancel()
	type hit struct {
		i      int
		from   *net.UDPAddr
		answer netip.AddrPort
	}
	won := make(chan hit, len(socks))
	var wg sync.WaitGroup
	for i, s := range socks {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 2048)
			for ctx.Err() == nil {
				s.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
				n, from, err := s.ReadFrom(buf)
				if err != nil {
					if errors.Is(err, os.ErrDeadlineExceeded) {
						continue
					}
					var ne net.Error
					if errors.As(err, &ne) && ne.Timeout() {
						continue
					}
					return
				}
				ua, ok := from.(*net.UDPAddr)
				if !ok || !e.fromOK(ua.AddrPort().Addr()) {
					continue
				}
				var answer netip.AddrPort
				if e.Key.Verify(buf[:n], e.Dir, e.To) {
					if e.Dir == DirToInitiator {
						// the target's check: answered, as ICE does
						s.WriteTo(e.Key.answer(buf[:n], checkDst(ua.AddrPort()), false), ua)
					}
				} else if answer, ok = e.Key.match(buf[:n], DirResponse, e.Answers); !ok {
					continue
				}
				won <- hit{i, ua, answer}
				cancel()
				return
			}
		}()
	}
	wg.Wait()
	for _, s := range socks {
		s.SetReadDeadline(time.Time{})
	}
	select {
	case h := <-won:
		return h.i, h.from, h.answer, nil
	default:
		return -1, nil, netip.AddrPort{}, ErrNoRoute
	}
}

// answering is the target's side of the exchange on its sockets, until the
// initiator's connection starts: it answers each check (DirToTarget bound
// to one of to, from one of from) with a Binding success response from the
// socket it came to. It returns the index of the socket the initiator then
// connects to (-1: window passed): the nominating check came there
// (answered too), or another datagram from an address that sent a check
// (or a QUIC Initial's size from an IP of expected: from without those only
// taken, not sent to, takenFrom), which is consumed (the connection's first
// packet is sent again); and the IP that packet came from. When it returns nothing reads the sockets any more.
func answering(ctx context.Context, socks []net.PacketConn, key *CheckKey, to []netip.AddrPort, from, expected []netip.Addr, window time.Duration) (int, netip.Addr) {
	ctx, cancel := context.WithTimeout(ctx, window)
	defer cancel()
	type win struct {
		i    int
		from netip.Addr
	}
	won := make(chan win, len(socks))
	var wg sync.WaitGroup
	for i, s := range socks {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 2048)
			checked := map[netip.AddrPort]bool{}
			var last time.Time
			for ctx.Err() == nil {
				s.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
				n, src, err := s.ReadFrom(buf)
				if err != nil {
					if errors.Is(err, os.ErrDeadlineExceeded) {
						continue
					}
					var ne net.Error
					if errors.As(err, &ne) && ne.Timeout() {
						continue
					}
					return
				}
				ua, ok := src.(*net.UDPAddr)
				if !ok {
					continue
				}
				ap := checkDst(ua.AddrPort())
				if !slices.Contains(from, ap.Addr()) {
					continue
				}
				b := buf[:n]
				if _, ok := key.match(b, DirToTarget, to); ok {
					checked[ap] = true
					// answered as ICE does (XOR-MAPPED-ADDRESS: where the
					// check came from); at most one answer per 20 ms: the
					// initiator paces its checks, an answer is never more
					// than a check
					if time.Since(last) >= 20*time.Millisecond {
						last = time.Now()
						s.WriteTo(key.answer(b, ap, true), ua)
					}
					continue
				}
				if _, ok := key.match(b, DirGo, to); ok {
					// the nomination: answered, then the connection starts
					s.WriteTo(key.answer(b, ap, true), ua)
					won <- win{i, ap.Addr()}
					cancel()
					return
				}
				if key.isResponse(b, false) {
					continue // the initiator answering one of our checks
				}
				initial := n >= 1200 && b[0]&0xc0 == 0xc0 && slices.Contains(expected, ap.Addr())
				if checked[ap] || initial {
					won <- win{i, ap.Addr()}
					cancel()
					return
				}
			}
		}()
	}
	wg.Wait()
	for _, s := range socks {
		s.SetReadDeadline(time.Time{})
	}
	select {
	case w := <-won:
		return w.i, w.from
	default:
		return -1, netip.Addr{}
	}
}

// MaxCands bounds the candidates a side takes from the other.
const MaxCands = 48

// UsableAddr reports whether a is an address check packets may be sent to:
// a literal unicast address of the global routing (private and unique-local
// ones included: two sides on one LAN punch through them), without a zone,
// with a port; loopback only when allowLoopback (one-host tests).
func UsableAddr(a netip.AddrPort, allowLoopback bool) bool {
	ip := a.Addr().Unmap()
	return a.Port() != 0 && ip.Zone() == "" && (ip.IsGlobalUnicast() || (allowLoopback && ip.IsLoopback()))
}

// Bounds of the candidates a side takes from the other, per family: public
// IPs (MaxCandIPs), ports of one IP (MaxCandPorts: a sequential NAT's
// predictions and its mappings), private addresses (maxHost, a side's own
// host candidates). However a request is made up, the packets sent for it
// reach few hosts.
const (
	MaxCandIPs   = 4
	MaxCandPorts = PredictN + 4
)

// PrivateAddr: an address of a private network (RFC 1918, unique local,
// the shared space of carrier-grade NATs): reached only from its own site.
func PrivateAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsPrivate() || cgnat.Contains(ip)
}

// DropPrivate: cands without those at private addresses (or none at all), for
// a requester that may not reach internal destinations.
func DropPrivate(cands []Cand) []Cand {
	return slices.DeleteFunc(slices.Clone(cands), func(c Cand) bool {
		a, err := netip.ParseAddrPort(c.Addr)
		return err != nil || PrivateAddr(a.Addr())
	})
}

// FilterCands keeps the usable candidates of families (ip:port literals,
// never names: nothing is resolved), of a known kind, once each, at most
// MaxCands; per family at most MaxCandIPs public IPs, MaxCandPorts ports of
// one IP and 8 private addresses.
func FilterCands(in []Cand, families []string, allowLoopback bool) []Cand {
	var out []Cand
	seen := make(map[netip.AddrPort]bool)
	ports := make(map[netip.Addr]int)
	public := make(map[string]int)
	private := make(map[string]int)
	for _, c := range in {
		if len(out) == MaxCands {
			break
		}
		a, err := netip.ParseAddrPort(c.Addr)
		if err != nil || !UsableAddr(a, allowLoopback) || !slices.Contains(families, FamilyOf(a.Addr())) {
			continue
		}
		a = netip.AddrPortFrom(a.Addr().Unmap(), a.Port())
		if seen[a] {
			continue
		}
		switch c.Kind {
		case KindHost, KindSrflx, KindMap, KindManual, KindPredict:
		default:
			continue
		}
		ip, fam := a.Addr(), FamilyOf(a.Addr())
		switch {
		case ports[ip] >= MaxCandPorts:
			continue
		case PrivateAddr(ip):
			if private[fam] >= maxHost {
				continue
			}
			private[fam]++
		case ports[ip] == 0:
			if public[fam] >= MaxCandIPs {
				continue
			}
			public[fam]++
		}
		ports[ip]++
		seen[a] = true
		out = append(out, Cand{Addr: a.String(), Kind: c.Kind})
	}
	return out
}

// publicIPs: the IPs of cands of family that are not private, once each.
func publicIPs(cands []Cand, family string) []netip.Addr {
	var out []netip.Addr
	for _, c := range cands {
		if a, err := netip.ParseAddrPort(c.Addr); err == nil {
			ip := a.Addr().Unmap()
			if FamilyOf(ip) == family && !PrivateAddr(ip) && !slices.Contains(out, ip) {
				out = append(out, ip)
			}
		}
	}
	return out
}

// knownPublic: the public addresses a side knows of itself in family, by its
// candidates (a guessed or predicted address tells nothing) and the
// addresses it names besides (Msg.Public), at most MaxCandIPs of these.
func knownPublic(cands []Cand, named []string, family string) []netip.Addr {
	var known []Cand
	for _, c := range cands {
		if c.Kind != KindPredict {
			known = append(known, c)
		}
	}
	out := publicIPs(known, family)
	for i, s := range named {
		if i == MaxCandIPs {
			break
		}
		a, err := netip.ParseAddr(s)
		if err != nil {
			continue
		}
		if a = a.Unmap().WithZone(""); FamilyOf(a) == family && !PrivateAddr(a) && !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out
}

// mappedIPs: the IPs of g's mappings, once each.
func (g *Gathered) mappedIPs() []string {
	var out []string
	for _, m := range g.Mapped {
		if a, err := netip.ParseAddrPort(m); err == nil {
			if ip := a.Addr().Unmap().String(); !slices.Contains(out, ip) {
				out = append(out, ip)
			}
		}
	}
	return out
}

// unnamedPublic: the public addresses of gs' mappings that their candidates
// do not tell (Msg.Public).
func unnamedPublic(gs []*Gathered) []string {
	var out []string
	for _, g := range gs {
		told := knownPublic(g.Cands, nil, g.Family)
		for _, a := range knownPublic(nil, g.mappedIPs(), g.Family) {
			if !slices.Contains(told, a) && len(out) < MaxCandIPs {
				out = append(out, a.String())
			}
		}
	}
	return out
}

// sameSite keeps the other side's private candidates (filtered) of a
// family only when both sides look to be on one site: they share a public
// address (public: those the other side names besides its candidates), or
// this side knows none of its own in that family (a network without
// reflectors). Packets for a request never go to the private networks of a
// site the requester is not on. Those at an address in site (Gatherer.Site)
// are kept always: one LAN may have several public addresses, or only one of
// the two learnt its own.
func sameSite(theirs []Cand, public []string, ours []*Gathered, site []netip.Addr) []Cand {
	keep := map[string]bool{}
	for _, g := range ours {
		mine := knownPublic(g.Cands, g.mappedIPs(), g.Family) // a prediction's IP is among g.Mapped
		keep[g.Family] = len(mine) == 0
		for _, ip := range append(publicIPs(theirs, g.Family), knownPublic(nil, public, g.Family)...) {
			if slices.Contains(mine, ip) {
				keep[g.Family] = true
			}
		}
	}
	var out []Cand
	for _, c := range theirs {
		if a, err := netip.ParseAddrPort(c.Addr); err == nil && PrivateAddr(a.Addr()) && !keep[FamilyOf(a.Addr())] && !slices.Contains(site, a.Addr().Unmap()) {
			continue
		}
		out = append(out, c)
	}
	return out
}

// takenFrom: the candidates check packets are taken from: kept (sameSite's),
// and in a family the other side knows no public address of its own in, all
// it named. It cannot tell the sites apart and sends to our private
// addresses; on one LAN its packets come from its own. Nothing is sent there
// before a packet with the attempt's key came.
func takenFrom(named, kept []Cand, public []string) []Cand {
	out := slices.Clone(kept)
	for _, c := range named {
		if a, err := netip.ParseAddrPort(c.Addr); err == nil && !slices.Contains(kept, c) && len(knownPublic(named, public, FamilyOf(a.Addr()))) == 0 {
			out = append(out, c)
		}
	}
	return out
}

// maxBirthdayPeers: the addresses a hard side's many sockets keep their
// filters open towards.
const maxBirthdayPeers = 2

// birthdayPeers: the other (easy) side's addresses of family its spray
// comes from: its mappings (srflx, map, manual) or a public host address;
// at most maxBirthdayPeers. Never its predictions or private host
// addresses. A mapping in a private range (a NAT behind another, a
// reflector on the same provider network) counts: theirs has been through
// sameSite, which keeps private addresses only when both sides look to be
// on one site or this side knows no public address of its own.
func birthdayPeers(theirs []Cand, family string) []*net.UDPAddr {
	var out []*net.UDPAddr
	for _, pass := range [][]string{{KindSrflx, KindMap}, {KindManual}, {KindHost}} {
		for _, c := range theirs {
			if len(out) == maxBirthdayPeers {
				return out
			}
			a, err := netip.ParseAddrPort(c.Addr)
			if err != nil || !slices.Contains(pass, c.Kind) || FamilyOf(a.Addr()) != family ||
				(c.Kind == KindHost && PrivateAddr(a.Addr())) {
				continue
			}
			ua := net.UDPAddrFromAddrPort(checkDst(a))
			if !slices.ContainsFunc(out, func(x *net.UDPAddr) bool { return x.AddrPort() == ua.AddrPort() }) {
				out = append(out, ua)
			}
		}
	}
	return out
}

// candAddrs: the candidates of family (already filtered) as UDP addresses.
func candAddrs(cands []Cand, family string) []*net.UDPAddr {
	var out []*net.UDPAddr
	for _, c := range cands {
		a, err := netip.ParseAddrPort(c.Addr)
		if err == nil && FamilyOf(a.Addr()) == family && a.Port() != 0 {
			out = append(out, net.UDPAddrFromAddrPort(netip.AddrPortFrom(a.Addr().Unmap(), a.Port())))
		}
	}
	return out
}

// candPorts: the candidates' addresses.
func candPorts(cands []Cand) []netip.AddrPort {
	var out []netip.AddrPort
	for _, c := range cands {
		if a, err := netip.ParseAddrPort(c.Addr); err == nil {
			out = append(out, checkDst(a))
		}
	}
	return out
}

// candIPs: the candidates' IPs (and extra, when valid), once each.
func candIPs(cands []Cand, extra ...netip.Addr) []netip.Addr {
	var out []netip.Addr
	add := func(ip netip.Addr) {
		ip = ip.Unmap().WithZone("")
		if ip.IsValid() && !slices.Contains(out, ip) {
			out = append(out, ip)
		}
	}
	for _, c := range cands {
		if a, err := netip.ParseAddrPort(c.Addr); err == nil {
			add(a.Addr())
		}
	}
	for _, ip := range extra {
		add(ip)
	}
	return out
}

// kindOf is the kind of the candidate at addr (""= none: a mapping the
// other side did not know, e.g. a NAT that rewrote the port).
func kindOf(cands []Cand, addr *net.UDPAddr) string {
	for _, c := range cands {
		a, err := netip.ParseAddrPort(c.Addr)
		if err == nil && checkDst(a) == checkDst(addr.AddrPort()) {
			return c.Kind
		}
	}
	return ""
}

// maxOpening: the destinations the target's own packets go to.
const maxOpening = 4

// openingDests: the initiator's candidates of family the target's own
// packets go to: its mappings (srflx, map), manual ones, then host ones,
// at most maxOpening (its NAT opens towards the address its checks come
// from: one of its mappings).
func openingDests(theirs []Cand, family string) []*net.UDPAddr {
	var out []*net.UDPAddr
	for _, kinds := range [][]string{{KindSrflx, KindMap}, {KindManual}, {KindHost, KindPredict}} {
		for _, c := range theirs {
			a, err := netip.ParseAddrPort(c.Addr)
			if len(out) == maxOpening || err != nil || !slices.Contains(kinds, c.Kind) || FamilyOf(a.Addr()) != family {
				continue
			}
			out = append(out, net.UDPAddrFromAddrPort(checkDst(a)))
		}
	}
	return out
}
