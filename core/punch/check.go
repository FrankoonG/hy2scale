package punch

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"
)

// Check packets have the shape of QUIC v1 Initial packets, as a client and
// a server exchange them when a connection starts: long header, version 1,
// the client's with an 8-byte destination connection ID and no source one,
// the server's with no destination ID and a 4-byte source one (the lengths
// quic-go's client and server use), a 2-byte
// packet number counting up per destination, padded to the size quic-go
// gives its Initials (1252 bytes over IPv4, 1232 over IPv6), protected
// with the Initial keys their connection ID gives (RFC 9001 §5: whoever
// decrypts one sees PING and PADDING, a client probing a path). The
// connection ID is a MAC over the direction and the address the packet is
// bound to, keyed from the attempt's nonce: different for every
// destination, readable and forgeable by nobody without the nonce (which
// only travels in signalling). Nothing on the punched flow is short-header
// before its connection's Initial, and nothing is mirrored or sized from
// another packet.
//
// The exchange is a challenge and response: the initiator sends checks
// (its "Initials") paced as QUIC paces a probe; the target answers each
// from the socket it came to, and a little later than the initiator's
// first checks (never first on the flow) sends a few of its own to its
// best candidates to open its NAT. The initiator stops at the first
// answer, tells the target to go and dials; nothing more is sent.

// Check packet directions (part of the MAC).
const (
	DirToTarget    byte = 1 // initiator → target (checks)
	DirToInitiator byte = 2 // target → initiator (unsolicited: opening its NAT)
	DirGo          byte = 4 // initiator → target: the connection follows
	DirResponse    byte = 5 // target → initiator: the answer to a check
)

const (
	checkCID       = 8 // the initiator's (client) destination ID
	checkServerCID = 4 // the target's (server) source ID
	// the datagram sizes quic-go pads its Initials to
	checkSize4  = 1252
	checkSize6  = 1232
	checkMinLen = 1200
	checkMaxLen = checkSize4
)

// CheckKey keys the check packets of one attempt.
type CheckKey struct {
	k  [32]byte
	mu sync.Mutex
	pn map[string]uint16 // packet numbers by direction and destination
}

// NewCheckKey is the key of the attempt marked by nonce (hex, as signalled).
func NewCheckKey(nonce string) (*CheckKey, error) {
	nb, err := hex.DecodeString(nonce)
	if err != nil || len(nb) < 16 {
		return nil, errors.New("punch: bad nonce")
	}
	k, err := hkdf.Key(sha256.New, nb, nil, "hy2scale punch check 6", 32)
	if err != nil {
		return nil, err
	}
	return &CheckKey{k: [32]byte(k), pn: map[string]uint16{}}, nil
}

func checkDst(a netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(a.Addr().Unmap().WithZone(""), a.Port())
}

// cid: the connection ID of dir's packets bound to dst.
func (k *CheckKey) cid(dir byte, dst netip.AddrPort) []byte {
	dst = checkDst(dst)
	m := hmac.New(sha256.New, k.k[:])
	ip := dst.Addr().As16()
	m.Write([]byte{dir})
	m.Write(ip[:])
	m.Write([]byte{byte(dst.Port() >> 8), byte(dst.Port())})
	if toTarget(dir) {
		return m.Sum(nil)[:checkCID]
	}
	return m.Sum(nil)[:checkServerCID]
}

// toTarget: dir's packets go from the initiator (client-shaped).
func toTarget(dir byte) bool { return dir == DirToTarget || dir == DirGo }

// randN is a uniform random number in [0, n).
func randN(n int) int {
	var b [8]byte
	rand.Read(b[:])
	return int(binary.BigEndian.Uint64(b[:]) % uint64(n))
}

// QUIC v1 Initial protection (RFC 9001 §5.2).
var quicV1Salt = []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
	0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}

func quicLabel(secret []byte, label string, n int) []byte {
	full := "tls13 " + label
	info := binary.BigEndian.AppendUint16(nil, uint16(n))
	info = append(append(append(info, byte(len(full))), full...), 0)
	out, _ := hkdf.Expand(sha256.New, secret, string(info), n)
	return out
}

// initialSeal protects an Initial packet: hdr ends with its 2-byte packet
// number pn; payload is its frames.
func initialSeal(cid []byte, client bool, hdr []byte, pn uint16, payload []byte) []byte {
	prk, _ := hkdf.Extract(sha256.New, cid, quicV1Salt)
	label := "server in"
	if client {
		label = "client in"
	}
	secret := quicLabel(prk, label, 32)
	block, _ := aes.NewCipher(quicLabel(secret, "quic key", 16))
	aead, _ := cipher.NewGCM(block)
	iv := quicLabel(secret, "quic iv", 12)
	iv[10] ^= byte(pn >> 8)
	iv[11] ^= byte(pn)
	pkt := aead.Seal(hdr, iv, payload, hdr)
	hp, _ := aes.NewCipher(quicLabel(secret, "quic hp", 16))
	pnOff := len(hdr) - 2
	mask := make([]byte, 16)
	hp.Encrypt(mask, pkt[pnOff+4:pnOff+20])
	pkt[0] ^= mask[0] & 0x0f
	pkt[pnOff] ^= mask[1]
	pkt[pnOff+1] ^= mask[2]
	return pkt
}

// Packet is a check packet of dir bound to dst (a birthday spray's: the
// hard side's IP with port 0, whichever port it goes to).
func (k *CheckKey) Packet(dir byte, dst netip.AddrPort) []byte {
	dst = checkDst(dst)
	size := checkSize4
	if !dst.Addr().Is4() {
		size = checkSize6
	}
	id := k.cid(dir, dst)
	k.mu.Lock()
	slot := string(append([]byte{dir}, dst.String()...))
	pn := k.pn[slot]
	k.pn[slot] = pn + 1
	k.mu.Unlock()
	hdr := []byte{0xc1, 0, 0, 0, 1} // Initial, 2-byte packet number; version 1
	if toTarget(dir) {
		hdr = append(append(append(hdr, checkCID), id...), 0)
	} else {
		hdr = append(append(append(hdr, 0), checkServerCID), id...)
	}
	hdr = append(hdr, 0) // no token
	n := size - len(hdr) - 2 - 2 - 16
	length := n + 2 + 16
	hdr = append(hdr, 0x40|byte(length>>8), byte(length), byte(pn>>8), byte(pn))
	payload := make([]byte, n)
	payload[0] = 0x01 // PING; PADDING after
	return initialSeal(id, toTarget(dir), hdr, pn, payload)
}

// match returns the address of to that b, a check packet of dir, is bound
// to (ok = false: none, or not a check packet of this attempt).
func (k *CheckKey) match(b []byte, dir byte, to []netip.AddrPort) (netip.AddrPort, bool) {
	if len(b) < checkMinLen || len(b) > checkMaxLen || b[0]&0xf0 != 0xc0 || binary.BigEndian.Uint32(b[1:5]) != 1 {
		return netip.AddrPort{}, false
	}
	var id []byte
	switch {
	case toTarget(dir) && b[5] == checkCID && b[6+checkCID] == 0:
		id = b[6 : 6+checkCID]
	case !toTarget(dir) && b[5] == 0 && b[6] == checkServerCID:
		id = b[7 : 7+checkServerCID]
	default:
		return netip.AddrPort{}, false
	}
	for _, dst := range to {
		if hmac.Equal(id, k.cid(dir, dst)) {
			return checkDst(dst), true
		}
	}
	return netip.AddrPort{}, false
}

// Verify reports whether b is a check packet of dir bound to one of to.
func (k *CheckKey) Verify(b []byte, dir byte, to []netip.AddrPort) bool {
	_, ok := k.match(b, dir, to)
	return ok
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

// Check pacing, as QUIC paces a probe it gets no answer to: the first gap
// sprayFirstGap, each next one twice the last, at most sprayMaxGap.
const (
	sprayFirstGap = 100 * time.Millisecond
	sprayMaxGap   = time.Second
)

// jitter: d scaled by a random factor in [0.5, 1.5).
func jitter(d time.Duration) time.Duration {
	if d <= 1 {
		return d
	}
	return d/2 + time.Duration(randN(int(d)))
}

// Spray sends a packet from sock to every address in to, then again after
// about 100 ms, 200 ms, 400 ms ... at most a second apart (each gap jittered,
// the destinations in random order), for window or until stop closes.
func Spray(sock net.PacketConn, to []*net.UDPAddr, pkt Packets, window time.Duration, stop <-chan struct{}) {
	if len(to) == 0 {
		return
	}
	end := time.Now().Add(window)
	order := slices.Clone(to)
	gap := sprayFirstGap
	for time.Now().Before(end) {
		for i := len(order) - 1; i > 0; i-- {
			j := randN(i + 1)
			order[i], order[j] = order[j], order[i]
		}
		for _, a := range order {
			sock.WriteTo(pkt(a), a)
		}
		t := time.NewTimer(jitter(gap))
		gap = min(2*gap, sprayMaxGap)
		select {
		case <-stop:
			t.Stop()
			return
		case <-t.C:
		}
	}
}

// opening is the target's own packets towards the initiator's best
// candidates (openingDests): three, after the initiator's first checks are
// on their way (the target is never first on the flow), at about 0.3, 0.7
// and 1.5 s; its NAT then lets the initiator's checks in. The rest of the
// exchange is answers.
func opening(sock net.PacketConn, to []*net.UDPAddr, pkt Packets, stop <-chan struct{}) {
	last := time.Duration(0)
	for _, at := range []time.Duration{300 * time.Millisecond, 700 * time.Millisecond, 1500 * time.Millisecond} {
		at, last = jitter(at-last), at
		t := time.NewTimer(at)
		select {
		case <-stop:
			t.Stop()
			return
		case <-t.C:
		}
		order := slices.Clone(to)
		for i := len(order) - 1; i > 0; i-- {
			j := randN(i + 1)
			order[i], order[j] = order[j], order[i]
		}
		for _, a := range order {
			sock.WriteTo(pkt(a), a)
		}
	}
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
				if !e.Key.Verify(buf[:n], e.Dir, e.To) {
					if answer, ok = e.Key.match(buf[:n], DirResponse, e.Answers); !ok {
						continue
					}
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
// to one of to, from one of from) with one of the same size from the
// socket it came to, bound to the address the check was bound to. It
// returns the index of the socket the initiator then connects to (-1:
// window passed): a go packet came there, or another datagram from an
// address that sent a check (or a QUIC Initial's size from an expected
// IP), which is consumed (the connection's first packet is sent again).
// When it returns nothing reads the sockets any more.
func answering(ctx context.Context, socks []net.PacketConn, key *CheckKey, to []netip.AddrPort, from []netip.Addr, window time.Duration) int {
	ctx, cancel := context.WithTimeout(ctx, window)
	defer cancel()
	won := make(chan int, len(socks))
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
				if dst, ok := key.match(b, DirToTarget, to); ok {
					checked[ap] = true
					// at most one answer per 20 ms: the initiator paces its
					// checks, an answer is never more than a check
					if time.Since(last) >= 20*time.Millisecond {
						last = time.Now()
						s.WriteTo(key.Packet(DirResponse, dst), ua)
					}
					continue
				}
				_, isGo := key.match(b, DirGo, to)
				initial := n >= checkMinLen && b[0]&0xc0 == 0xc0
				if isGo || checked[ap] || initial {
					won <- i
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
	case i := <-won:
		return i
	default:
		return -1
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

// sameSite keeps the other side's private candidates (filtered) of a
// family only when both sides look to be on one site: they share a public
// address, or this side knows none of its own in that family (a network
// without reflectors). Packets for a request never go to the private
// networks of a site the requester is not on.
func sameSite(theirs []Cand, ours []*Gathered) []Cand {
	keep := map[string]bool{}
	for _, g := range ours {
		mine := publicIPs(g.Cands, g.Family)
		for _, m := range g.Mapped {
			if a, err := netip.ParseAddrPort(m); err == nil && !PrivateAddr(a.Addr()) && !slices.Contains(mine, a.Addr().Unmap()) {
				mine = append(mine, a.Addr().Unmap())
			}
		}
		keep[g.Family] = len(mine) == 0
		for _, ip := range publicIPs(theirs, g.Family) {
			if slices.Contains(mine, ip) {
				keep[g.Family] = true
			}
		}
	}
	var out []Cand
	for _, c := range theirs {
		if a, err := netip.ParseAddrPort(c.Addr); err == nil && PrivateAddr(a.Addr()) && !keep[FamilyOf(a.Addr())] {
			continue
		}
		out = append(out, c)
	}
	return out
}

// maxBirthdayPeers: the addresses a hard side's many sockets keep their
// filters open towards.
const maxBirthdayPeers = 2

// birthdayPeers: the other (easy) side's addresses of family its spray
// comes from: its mappings (srflx, map, manual) or a public host address;
// at most maxBirthdayPeers. Never its predictions or private addresses.
func birthdayPeers(theirs []Cand, family string) []*net.UDPAddr {
	var out []*net.UDPAddr
	for _, pass := range [][]string{{KindSrflx, KindMap}, {KindManual}, {KindHost}} {
		for _, c := range theirs {
			if len(out) == maxBirthdayPeers {
				return out
			}
			a, err := netip.ParseAddrPort(c.Addr)
			if err != nil || !slices.Contains(pass, c.Kind) || FamilyOf(a.Addr()) != family || PrivateAddr(a.Addr()) {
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
