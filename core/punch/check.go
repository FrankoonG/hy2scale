package punch

import (
	"bytes"
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"
)

// Check packets (protocol 3). Each one is a random-looking datagram of
// random length: a random salt, then a MAC over the direction, the
// destination address the sender sent it to and the salt, keyed from the
// attempt's nonce. The nonce only travels in signalling, so a packet can be
// neither read, forged nor moved to another destination by a party on the
// UDP path, and the two directions never carry the same bytes. The first
// byte has the QUIC long-header and fixed bits clear: a hy2 server owning
// the socket drops it on arrival.
//
// Protocol 2 sent the fixed magic "\0h2sp\x02" and the nonce in clear, the
// same in both directions; it is still spoken with older peers.

// Check packet directions (part of the MAC).
const (
	DirToTarget    byte = 1 // initiator → target
	DirToInitiator byte = 2 // target → initiator
	DirProbeBack   byte = 3 // reflector → prober (probe_back)
)

const (
	checkMAC    = 16
	checkMinLen = 24
	checkMaxLen = 56
)

// legacyCheck is the check packet of the one-mapping protocol (no nonce).
var legacyCheck = []byte{0, 'h', '2', 's', 'p'}

// checkV2 is the check packet of protocol 2: the magic and the nonce.
func checkV2(nonce []byte) []byte {
	return append(append(append([]byte(nil), legacyCheck...), 2), nonce...)
}

func isCheckV2(b []byte, nonce []byte) bool {
	return len(b) == len(legacyCheck)+1+len(nonce) && bytes.HasPrefix(b, legacyCheck) &&
		b[len(legacyCheck)] == 2 && bytes.Equal(b[len(legacyCheck)+1:], nonce)
}

// CheckKey keys the check packets of one attempt.
type CheckKey struct {
	k      [32]byte
	nonce  []byte
	legacy bool // protocol 2: the magic and the nonce in clear
}

// NewCheckKey is the key of the attempt marked by nonce (hex, as signalled).
// legacy: the packets of protocol 2 (older peers).
func NewCheckKey(nonce string, legacy bool) (*CheckKey, error) {
	nb, err := hex.DecodeString(nonce)
	if err != nil || len(nb) < 16 {
		return nil, errors.New("punch: bad nonce")
	}
	k, err := hkdf.Key(sha256.New, nb, nil, "hy2scale punch check 3", 32)
	if err != nil {
		return nil, err
	}
	return &CheckKey{k: [32]byte(k), nonce: nb, legacy: legacy}, nil
}

func checkDst(a netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(a.Addr().Unmap().WithZone(""), a.Port())
}

func (k *CheckKey) mac(dir byte, dst netip.AddrPort, salt []byte) []byte {
	m := hmac.New(sha256.New, k.k[:])
	ip := dst.Addr().As16()
	m.Write([]byte{dir})
	m.Write(ip[:])
	m.Write([]byte{byte(dst.Port() >> 8), byte(dst.Port())})
	m.Write(salt)
	return m.Sum(nil)[:checkMAC]
}

// Packet is a check packet of dir sent to dst (a birthday spray's: the hard
// side's IP with port 0, whichever port it goes to).
func (k *CheckKey) Packet(dir byte, dst netip.AddrPort) []byte {
	if k.legacy {
		return checkV2(k.nonce)
	}
	var n [1]byte
	rand.Read(n[:])
	size := checkMinLen + int(n[0])%(checkMaxLen-checkMinLen+1)
	pkt := make([]byte, size)
	salt := pkt[:size-checkMAC]
	rand.Read(salt)
	salt[0] &^= 0xc0 // not QUIC (long-header and fixed bits clear)
	copy(pkt[size-checkMAC:], k.mac(dir, checkDst(dst), salt))
	return pkt
}

// Verify reports whether b is a check packet of dir sent to one of to.
func (k *CheckKey) Verify(b []byte, dir byte, to []netip.AddrPort) bool {
	if k.legacy {
		return isCheckV2(b, k.nonce)
	}
	if len(b) < checkMinLen || len(b) > checkMaxLen || b[0]&0xc0 != 0 {
		return false
	}
	salt, sum := b[:len(b)-checkMAC], b[len(b)-checkMAC:]
	for _, dst := range to {
		if hmac.Equal(sum, k.mac(dir, checkDst(dst), salt)) {
			return true
		}
	}
	return false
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

// Spray sends a packet from sock to every address in to every 100 ms for
// window, or until stop closes.
func Spray(sock net.PacketConn, to []*net.UDPAddr, pkt Packets, window time.Duration, stop <-chan struct{}) {
	if len(to) == 0 {
		return
	}
	t := time.NewTicker(100 * time.Millisecond)
	defer t.Stop()
	end := time.Now().Add(window)
	for time.Now().Before(end) {
		for _, a := range to {
			sock.WriteTo(pkt(a), a)
		}
		select {
		case <-stop:
			return
		case <-t.C:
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
	if e.Key == nil {
		return -1, nil, errors.New("punch: no check key")
	}
	ctx, cancel := context.WithTimeout(ctx, window)
	defer cancel()
	type hit struct {
		i    int
		from *net.UDPAddr
	}
	won := make(chan hit, len(socks))
	var wg sync.WaitGroup
	for i, s := range socks {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 128)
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
				if !ok || !e.fromOK(ua.AddrPort().Addr()) || !e.Key.Verify(buf[:n], e.Dir, e.To) {
					continue
				}
				won <- hit{i, ua}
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
		return h.i, h.from, nil
	default:
		return -1, nil, ErrNoRoute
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

// FilterCands keeps the usable candidates of families (ip:port literals,
// never names: nothing is resolved), of a known kind, once each, at most
// MaxCands.
func FilterCands(in []Cand, families []string, allowLoopback bool) []Cand {
	var out []Cand
	seen := make(map[netip.AddrPort]bool)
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
		seen[a] = true
		out = append(out, Cand{Addr: a.String(), Kind: c.Kind})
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
