package punch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	hyclient "github.com/apernet/hysteria/core/v2/client"
)

// Request is one punch towards a target.
type Request struct {
	Target string
	// Signal: mesh paths to the target's punch handler, in fallback order
	// (each ends at the target).
	Signal [][]string
	// TargetReflectors: the target's peers it should probe with first.
	TargetReflectors []string
	// Family: "" = IPv4 and IPv6 at once; IPv4 / IPv6 = only that one.
	Family string
	// Window: how long check packets are sent (default 5 s).
	Window time.Duration
	// RequireCreds: fail with ErrNoCreds when the target only takes its
	// one-time token (that login makes the initiator a full peer of the
	// target).
	RequireCreds bool
}

// Result is a punched path: dial QUIC from Sock to Addr (Factory hands
// the socket to hysteria), logging in with Token or, when Creds, the
// initiator's own credentials.
type Result struct {
	Sock   net.PacketConn
	Addr   *net.UDPAddr
	Token  string
	Creds  bool
	Family string
	Kind   string // the target candidate's kind ("" = learnt from its packets)
	Path   string // the signalling path that answered
	Ours   []Cand
	Theirs []Cand
	Legacy bool // the target speaks the one-mapping protocol
	// CertSHA256: the SHA-256 of the certificate the target's punched
	// listener presents, as its answer told (hex; "" = an older target)
	CertSHA256 string
	stop       chan struct{}
	release    func()
	once       sync.Once
}

// Factory hands Sock to hysteria; the check packets end 3 s after (the
// handshake is under way by then).
func (r *Result) Factory() hyclient.ConnFactory { return resultConn{r} }

type resultConn struct{ r *Result }

func (c resultConn) New(net.Addr) (net.PacketConn, error) {
	go func() { time.Sleep(3 * time.Second); c.r.Stop() }()
	return c.r.Sock, nil
}

// Stop ends the check packets.
func (r *Result) Stop() {
	r.once.Do(func() { close(r.stop) })
}

// Release ends the port mapping of the punched socket (call when the
// connection over it is gone). The socket is the connection's to close.
func (r *Result) Release() {
	r.Stop()
	if r.release != nil {
		r.release()
		r.release = nil
	}
}

// Close releases the path without using it: stops, releases, closes Sock.
func (r *Result) Close() {
	r.Release()
	r.Sock.Close()
}

// Initiator punches towards targets.
type Initiator struct {
	Name string // sent as From
	Gatherer
	Birthday Birthday
}

// Punch gathers this side's candidates, signals the target along the
// first working path and finds the candidate pair that works.
func (in *Initiator) Punch(ctx context.Context, req Request) (*Result, error) {
	if !ValidFamily(req.Family) {
		return nil, fmt.Errorf("%w: family %q", ErrNoPath, req.Family)
	}
	window := req.Window
	if window <= 0 {
		window = 5 * time.Second
	}
	gs := in.GatherAll(ctx, Families(req.Family))
	if len(gs) == 0 {
		return nil, fmt.Errorf("%w: no socket", ErrNoReflector)
	}
	closeAll := func(keep *Gathered) {
		for _, g := range gs {
			if g != keep {
				g.Close()
			}
		}
	}
	msg := Msg{Op: "punch", From: in.Name, Reflectors: req.TargetReflectors,
		WindowMS: int(window / time.Millisecond), V: Version, Nonce: RandToken()}
	// this side's state for the reason when nothing answers: a mapping
	// depending on the destination, or no family told its mapping
	sym, noRefl := false, true
	msg.Birthday = !in.Birthday.Disable
	for _, g := range gs {
		msg.Families = append(msg.Families, g.Family)
		msg.Cands = append(msg.Cands, g.Cands...)
		if msg.NAT == nil && len(g.Mapped) > 0 {
			nat := g.NAT
			msg.NAT = &nat
		}
		// behind a hard, unpredictable NAT: offer the birthday method
		// (never behind a carrier-grade NAT: its port quota)
		if msg.Birthday && msg.Hard == nil && g.NAT.Random() && !g.NAT.CGNAT && len(g.Mapped) > 0 {
			if host, _, err := net.SplitHostPort(g.Mapped[0]); err == nil {
				msg.Hard = &Hard{IP: host}
			}
		}
		// an older target: one family, its reflector mappings
		if msg.Family == "" && len(g.Mapped) > 0 && !g.Symmetric {
			msg.Mappings, msg.Family = g.Mapped, g.Family
		}
		if g.Symmetric && !g.Has(KindMap) {
			sym = true
		}
		if g.Has(KindSrflx) || g.Has(KindMap) {
			noRefl = false
		}
	}
	if len(msg.Cands) == 0 {
		closeAll(nil)
		if sym {
			return nil, ErrSymmetric
		}
		return nil, ErrNoReflector
	}
	var lastErr error = ErrNoPath
	for _, path := range req.Signal {
		if len(path) == 0 || path[len(path)-1] != req.Target {
			continue
		}
		rep, err := in.Call(ctx, path, msg, 45*time.Second)
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			lastErr = ErrUnsupported
			break
		}
		if err != nil {
			lastErr = fmt.Errorf("%w: %s: %v", ErrNoPath, strings.Join(path, "/"), err)
			continue
		}
		if !rep.OK {
			lastErr = fmt.Errorf("%s: target answered %q", PeerReason(rep), rep.Reason)
			break // the target's answer does not depend on the path
		}
		if req.RequireCreds && !rep.Creds {
			lastErr = ErrNoCreds
			break
		}
		var res *Result
		if rep.V >= versionMagic {
			res, err = in.check(ctx, gs, msg, rep, window)
			if err != nil {
				// the status code names the likely cause: a symmetric NAT
				// (the target's, then ours), then a missing reflector
				switch {
				case rep.Symmetric:
					err = fmt.Errorf("peer_symmetric: %v", err)
				case sym:
					err = fmt.Errorf("%w: %v", ErrSymmetric, err)
				case rep.NoReflector:
					err = fmt.Errorf("peer_no_reflector: %v", err)
				case noRefl:
					err = fmt.Errorf("%w: %v", ErrNoReflector, err)
				}
			}
		} else {
			res, err = in.legacy(gs, msg, rep, window)
		}
		if err != nil {
			lastErr = err
			break // the target answered: another path would not help
		}
		res.Token, res.Creds, res.Path = rep.Token, rep.Creds, strings.Join(path, "/")
		if rep.V >= Version {
			res.CertSHA256 = rep.CertSHA256
		}
		in.logf("[punch] %s via %s: %s %s (%s), ours %v", req.Target, res.Path, res.Family, res.Addr, orKind(res.Kind), msg.Cands)
		return res, nil
	}
	closeAll(nil)
	return nil, lastErr
}

func orKind(k string) string {
	if k == "" {
		return "prflx"
	}
	return k
}

// check runs the candidate checks with a target of protocol 2 or 3, and
// the birthday method when one side is hard. Only the target's signalled
// candidates are sprayed and taken a check packet from.
func (in *Initiator) check(ctx context.Context, gs []*Gathered, msg Msg, rep Reply, window time.Duration) (*Result, error) {
	key, err := NewCheckKey(msg.Nonce, rep.V < Version)
	if err != nil {
		for _, g := range gs {
			g.Close()
		}
		return nil, err
	}
	var families []string
	for _, g := range gs {
		families = append(families, g.Family)
	}
	// a target's private addresses only when it looks to be on our site
	theirs := sameSite(FilterCands(rep.Cands, families, in.AllowLoopback), gs)
	stop := make(chan struct{})
	pkt := key.packets(DirToTarget)
	var socks []net.PacketConn
	var fams []*Gathered
	for _, g := range gs {
		to := candAddrs(theirs, g.Family)
		if len(to) == 0 {
			continue
		}
		socks = append(socks, g.Sock)
		fams = append(fams, g)
		go Spray(g.Sock, to, pkt, window, stop)
	}
	famOf := func(a netip.Addr) *Gathered {
		for _, g := range fams {
			if g.Family == FamilyOf(a) {
				return g
			}
		}
		return nil
	}
	hardIP := func(h *Hard) netip.Addr {
		if h == nil {
			return netip.Addr{}
		}
		a, err := netip.ParseAddr(h.IP)
		if err != nil || !UsableAddr(netip.AddrPortFrom(a, 1), in.AllowLoopback) {
			return netip.Addr{}
		}
		return a.Unmap().WithZone("")
	}
	expect := Expect{Key: key, Dir: DirToInitiator, To: candPorts(msg.Cands)}
	dur := in.Birthday.duration()
	var hard []net.PacketConn
	var hardFam *Gathered
	var targetHard netip.Addr
	switch {
	case in.Birthday.Disable:
	case rep.Hard != nil:
		// the target listens on many sockets: random ports of its address
		if a := hardIP(rep.Hard); a.IsValid() {
			if g := famOf(a); g != nil {
				targetHard = a
				go SprayRandom(g.Sock, a.AsSlice(), key.packetsTo(DirToTarget, netip.AddrPortFrom(a, 0)), in.Birthday.rate(), dur, stop)
				window = max(window, dur+2*time.Second)
				in.logf("[punch] the target is behind a hard NAT: spraying %s", a)
			}
		}
	case rep.Spray && msg.Hard != nil:
		// we are hard and the target sprays our address: many sockets,
		// each opening its filter towards the target
		if a := hardIP(msg.Hard); a.IsValid() {
			if g := famOf(a); g != nil {
				listen := in.Listen
				if listen == nil {
					listen = DefaultListen
				}
				hard = openHard(listen, Network(g.Family), in.Birthday.sockets())
				hardFam = g
				expect.To = append(expect.To, netip.AddrPortFrom(a, 0))
				go keepHard(hard, birthdayPeers(theirs, g.Family), pkt, dur, stop)
				window = max(window, dur+2*time.Second)
				in.logf("[punch] behind a hard NAT: %d sockets for the birthday method", len(hard))
			}
		}
	}
	if len(socks) == 0 {
		for _, g := range gs {
			g.Close()
		}
		close(stop)
		return nil, fmt.Errorf("%w: no common family", ErrNoRoute)
	}
	expect.From = candIPs(theirs, targetHard)
	all := append(append([]net.PacketConn(nil), socks...), hard...)
	i, from, err := Await(ctx, all, expect, window+time.Second)
	if err != nil {
		close(stop)
		closeAllConns(hard, nil)
		for _, g := range gs {
			g.Close()
		}
		return nil, err
	}
	if i >= len(socks) {
		// one of the birthday sockets
		sock := all[i]
		closeAllConns(hard, sock)
		for _, g := range gs {
			g.Close()
		}
		return &Result{Sock: sock, Addr: from, Family: hardFam.Family, Kind: KindBirthday,
			Ours: hardFam.Cands, Theirs: theirs, stop: stop}, nil
	}
	closeAllConns(hard, nil)
	win := fams[i]
	for _, g := range gs {
		if g != win {
			g.Close()
		}
	}
	kind := kindOf(theirs, from)
	if kind == "" && targetHard.IsValid() && from.AddrPort().Addr().Unmap() == targetHard {
		kind = KindBirthday
	}
	// the other families' check packets stop with stop: they go to
	// sockets now closed
	return &Result{Sock: win.Sock, Addr: from, Family: win.Family, Kind: kind,
		Ours: win.Cands, Theirs: theirs, stop: stop, release: win.Release}, nil
}

// legacy punches an older target: its one mapping in msg.Family.
func (in *Initiator) legacy(gs []*Gathered, msg Msg, rep Reply, window time.Duration) (*Result, error) {
	var win *Gathered
	for _, g := range gs {
		if g.Family == msg.Family {
			win = g
		}
	}
	for _, g := range gs {
		if g != win {
			g.Close()
		}
	}
	if win == nil {
		return nil, fmt.Errorf("%w: no mapping for an older target", ErrNoReflector)
	}
	ap, err := netip.ParseAddrPort(rep.Addr)
	if err != nil || FamilyOf(ap.Addr()) != win.Family || !UsableAddr(ap, in.AllowLoopback) {
		win.Close()
		return nil, fmt.Errorf("bad mapping %q", rep.Addr)
	}
	theirs := net.UDPAddrFromAddrPort(checkDst(ap))
	stop := make(chan struct{})
	go Spray(win.Sock, []*net.UDPAddr{theirs}, Fixed(legacyCheck), window, stop)
	time.Sleep(300 * time.Millisecond) // let the crossing packets open both filters
	return &Result{Sock: win.Sock, Addr: theirs, Family: win.Family, Kind: KindSrflx, Legacy: true,
		Ours: win.Cands, Theirs: []Cand{{Addr: rep.Addr, Kind: KindSrflx}}, stop: stop, release: win.Release}, nil
}
