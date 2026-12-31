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
	// CertSHA256: the SHA-256 of the certificate the target's punched
	// listener presents, as its answer told (hex; "" = none told)
	CertSHA256 string
	stop       chan struct{}
	release    func()
	once       sync.Once
}

// Factory hands Sock to hysteria (no check packet goes out any more).
func (r *Result) Factory() hyclient.ConnFactory { return resultConn{r} }

type resultConn struct{ r *Result }

func (c resultConn) New(net.Addr) (net.PacketConn, error) {
	c.r.Stop()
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
	// Shapes: each attempt's checks take a shape picked at random
	// (UfragLens: pion's or libwebrtc's) when the target takes part; else
	// always pion's
	Shapes bool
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
		WindowMS: int(window / time.Millisecond), P: Version, Nonce: RandToken()}
	if in.Shapes {
		msg.Ufrag = PickUfragLen()
	}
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
		if g.Symmetric && !g.Has(KindMap) {
			sym = true
		}
		if g.Has(KindSrflx) || g.Has(KindMap) {
			noRefl = false
		}
	}
	msg.Public = unnamedPublic(gs)
	if len(msg.Cands) == 0 {
		closeAll(nil)
		if sym {
			return nil, ErrSymmetric
		}
		return nil, ErrNoReflector
	}
	var lastErr error = ErrNoPath
	answered := false
	for _, path := range req.Signal {
		if len(path) == 0 || path[len(path)-1] != req.Target {
			continue
		}
		rep, err := in.Call(ctx, path, msg, 45*time.Second)
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			// an older target, or, on a longer path, a node in between that
			// cannot reach the next one: another path may tell
			lastErr = ErrUnsupported
			if len(path) == 1 {
				break
			}
			continue
		}
		if err != nil {
			lastErr = fmt.Errorf("%w: %s: %w", ErrNoPath, strings.Join(path, "/"), err)
			continue
		}
		answered = true
		if !rep.OK {
			lastErr = fmt.Errorf("%s: target answered %q", PeerReason(rep), rep.Reason)
			break // the target's answer does not depend on the path
		}
		if req.RequireCreds && !rep.Creds {
			lastErr = ErrNoCreds
			break
		}
		if rep.V != Version {
			// an older target (its check packets had fixed bytes)
			lastErr = fmt.Errorf("%w: protocol %d", ErrUnsupported, rep.V)
			break
		}
		res, err := in.check(ctx, gs, msg, rep, window)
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
			lastErr = err
			break // the target answered: another path would not help
		}
		res.Token, res.Creds, res.Path = rep.Token, rep.Creds, strings.Join(path, "/")
		res.CertSHA256 = rep.CertSHA256
		in.logf("[punch] %s via %s: %s %s (%s), ours %v", req.Target, res.Path, res.Family, res.Addr, orKind(res.Kind), msg.Cands)
		return res, nil
	}
	closeAll(nil)
	if answered {
		lastErr = answeredError{lastErr}
	}
	return nil, lastErr
}

// answeredError is a failure after the target answered.
type answeredError struct{ error }

func (e answeredError) Unwrap() error { return e.error }

// Answered reports whether err, an error of Punch, came after the target
// answered the request: asking it again another way would tell the same.
// The kind of the error does not say so (ErrSymmetric can be either).
func Answered(err error) bool {
	var answered answeredError
	return errors.As(err, &answered)
}

func orKind(k string) string {
	if k == "" {
		return "prflx"
	}
	return k
}

// check runs the candidate checks with the target, and
// the birthday method when one side is hard. Only the target's signalled
// candidates are sprayed and taken a check packet from.
func (in *Initiator) check(ctx context.Context, gs []*Gathered, msg Msg, rep Reply, window time.Duration) (*Result, error) {
	// the attempt's shape: ours when the target took it (an older target:
	// pion's)
	ufrag := 0
	if rep.Ufrag == msg.Ufrag {
		ufrag = rep.Ufrag
	}
	key, err := NewCheckKeyUfrag(msg.Nonce, ufrag)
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
	named := FilterCands(rep.Cands, families, in.AllowLoopback)
	theirs := sameSite(named, rep.Public, gs, in.Site)
	taken := takenFrom(named, theirs, rep.Public)
	hardIP := func(h *Hard) netip.Addr {
		if h == nil || in.Birthday.Disable {
			return netip.Addr{}
		}
		a, err := netip.ParseAddr(h.IP)
		if err != nil || !UsableAddr(netip.AddrPortFrom(a, 1), in.AllowLoopback) {
			return netip.Addr{}
		}
		return a.Unmap().WithZone("")
	}
	// the target's: a private one (a NAT behind another) only when this side
	// knows no public address of its own, as with its candidates (sameSite)
	hardAt := hardIP(rep.Hard)
	for _, g := range gs {
		if hardAt.IsValid() && PrivateAddr(hardAt) && g.Family == FamilyOf(hardAt) && len(knownPublic(g.Cands, g.mappedIPs(), g.Family)) > 0 {
			hardAt = netip.Addr{}
		}
	}
	stop := make(chan struct{})
	pkt := key.packets(DirToTarget)
	var socks []net.PacketConn
	var fams []*Gathered
	for _, g := range gs {
		// a hard target names its private addresses only (its ports differ
		// per destination), one that knows no mapping may send to us
		to := candAddrs(theirs, g.Family)
		if len(to) == 0 && len(candAddrs(taken, g.Family)) == 0 && !(hardAt.IsValid() && FamilyOf(hardAt) == g.Family) {
			continue
		}
		socks = append(socks, g.Sock)
		fams = append(fams, g)
		if len(to) > 0 {
			go Spray(g.Sock, to, pkt, window, stop)
		}
	}
	famOf := func(a netip.Addr) *Gathered {
		for _, g := range fams {
			if g.Family == FamilyOf(a) {
				return g
			}
		}
		return nil
	}
	expect := Expect{Key: key, Dir: DirToInitiator, To: candPorts(msg.Cands), Answers: candPorts(theirs)}
	dur := in.Birthday.duration()
	var hard []net.PacketConn
	var hardFam *Gathered
	var targetHard netip.Addr
	switch {
	case in.Birthday.Disable:
	case rep.Hard != nil:
		// the target listens on many sockets: random ports of its address
		if a := hardAt; a.IsValid() {
			if g := famOf(a); g != nil {
				targetHard = a
				expect.Answers = append(expect.Answers, netip.AddrPortFrom(a, 0))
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
				go keepHard(hard, birthdayPeers(theirs, g.Family), key.packets(DirToTarget), dur, stop)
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
	expect.From = candIPs(taken, targetHard)
	all := append(append([]net.PacketConn(nil), socks...), hard...)
	i, from, answer, err := await(ctx, all, expect, window+time.Second)
	if err == nil {
		// no check goes out any more; the target is told to go (bound to
		// the address our checks were, or to where its packet came from)
		close(stop)
		switch {
		case answer.IsValid():
		case targetHard.IsValid() && from.AddrPort().Addr().Unmap() == targetHard:
			// one of a hard target's birthday sockets: it takes packets
			// bound to its address with port 0
			answer = netip.AddrPortFrom(targetHard, 0)
		default:
			answer = checkDst(from.AddrPort())
		}
		all[i].WriteTo(key.Packet(DirGo, answer), from)
	}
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
		res := &Result{Sock: sock, Addr: from, Family: hardFam.Family, Kind: KindBirthday,
			Ours: hardFam.Cands, Theirs: taken, stop: stop}
		res.once.Do(func() {}) // stopped already
		return res, nil
	}
	closeAllConns(hard, nil)
	win := fams[i]
	for _, g := range gs {
		if g != win {
			g.Close()
		}
	}
	kind := kindOf(taken, from)
	if kind == "" && targetHard.IsValid() && from.AddrPort().Addr().Unmap() == targetHard {
		kind = KindBirthday
	}
	res := &Result{Sock: win.Sock, Addr: from, Family: win.Family, Kind: kind,
		Ours: win.Cands, Theirs: taken, stop: stop, release: win.Release}
	res.once.Do(func() {}) // stopped already
	return res, nil
}
