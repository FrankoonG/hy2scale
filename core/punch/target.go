package punch

import (
	"context"
	"net"
	"net/netip"
	"time"
)

// Target answers punch requests: it gathers its candidates, serves hy2 for
// the initiator on its sockets and sends check packets to the initiator's
// candidates.
type Target struct {
	Gatherer
	Ctx context.Context // the service's lifetime (default Background)
	// Reflect serves the reflector requests on the same stream (nil: none).
	Reflect *Reflect
	// Accept decides a request: a non-empty answer refuses it (Reply.Why).
	Accept func(req Msg) (why string)
	// Reflectors lists this side's reflectors for a request: the
	// initiator's suggestions (req.Reflectors) first, never req.From.
	ReflectorsFor func(req Msg) []Reflector
	// Serve starts the hy2 listener for the initiator on socks (each one
	// family), accepting token once (or the initiator's own credentials
	// when Creds). token "" (a CredsOnly request): no token at all, only
	// the initiator's own credentials. The returned channel closes when the listener is done
	// (used or abandoned); Serve owns the sockets from then on.
	Serve func(socks []net.PacketConn, token string, req Msg, window time.Duration) (done <-chan struct{}, err error)
	// Creds: Serve also takes the initiator's own credentials.
	Creds bool
	// Birthday: this side's part in the birthday method.
	Birthday Birthday
	// Observed: the requester's address as the signalling stream shows it
	// (invalid: unknown). The birthday method sprays random ports of the
	// initiator's hard address only when it is this one: never an address
	// a request merely names.
	Observed netip.Addr
	// Gate bounds the requests served at once and their rate (nil: none);
	// Source and Key name the request's source and requester for it ("" =
	// unknown source; Key "" = the source alone). Key must be an identity
	// the caller authenticated, never a name the request merely carries
	// (req.From).
	Gate        *Gate
	Source, Key string
	// CertSHA256: the SHA-256 (hex) of the certificate Serve's listener
	// presents, told to the initiator to pin ("" = none).
	CertSHA256 string
}

// Handle serves one punch stream.
func (t *Target) Handle(stream net.Conn) {
	defer stream.Close()
	stream.SetDeadline(time.Now().Add(60 * time.Second))
	req, err := ReadMsg(stream)
	if err != nil {
		return
	}
	WriteReply(stream, t.Answer(req))
}

// maxLegacyMappings bounds the mappings of a one-mapping request.
const maxLegacyMappings = 8

// Answer answers one request (from a punch stream, or a signalling channel
// of the caller's own).
func (t *Target) Answer(req Msg) Reply {
	if t.Reflect != nil {
		if r, ok := t.Reflect.Serve(req); ok {
			return r
		}
	}
	if req.Op != "punch" {
		return Reply{Reason: "unknown_op"}
	}
	if t.Accept != nil {
		if why := t.Accept(req); why != "" {
			return Reply{Reason: ErrRefused.Error(), Why: why}
		}
	}
	if req.CredsOnly && !t.Creds {
		return Reply{Reason: ErrNoCreds.Error()}
	}
	// a malformed request takes nothing (no gate slot, no requester entry)
	var pr v2Request
	var legacyTo []*net.UDPAddr
	if req.V >= versionMagic {
		var ok bool
		if pr, ok = parseV2(req, t.AllowLoopback); !ok {
			return Reply{Reason: "bad_request"}
		}
	} else if legacyTo = parseLegacy(req, t.AllowLoopback); legacyTo == nil {
		return Reply{Reason: "bad_request"}
	}
	release := func() {}
	if t.Gate != nil {
		key := t.gateKey()
		rel, ok := t.Gate.Admit(t.Source, key)
		if !ok {
			t.logf("[punch] request from %q (%s, %s): over the limits", req.From, t.Source, key)
			return Reply{Reason: ErrRefused.Error(), Why: "busy"}
		}
		release = rel
	}
	window := Window(req.WindowMS)
	base := t.Ctx
	if base == nil {
		base = context.Background()
	}
	ctx, cancel := context.WithTimeout(base, 30*time.Second)
	defer cancel()
	gt := t.Gatherer
	if t.ReflectorsFor != nil {
		gt.Reflectors = t.ReflectorsFor(req)
	}
	var reply Reply
	var finished <-chan struct{}
	if req.V >= versionMagic {
		reply, finished = t.answerV2(ctx, &gt, req, pr, window)
	} else {
		reply, finished = t.answerLegacy(ctx, &gt, req, legacyTo, window)
	}
	if finished == nil {
		release()
	} else {
		go func() { <-finished; release() }()
	}
	return reply
}

// until closes when done closes or d passes, whichever first.
func until(done <-chan struct{}, d time.Duration) <-chan struct{} {
	out := make(chan struct{})
	go func() {
		defer close(out)
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-done:
		case <-t.C:
		}
	}()
	return out
}

// Window is a request's check window (WindowMS): at least MinWindow, at
// most 30 s (outside: the default 5 s).
func Window(ms int) time.Duration {
	w := time.Duration(ms) * time.Millisecond
	switch {
	case w <= 0 || w > 30*time.Second:
		return 5 * time.Second
	case w < MinWindow:
		return MinWindow
	}
	return w
}

// MinWindow is the shortest check window a target serves.
const MinWindow = time.Second

// v2Request is a checked request of protocol 2 or 3.
type v2Request struct {
	v      int
	fams   []string
	theirs []Cand
	key    *CheckKey
}

// parseV2 checks a request of protocol 2 or 3: a family with a usable
// candidate, a nonce.
func parseV2(req Msg, allowLoopback bool) (v2Request, bool) {
	p := v2Request{v: min(req.V, Version)}
	var fams []string
	for _, f := range req.Families {
		if (f == IPv4 || f == IPv6) && !contains(fams, f) {
			fams = append(fams, f)
		}
	}
	p.theirs = FilterCands(req.Cands, fams, allowLoopback)
	for _, f := range []string{IPv4, IPv6} {
		if contains(fams, f) && len(candAddrs(p.theirs, f)) > 0 {
			p.fams = append(p.fams, f)
		}
	}
	key, err := NewCheckKey(req.Nonce, p.v < Version)
	if len(p.fams) == 0 || err != nil {
		return p, false
	}
	p.key = key
	return p, true
}

// parseLegacy checks a request of the one-mapping protocol: the addresses
// to send to (nil: malformed).
func parseLegacy(req Msg, allowLoopback bool) []*net.UDPAddr {
	family := req.Family
	if family == "" {
		family = IPv4
	}
	if !ValidFamily(family) {
		return nil
	}
	var cs []Cand
	for _, m := range req.Mappings {
		if len(cs) == maxLegacyMappings {
			break
		}
		cs = append(cs, Cand{Addr: m, Kind: KindSrflx})
	}
	return candAddrs(FilterCands(cs, []string{family}, allowLoopback), family)
}

// answerV2 answers protocols 2 and 3 (candidates). finished closes when the
// attempt's sockets and packets are done with (nil: nothing started).
func (t *Target) answerV2(ctx context.Context, gt *Gatherer, req Msg, pr v2Request, window time.Duration) (Reply, <-chan struct{}) {
	v, fams, theirs, key := pr.v, pr.fams, pr.theirs, pr.key
	gs := gt.GatherAll(ctx, fams)
	var socks []net.PacketConn
	var cands []Cand
	var kept []*Gathered
	var gErr error
	legacyAddr := ""
	sym, noRefl := false, true
	for _, g := range gs {
		if g.Symmetric && !g.Has(KindMap) {
			sym = true
		}
		if g.Has(KindSrflx) || g.Has(KindMap) {
			noRefl = false
		}
		if len(g.Cands) == 0 {
			if gErr == nil {
				gErr = g.Err
			}
			g.Close()
			continue
		}
		if g.Symmetric && !g.Has(KindMap) && gErr == nil {
			gErr = ErrSymmetric
		}
		kept = append(kept, g)
		socks = append(socks, g.Sock)
		cands = append(cands, g.Cands...)
		if g.Family == req.Family && len(g.Mapped) > 0 {
			legacyAddr = g.Mapped[0]
		}
	}
	if len(kept) == 0 {
		if gErr == nil {
			gErr = ErrNoReflector
		}
		gt.logf("[punch] request from %q: no candidates: %v", req.From, gErr)
		return Reply{Reason: gErr.Error()}, nil
	}
	// their private addresses only when we look to be on their site
	theirs = sameSite(theirs, kept)
	reply := Reply{OK: true, V: v, Cands: cands, Creds: t.Creds, Addr: legacyAddr,
		Symmetric: sym, NoReflector: noRefl && !sym}
	if v >= Version {
		reply.CertSHA256 = t.CertSHA256
	}
	for _, g := range kept {
		if len(g.Mapped) > 0 {
			nat := g.NAT
			reply.NAT = &nat
			break
		}
	}
	famOf := func(f string) *Gathered {
		for _, g := range kept {
			if g.Family == f {
				return g
			}
		}
		return nil
	}
	bd := t.Birthday
	dur := bd.duration()
	// the birthday method, when one side is hard and both take part
	var sprayTo netip.Addr
	var spraySock net.PacketConn
	var hardFam *Gathered
	releaseBirthday := func() {}
	if req.Birthday && !bd.Disable {
		switch {
		case req.Hard != nil:
			// the initiator listens on many sockets: random ports of its
			// address, only the one its signalling comes from
			a, err := netip.ParseAddr(req.Hard.IP)
			a = a.Unmap().WithZone("")
			if err != nil || !t.Observed.IsValid() || a != t.Observed.Unmap().WithZone("") ||
				!UsableAddr(netip.AddrPortFrom(a, 1), gt.AllowLoopback) {
				gt.logf("[punch] %q: hard address %q is not the requester's (%v): no birthday spray", req.From, req.Hard.IP, t.Observed)
				break
			}
			if g := famOf(FamilyOf(a)); g != nil && !g.NAT.Hard() && t.admitBirthday(&releaseBirthday) {
				sprayTo, spraySock = a, g.Sock
				reply.Spray = true
			}
		case req.NAT == nil || !req.NAT.Hard():
			// we are hard, the initiator is not: many sockets of ours
			for _, g := range kept {
				if g.NAT.Random() && !g.NAT.CGNAT && len(g.Mapped) > 0 && len(birthdayPeers(theirs, g.Family)) > 0 {
					if ap, err := netip.ParseAddrPort(g.Mapped[0]); err == nil && t.admitBirthday(&releaseBirthday) {
						hardFam = g
						reply.Hard = &Hard{IP: ap.Addr().Unmap().String()}
					}
					break
				}
			}
		}
	}
	if reply.Spray || reply.Hard != nil {
		window = max(window, dur+2*time.Second)
	}
	token := ""
	if !req.CredsOnly {
		token = RandToken()
	}
	reply.Token = token
	done, err := t.Serve(socks, token, req, window)
	if err != nil {
		for _, g := range kept {
			g.Close()
		}
		releaseBirthday()
		gt.logf("[punch] request from %q: listener: %v", req.From, err)
		return Reply{Reason: "server"}, nil
	}
	pkt := key.packets(DirToInitiator)
	for _, g := range kept {
		go Spray(g.Sock, candAddrs(theirs, g.Family), pkt, window, done)
	}
	go func() {
		<-done
		for _, g := range kept {
			g.Release()
		}
	}()
	sprayed := until(done, window)
	if spraySock != nil {
		go func() {
			defer releaseBirthday()
			SprayRandom(spraySock, sprayTo.AsSlice(), key.packetsTo(DirToInitiator, netip.AddrPortFrom(sprayTo, 0)), bd.rate(), dur, done)
		}()
		gt.logf("[punch] %q is behind a hard NAT: spraying %s", req.From, sprayTo)
	}
	finished := sprayed
	if hardFam != nil {
		hardDone := t.hardListen(gt, hardFam, req, reply.Hard.IP, theirs, key, token, window)
		finished = both(sprayed, hardDone)
		go func() { <-hardDone; releaseBirthday() }()
	} else if spraySock == nil {
		releaseBirthday()
	}
	gt.logf("[punch] %q → us: ours %v, theirs %v", req.From, cands, theirs)
	return reply, finished
}

// admitBirthday takes a birthday slot of the gate (none: always).
func (t *Target) admitBirthday(release *func()) bool {
	if t.Gate == nil {
		return true
	}
	rel, ok := t.Gate.AdmitBirthday(t.gateKey())
	if ok {
		*release = rel
	}
	return ok
}

// gateKey: the requester as the gate knows it (Key, else the source).
func (t *Target) gateKey() string {
	if t.Key != "" {
		return t.Key
	}
	return t.Source
}

// both closes when a and b have.
func both(a, b <-chan struct{}) <-chan struct{} {
	out := make(chan struct{})
	go func() {
		<-a
		<-b
		close(out)
	}()
	return out
}

// hardListen opens the birthday sockets of a hard target: each keeps its
// filter open towards the initiator's candidates; the first that receives
// the initiator's random-port spray is served and answers with check
// packets, so the initiator learns its mapping. The returned channel closes
// when the birthday sockets are done with.
func (t *Target) hardListen(gt *Gatherer, g *Gathered, req Msg, hardIP string, theirs []Cand, key *CheckKey, token string, window time.Duration) <-chan struct{} {
	listen := gt.Listen
	if listen == nil {
		listen = DefaultListen
	}
	bd := t.Birthday
	dur := bd.duration()
	hard := openHard(listen, Network(g.Family), bd.sockets())
	gt.logf("[punch] %q: behind a hard NAT: %d sockets for the birthday method", req.From, len(hard))
	stop := make(chan struct{})
	// only towards the easy side's mappings, never its other candidates
	go keepHard(hard, birthdayPeers(theirs, g.Family), key.packets(DirToInitiator), dur, stop)
	base := t.Ctx
	if base == nil {
		base = context.Background()
	}
	ip, _ := netip.ParseAddr(hardIP)
	expect := Expect{Key: key, Dir: DirToTarget, To: append(candPorts(g.Cands), netip.AddrPortFrom(ip, 0)),
		From: candIPs(theirs)}
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		i, from, err := Await(base, hard, expect, dur+2*time.Second)
		close(stop)
		if err != nil {
			closeAllConns(hard, nil)
			return
		}
		sock := hard[i]
		closeAllConns(hard, sock)
		done, err := t.Serve([]net.PacketConn{sock}, token, req, window)
		if err != nil {
			sock.Close()
			return
		}
		gt.logf("[punch] %q: birthday hit from %s", req.From, from)
		Spray(sock, []*net.UDPAddr{from}, key.packets(DirToInitiator), 5*time.Second, done)
	}()
	return finished
}

// answerLegacy answers an initiator of the one-mapping protocol.
func (t *Target) answerLegacy(ctx context.Context, gt *Gatherer, req Msg, to []*net.UDPAddr, window time.Duration) (Reply, <-chan struct{}) {
	family := req.Family
	if family == "" {
		family = IPv4
	}
	g, err := gt.Gather(ctx, family)
	if err != nil {
		gt.logf("[punch] request from %q: socket: %v", req.From, err)
		return Reply{Reason: "bind"}, nil
	}
	switch {
	case g.Symmetric:
		g.Close()
		return Reply{Reason: ErrSymmetric.Error()}, nil
	case len(g.Mapped) == 0:
		g.Close()
		return Reply{Reason: ErrNoReflector.Error()}, nil
	}
	token := ""
	if !req.CredsOnly {
		token = RandToken()
	}
	done, err := t.Serve([]net.PacketConn{g.Sock}, token, req, window)
	if err != nil {
		g.Close()
		return Reply{Reason: "server"}, nil
	}
	go Spray(g.Sock, to, Fixed(legacyCheck), window, done)
	go func() { <-done; g.Release() }()
	gt.logf("[punch] %q → us (one mapping): ours %s, theirs %v", req.From, g.Mapped[0], req.Mappings)
	return Reply{OK: true, Addr: g.Mapped[0], Token: token, Creds: t.Creds}, until(done, window)
}

func contains(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}
