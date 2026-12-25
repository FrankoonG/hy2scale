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
	window := time.Duration(req.WindowMS) * time.Millisecond
	if window <= 0 || window > 30*time.Second {
		window = 5 * time.Second
	}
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
	if req.V >= 2 {
		return t.answerV2(ctx, &gt, req, window)
	}
	return t.answerLegacy(ctx, &gt, req, window)
}

func (t *Target) answerV2(ctx context.Context, gt *Gatherer, req Msg, window time.Duration) Reply {
	var fams []string
	for _, f := range req.Families {
		if (f == IPv4 || f == IPv6) && len(candAddrs(req.Cands, f)) > 0 && !contains(fams, f) {
			fams = append(fams, f)
		}
	}
	if len(fams) == 0 || req.Nonce == "" {
		return Reply{Reason: "bad_request"}
	}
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
		return Reply{Reason: gErr.Error()}
	}
	reply := Reply{OK: true, V: Version, Cands: cands, Creds: t.Creds, Addr: legacyAddr,
		Symmetric: sym, NoReflector: noRefl && !sym}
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
	pkt := CheckPacket(req.Nonce)
	// the birthday method, when one side is hard and both take part
	var sprayTo net.IP
	var spraySock net.PacketConn
	var hardFam *Gathered
	if req.Birthday && !bd.Disable {
		switch {
		case req.Hard != nil:
			// the initiator listens on many sockets: random ports of its address
			if a, err := netip.ParseAddr(req.Hard.IP); err == nil {
				if g := famOf(FamilyOf(a)); g != nil && !g.NAT.Hard() {
					sprayTo, spraySock = net.ParseIP(req.Hard.IP), g.Sock
					reply.Spray = true
				}
			}
		case req.NAT == nil || !req.NAT.Hard():
			// we are hard, the initiator is not: many sockets of ours
			for _, g := range kept {
				if g.NAT.Random() && !g.NAT.CGNAT && len(g.Mapped) > 0 && len(candAddrs(req.Cands, g.Family)) > 0 {
					if host, _, err := net.SplitHostPort(g.Mapped[0]); err == nil {
						hardFam = g
						reply.Hard = &Hard{IP: host}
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
		gt.logf("[punch] request from %q: listener: %v", req.From, err)
		return Reply{Reason: "server"}
	}
	for _, g := range kept {
		go Spray(g.Sock, candAddrs(req.Cands, g.Family), pkt, window, done)
	}
	go func() {
		<-done
		for _, g := range kept {
			g.Release()
		}
	}()
	if spraySock != nil {
		go SprayRandom(spraySock, sprayTo, pkt, bd.rate(), dur, done)
		gt.logf("[punch] %q is behind a hard NAT: spraying %s", req.From, sprayTo)
	}
	if hardFam != nil {
		t.hardListen(gt, hardFam, req, token, pkt, window)
	}
	gt.logf("[punch] %q → us: ours %v, theirs %v", req.From, cands, req.Cands)
	return reply
}

// hardListen opens the birthday sockets of a hard target: each keeps its
// filter open towards the initiator's candidates; the first that receives
// the initiator's random-port spray is served and answers with check
// packets, so the initiator learns its mapping.
func (t *Target) hardListen(gt *Gatherer, g *Gathered, req Msg, token string, pkt []byte, window time.Duration) {
	listen := gt.Listen
	if listen == nil {
		listen = DefaultListen
	}
	bd := t.Birthday
	dur := bd.duration()
	hard := openHard(listen, Network(g.Family), bd.sockets())
	gt.logf("[punch] %q: behind a hard NAT: %d sockets for the birthday method", req.From, len(hard))
	stop := make(chan struct{})
	go keepHard(hard, candAddrs(req.Cands, g.Family), pkt, dur, stop)
	base := t.Ctx
	if base == nil {
		base = context.Background()
	}
	go func() {
		i, from, err := Await(base, hard, req.Nonce, dur+2*time.Second)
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
		Spray(sock, []*net.UDPAddr{from}, pkt, 5*time.Second, done)
	}()
}

// answerLegacy answers an initiator of the one-mapping protocol.
func (t *Target) answerLegacy(ctx context.Context, gt *Gatherer, req Msg, window time.Duration) Reply {
	family := req.Family
	if family == "" {
		family = IPv4
	}
	if !ValidFamily(family) {
		return Reply{Reason: "bad_request"}
	}
	to := candAddrs(func() []Cand {
		var cs []Cand
		for _, m := range req.Mappings {
			cs = append(cs, Cand{Addr: m})
		}
		return cs
	}(), family)
	if len(to) == 0 {
		return Reply{Reason: "bad_request"}
	}
	g, err := gt.Gather(ctx, family)
	if err != nil {
		gt.logf("[punch] request from %q: socket: %v", req.From, err)
		return Reply{Reason: "bind"}
	}
	switch {
	case g.Symmetric:
		g.Close()
		return Reply{Reason: ErrSymmetric.Error()}
	case len(g.Mapped) == 0:
		g.Close()
		return Reply{Reason: ErrNoReflector.Error()}
	}
	token := ""
	if !req.CredsOnly {
		token = RandToken()
	}
	done, err := t.Serve([]net.PacketConn{g.Sock}, token, req, window)
	if err != nil {
		g.Close()
		return Reply{Reason: "server"}
	}
	go Spray(g.Sock, to, legacyCheck, window, done)
	go func() { <-done; g.Release() }()
	gt.logf("[punch] %q → us (one mapping): ours %s, theirs %v", req.From, g.Mapped[0], req.Mappings)
	return Reply{OK: true, Addr: g.Mapped[0], Token: token, Creds: t.Creds}
}

func contains(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}
