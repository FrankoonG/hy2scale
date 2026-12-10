package punch

import (
	"context"
	"net"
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
	// when Creds). The returned channel closes when the listener is done
	// (used or abandoned); Serve owns the sockets from then on.
	Serve func(socks []net.PacketConn, token string, req Msg, window time.Duration) (done <-chan struct{}, err error)
	// Creds: Serve also takes the initiator's own credentials.
	Creds bool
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
	token := RandToken()
	done, err := t.Serve(socks, token, req, window)
	if err != nil {
		for _, g := range kept {
			g.Close()
		}
		gt.logf("[punch] request from %q: listener: %v", req.From, err)
		return Reply{Reason: "server"}
	}
	pkt := CheckPacket(req.Nonce)
	for _, g := range kept {
		go Spray(g.Sock, candAddrs(req.Cands, g.Family), pkt, window, done)
	}
	go func() {
		<-done
		for _, g := range kept {
			g.Release()
		}
	}()
	gt.logf("[punch] %q → us: ours %v, theirs %v", req.From, cands, req.Cands)
	return Reply{OK: true, V: Version, Cands: cands, Token: token, Creds: t.Creds, Addr: legacyAddr,
		Symmetric: sym, NoReflector: noRefl && !sym}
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
	token := RandToken()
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
