package punch

import (
	"context"
	"net"
	"net/netip"
	"strings"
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
	// Serve starts the hy2 listener for the initiator on socks (one socket:
	// the one its connection is starting to), accepting token once (or the
	// initiator's own credentials when Creds). token "" (a CredsOnly
	// request): no token at all, only the initiator's own credentials.
	// Called only once the initiator's connection starts (nothing listens
	// before: a socket nobody comes to is closed at the window's end). The
	// returned channel closes when the listener is done (used or
	// abandoned); Serve owns the sockets from then on.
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
	// ObservedStamped: Observed is a relay's stamp, not the address of the
	// requester's own stream: attempts towards it have a rate of their own
	// (Gate.BirthdayToEvery).
	ObservedStamped bool
	// Gate bounds the requests served at once and their rate (nil: none);
	// Source and Key name the request's source and requester for it ("" =
	// unknown source; Key "" = the source alone). Key must be an identity
	// the caller authenticated, never a name the request merely carries
	// (req.From).
	Gate        *Gate
	Source, Key string
	// KeyGroup: the group Key belongs to for the gate (Gate.AdmitIn; "" =
	// KeyGroup(Key)). The caller names it from the identity it
	// authenticated (the peer the request came from), never from a name.
	KeyGroup string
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

// Answer answers one request (from a punch stream, or a signalling channel
// of the caller's own).
func (t *Target) Answer(req Msg) Reply {
	if t.Reflect != nil {
		if IsReflectOp(req.Op) && t.Gate != nil && !t.Gate.AdmitReflectIn(t.gateKey(), t.keyGroup()) {
			return Reply{Reason: ErrRefused.Error(), Why: "busy"}
		}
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
	// (an initiator of an older protocol is told so: its check packets
	// have another shape)
	if req.P != Version && req.V != Version {
		return Reply{Reason: "bad_request", Why: "version"}
	}
	pr, ok := parseV2(req, t.AllowLoopback)
	if !ok {
		return Reply{Reason: "bad_request"}
	}
	release := func() {}
	if t.Gate != nil {
		key := t.gateKey()
		rel, ok := t.Gate.AdmitIn(t.Source, key, t.keyGroup())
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
	reply, finished := t.answer(ctx, &gt, req, pr, window)
	if finished == nil {
		release()
	} else {
		go func() { <-finished; release() }()
	}
	return reply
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

// v2Request is a checked request.
type v2Request struct {
	fams   []string
	theirs []Cand
	key    *CheckKey
	ufrag  int // the attempt's shape when we took the initiator's (Reply.Ufrag)
}

// parseV2 checks a request: a family with a usable candidate, a nonce.
func parseV2(req Msg, allowLoopback bool) (v2Request, bool) {
	var p v2Request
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
	// the shape the initiator picked for the attempt (none named: pion's)
	if ValidUfragLen(req.Ufrag) {
		p.ufrag = req.Ufrag
	}
	key, err := NewCheckKeyUfrag(req.Nonce, p.ufrag)
	if len(p.fams) == 0 || err != nil {
		return p, false
	}
	p.key = key
	return p, true
}

// answer answers a checked request. finished closes when the attempt's
// sockets and packets are done with (nil: nothing started).
func (t *Target) answer(ctx context.Context, gt *Gatherer, req Msg, pr v2Request, window time.Duration) (Reply, <-chan struct{}) {
	fams, theirs, key := pr.fams, pr.theirs, pr.key
	gs := gt.GatherAll(ctx, fams)
	var socks []net.PacketConn
	var cands []Cand
	var kept []*Gathered
	var gErr error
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
	}
	if len(kept) == 0 {
		if gErr == nil {
			gErr = ErrNoReflector
		}
		gt.logf("[punch] request from %q: no candidates: %v", req.From, gErr)
		return Reply{Reason: gErr.Error()}, nil
	}
	// their private addresses only when we look to be on their site
	named := theirs
	theirs = sameSite(named, req.Public, kept, gt.Site)
	reply := Reply{OK: true, V: Version, Cands: cands, Creds: t.Creds,
		Symmetric: sym, NoReflector: noRefl && !sym, CertSHA256: t.CertSHA256, Ufrag: pr.ufrag, Public: unnamedPublic(kept)}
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
	var hardPeers []*net.UDPAddr
	releaseBirthday := func(BirthdayDone) {}
	// a stamped address has a rate of its own
	var stampedTo netip.Addr
	if t.ObservedStamped {
		stampedTo = t.Observed
	}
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
			if g := famOf(FamilyOf(a)); g != nil && !g.NAT.Hard() && t.admitBirthday(&releaseBirthday, sprayPorts(bd.rate(), dur), stampedTo) {
				sprayTo, spraySock = a, g.Sock
				reply.Spray = true
			}
		case req.NAT == nil || !req.NAT.Hard():
			// we are hard, the initiator is not: many sockets of ours, each
			// sending to the initiator's mapping, only at the address its
			// signalling comes from (never addresses a request merely names)
			for _, g := range kept {
				if !g.NAT.Random() || g.NAT.CGNAT || len(g.Mapped) == 0 {
					continue
				}
				var peers []*net.UDPAddr
				for _, a := range birthdayPeers(theirs, g.Family) {
					if t.Observed.IsValid() && a.AddrPort().Addr().Unmap() == t.Observed.Unmap().WithZone("") {
						peers = append(peers, a)
					}
				}
				if len(peers) == 0 {
					gt.logf("[punch] %q: no mapping at the requester's address (%v): no birthday sockets", req.From, t.Observed)
					break
				}
				if ap, err := netip.ParseAddrPort(g.Mapped[0]); err == nil && t.admitBirthday(&releaseBirthday, bd.sockets()*len(peers), stampedTo) {
					hardFam, hardPeers = g, peers
					reply.Hard = &Hard{IP: ap.Addr().Unmap().String()}
				}
				break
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
	base := t.Ctx
	if base == nil {
		base = context.Background()
	}
	// until the initiator's connection starts: a few packets of ours to open
	// our NAT, answers to its checks; the birthday method's spray or sockets
	stop := make(chan struct{})
	for _, g := range kept {
		go opening(g.Sock, openingDests(theirs, g.Family), key.packets(DirToInitiator), stop)
	}
	sprayed := make(chan int, 1)
	if spraySock != nil {
		go func() {
			sprayed <- SprayRandom(spraySock, sprayTo.AsSlice(), key.packetsTo(DirToInitiator, netip.AddrPortFrom(sprayTo, 0)), bd.rate(), dur, stop)
		}()
		gt.logf("[punch] %q is behind a hard NAT: spraying %s", req.From, sprayTo)
	} else {
		sprayed <- -1
	}
	to := candPorts(cands)
	all := append([]net.PacketConn(nil), socks...)
	if hardFam != nil {
		listen := gt.Listen
		if listen == nil {
			listen = DefaultListen
		}
		hard := openHard(listen, Network(hardFam.Family), bd.sockets())
		gt.logf("[punch] %q: behind a hard NAT: %d sockets for the birthday method", req.From, len(hard))
		go keepHard(hard, hardPeers, key.packets(DirToInitiator), dur, stop)
		ip, _ := netip.ParseAddr(reply.Hard.IP)
		to = append(to, netip.AddrPortFrom(ip, 0))
		all = append(all, hard...)
	}
	// a hard initiator's packets come from its hard address (its candidates
	// name none of its mappings)
	from := candIPs(takenFrom(named, theirs, req.Public), sprayTo)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		i, winFrom := answering(base, all, key, to, from, candIPs(theirs, sprayTo), window)
		close(stop)
		// the ports the spray did not send come back to the node's entries; a
		// stamped address that answered was the requester's
		releaseBirthday(BirthdayDone{Used: <-sprayed, Reached: i >= 0 && stampedTo.IsValid() && winFrom == stampedTo.Unmap()})
		var win net.PacketConn
		if i >= 0 {
			win = all[i]
		}
		var winFam *Gathered
		for _, g := range kept {
			if g.Sock == win {
				winFam = g
			} else {
				g.Close()
			}
		}
		closeAllConns(all[len(socks):], win)
		if win == nil {
			gt.logf("[punch] %q: nothing came", req.From)
			return
		}
		done, err := t.Serve([]net.PacketConn{win}, token, req, window)
		if err != nil {
			gt.logf("[punch] request from %q: listener: %v", req.From, err)
			win.Close()
			if winFam != nil {
				winFam.Release()
			}
			return
		}
		if winFam != nil {
			go func() { <-done; winFam.Release() }()
		}
		gt.logf("[punch] %q connects", req.From)
	}()
	gt.logf("[punch] %q → us: ours %v, theirs %v", req.From, cands, theirs)
	return reply, finished
}

// admitBirthday takes a birthday slot of the gate for an attempt making at
// most entries NAT entries here, towards to when only a stamp vouches for
// it (none: always).
func (t *Target) admitBirthday(release *func(BirthdayDone), entries int, to netip.Addr) bool {
	if t.Gate == nil {
		return true
	}
	rel, ok := t.Gate.AdmitBirthdayAsk(BirthdayAsk{Key: t.gateKey(), Group: t.keyGroup(), Entries: entries, To: to})
	if ok {
		*release = rel
	} else {
		t.logf("[punch] birthday attempt for %s refused: over the limits", t.gateKey())
	}
	return ok
}

// keyGroup: the requester's group for the gate.
func (t *Target) keyGroup() string {
	if t.KeyGroup != "" {
		return t.KeyGroup
	}
	return KeyGroup(t.gateKey())
}

// KeyGroup: the group of a requester key for the gate, for keys built as
// internal/app's PunchRequester builds them (the peer last, never
// clipped): a peer's own requests ("node:<peer>") and those it stamped for
// its users or the peers it relays for ("req:user:<name>@<peer>",
// "req:node:<name>@<peer>") are all that peer's ("gw:<peer>"), however
// many names it makes up; "" for any other key. A caller that knows the
// peer names the group itself (Target.KeyGroup).
func KeyGroup(key string) string {
	if p, ok := strings.CutPrefix(key, "node:"); ok && p != "" {
		return "gw:" + p
	}
	u, ok := strings.CutPrefix(key, "req:user:")
	if !ok {
		if u, ok = strings.CutPrefix(key, "req:node:"); !ok {
			return ""
		}
	}
	if j := strings.LastIndexByte(u, '@'); j >= 0 && j+1 < len(u) {
		return "gw:" + u[j+1:]
	}
	return ""
}

// gateKey: the requester as the gate knows it (Key, else the source).
func (t *Target) gateKey() string {
	if t.Key != "" {
		return t.Key
	}
	return t.Source
}

func contains(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}
