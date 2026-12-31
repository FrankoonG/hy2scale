package app

// Hole punching: a direct connection to a node that is only reachable
// through the mesh (both ends possibly behind NAT), set up with help from
// nodes already connected to both. The mechanism (candidates, reflectors,
// checks, the wire protocol) is core/punch; this file is the node's side:
// configuration, which peers reflect, the punched listener, routes and
// their status.
//
// The punched connection is one more address of the target's node entry
// ("@punch:<name>[#bind]"), dialled by the same loops as manual addresses,
// so quality / aggregate / lossless failover treat it like any other route.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	hyclient "github.com/apernet/hysteria/core/v2/client"

	coreclient "github.com/FrankoonG/hy2scale/core/client"
	relay "github.com/FrankoonG/hy2scale/core/node"
	"github.com/FrankoonG/hy2scale/core/proto"
	"github.com/FrankoonG/hy2scale/core/punch"
	"github.com/FrankoonG/hy2scale/core/punch/portmap"
)

// PunchConfig is the punch side of a node entry.
type PunchConfig struct {
	// Signal: mesh paths used to reach the target for signalling, in
	// fallback order; each ends at the target.
	Signal []string `yaml:"signal" json:"signal"`
	// Reflectors: the target's outbound peers it probes its mapping with
	// first (empty: the target uses all of them, as it does after these).
	Reflectors []string `yaml:"reflectors" json:"reflectors"`
	// Binds: local interface / source per punched route ("" = auto). Each is
	// its own route.
	Binds []string `yaml:"binds,omitempty" json:"binds,omitempty"`
	// Family: the address families tried: "" = IPv4 and IPv6 at once (the
	// first that works is used), "ipv4" or "ipv6" = only that one.
	Family string `yaml:"family,omitempty" json:"family,omitempty"`
	// NoBirthday: never the birthday method with this node (many sockets
	// or random ports when one side's NAT is hard).
	NoBirthday bool `yaml:"no_birthday,omitempty" json:"no_birthday,omitempty"`
}

const (
	PunchFamilyIPv4 = punch.IPv4
	PunchFamilyIPv6 = punch.IPv6
)

// ValidPunchFamily reports whether f names a punch family setting.
func ValidPunchFamily(f string) bool { return punch.ValidFamily(f) }

// PeerAdvanced holds per-node tuning; zero means the default.
type PeerAdvanced struct {
	PunchRetryMin int `yaml:"punch_retry_min,omitempty" json:"punch_retry_min,omitempty"` // seconds, default 5
	PunchRetryMax int `yaml:"punch_retry_max,omitempty" json:"punch_retry_max,omitempty"` // seconds, default 300
	ProbeTimeout  int `yaml:"probe_timeout,omitempty" json:"probe_timeout,omitempty"`     // seconds, default 5
	PunchWindow   int `yaml:"punch_window,omitempty" json:"punch_window,omitempty"`       // seconds, default 5
	// the birthday method (0 = default): sockets on a hard side (256),
	// packets per second on an easy side (100), seconds (20)
	BirthdaySockets int `yaml:"birthday_sockets,omitempty" json:"birthday_sockets,omitempty"`
	BirthdayRate    int `yaml:"birthday_rate,omitempty" json:"birthday_rate,omitempty"`
	BirthdaySecs    int `yaml:"birthday_secs,omitempty" json:"birthday_secs,omitempty"`
}

// birthday: the birthday method's limits for an entry (adv may be nil).
func (p *PeerAdvanced) birthday() punch.Birthday {
	if p == nil {
		return punch.Birthday{}
	}
	return punch.Birthday{Sockets: p.BirthdaySockets, Rate: p.BirthdayRate,
		Duration: time.Duration(p.BirthdaySecs) * time.Second}
}

func (p *PeerAdvanced) retryMin() time.Duration {
	return secsOr(p, func(p *PeerAdvanced) int { return p.PunchRetryMin }, 5)
}
func (p *PeerAdvanced) retryMax() time.Duration {
	return secsOr(p, func(p *PeerAdvanced) int { return p.PunchRetryMax }, 300)
}
func (p *PeerAdvanced) probeTimeout() time.Duration {
	return secsOr(p, func(p *PeerAdvanced) int { return p.ProbeTimeout }, 5)
}
func (p *PeerAdvanced) window() time.Duration {
	return secsOr(p, func(p *PeerAdvanced) int { return p.PunchWindow }, 5)
}

func secsOr(p *PeerAdvanced, f func(*PeerAdvanced) int, def int) time.Duration {
	if p != nil {
		if v := f(p); v > 0 {
			return time.Duration(v) * time.Second
		}
	}
	return time.Duration(def) * time.Second
}

const punchAddrPrefix = "@punch:"

// punchAddr is the virtual address of one punched route of node name.
func punchAddr(name, bind string) string {
	if bind == "" {
		return punchAddrPrefix + name
	}
	return punchAddrPrefix + name + "#" + bind
}

// IsPunchAddr reports whether addr is a punched route's virtual address.
func IsPunchAddr(addr string) bool { return strings.HasPrefix(addr, punchAddrPrefix) }

// punchAddrs lists the virtual addresses of a node entry's punch routes.
func (c ClientEntry) punchAddrs() []string {
	if c.Punch == nil || len(c.Punch.Signal) == 0 {
		return nil
	}
	binds := c.Punch.Binds
	if len(binds) == 0 {
		binds = []string{""}
	}
	out := make([]string, 0, len(binds))
	for _, b := range binds {
		out = append(out, punchAddr(c.Name, b))
	}
	return out
}

// PunchStatus is what the UI shows for one punched route.
type PunchStatus struct {
	Addr    string `json:"addr"`
	State   string `json:"state"` // "punching" | "connected" | "failed" | "waiting"
	Reason  string `json:"reason,omitempty"`
	Mapping string `json:"mapping,omitempty"` // the target's address the route uses
	// Kind: how the address was found (host / srflx / map / manual /
	// predict / birthday; "" = from the target's packets); Family: ipv4 / ipv6
	Kind    string `json:"kind,omitempty"`
	Family  string `json:"family,omitempty"`
	Public  bool   `json:"public,omitempty"` // arranged over public services
	Since   int64  `json:"since"` // unix seconds
	Retries int    `json:"retries,omitempty"`
}

// punch failure reasons (stable strings; the UI translates them); the
// others are core/punch's
var errPunchBackoff = errors.New("backoff")

type punchManager struct {
	a *App

	refl punch.Reflect // reflector side: probe tokens → observations
	pm   *portmap.Client
	// gate bounds the punch requests this node answers (target side): at
	// once, per source and requester, their rate, birthday attempts
	gate punch.Gate

	mu      sync.Mutex
	status  map[string]*PunchStatus
	next    map[string]time.Time // route → earliest next attempt (backoff)
	servers int                  // live punch listeners (target side)
	// listeners: the live punch listeners (target side), closed together
	// when this side's punch interface changes
	listeners map[*punchListener]struct{}
	inbound   map[string]int // target side: initiator → live punched connections
	// live: route → its connections that are up. The primary loop and the
	// route's extra loop can both hold one (the primary moves through the
	// entry's addresses); while one is up the route shows connected, and a
	// failed or ended dial by the other does not change that.
	live map[string]int
	// held: route → the punched paths of its live connections (their port
	// mappings end with them)
	held map[string][]*punch.Result
}

func newPunchManager(a *App) *punchManager {
	// UPnP mappings carry a tag of this install (random, kept across
	// restarts; nothing a router shows ties it to the node): a cleanup never
	// removes another instance's on the same LAN address
	m := &punchManager{a: a, pm: portmap.New(portmapOptions(a.dataDir)), held: map[string][]*punch.Result{}, status: map[string]*PunchStatus{}, next: map[string]time.Time{}, inbound: map[string]int{}, live: map[string]int{}, listeners: map[*punchListener]struct{}{}}
	a.node.SetPunchHandler(m.serve)
	a.node.SetReflectHandler(m.serveReflect)
	return m
}

// ---------------------------------------------------------------- core/punch

// reflectorsFor lists the outbound peers to probe with, in order: first
// the named ones (when connected), then the other entries this node dials
// (never skip).
func (m *punchManager) reflectorsFor(first []string, skip ...string) []punch.Reflector {
	cfg := m.a.store.Get()
	names := append([]string(nil), first...)
	for _, c := range cfg.Clients {
		if !c.Disabled && !contains(names, c.Name) {
			names = append(names, c.Name)
		}
	}
	var out []punch.Reflector
	for _, n := range names {
		if contains(skip, n) || !m.a.node.HasPeer(n) {
			continue
		}
		if addrs := m.peerProbeAddrs(n); len(addrs) > 0 {
			out = append(out, punch.Reflector{Name: n, Path: []string{n}, Addrs: addrs})
		}
	}
	return out
}

// peerProbeAddrs: the hy2 addresses of an outbound peer, without binding or
// port ranges: its connected address first, then its configured ones.
func (m *punchManager) peerProbeAddrs(name string) []string {
	var out []string
	for _, cl := range m.a.store.Get().Clients {
		if cl.Name != name || cl.Disabled {
			continue
		}
		var cands []string
		if v, ok := m.a.primaryDial.Load(cl.Addr); ok {
			if s, _ := v.(string); s != "" {
				cands = append(cands, s)
			}
		}
		cands = append(cands, cl.AllAddrs()...)
		for _, dial := range cands {
			if IsPunchAddr(dial) {
				continue
			}
			if a := extractPrimaryAddr(dial); !contains(out, a) {
				out = append(out, a)
			}
		}
	}
	return out
}

// call sends one request along path over the mesh. Through a gateway
// reached by restricted node access the gateway keeps the punch to this
// entry's own credentials (punch.Msg.CredsOnly).
func (m *punchManager) call(ctx context.Context, path []string, req punch.Msg, timeout time.Duration) (punch.Reply, error) {
	return punch.DialCaller(func(ctx context.Context, path []string) (net.Conn, error) {
		if len(path) == 1 {
			return m.a.node.DialTCP(ctx, path[0], relay.StreamPunch)
		}
		return m.a.node.DialVia(ctx, path, relay.StreamPunch)
	})(ctx, path, req, timeout)
}

// listenFor opens punch sockets with a binding: a source of the other
// family is dropped (the interface still applies).
func listenFor(b addrBind) punch.ListenFunc {
	return func(network string, raddr net.IP, port int) (net.PacketConn, error) {
		if b.src != nil && (b.src.To4() != nil) != (network == "udp4") {
			b.src = nil
		}
		return b.listenAt(raddr, port, network)
	}
}

// portMap asks the router to forward a punch socket's port (PCP, NAT-PMP,
// UPnP IGD); the lease is renewed until released.
func (m *punchManager) portMap(ctx context.Context, local netip.AddrPort) (netip.AddrPort, func(), error) {
	l, err := m.pm.Map(ctx, local, time.Hour)
	if err != nil {
		return netip.AddrPort{}, nil, err
	}
	return l.External(), func() { l.Close() }, nil
}

func (m *punchManager) gatherer(b addrBind, refl []punch.Reflector, timeout time.Duration) punch.Gatherer {
	g := punch.Gatherer{Call: m.call, Listen: listenFor(b), Reflectors: refl, Timeout: timeout, Logf: log.Printf}
	if !m.a.store.Get().PunchNoPortMap {
		g.PortMap = m.portMap
	}
	return g
}

// serve answers one StreamPunch request (reflector and target roles).
func (m *punchManager) serve(stream net.Conn) {
	defer stream.Close()
	stream.SetDeadline(time.Now().Add(60 * time.Second))
	req, rerr := punch.ReadMsg(stream)
	if rerr != nil {
		return
	}
	cfg := m.a.store.Get()
	bind, err := punchBindFor(cfg.PunchBind)
	// the stream's address: the client of a direct stream, the previous hop
	// of one relayed through the mesh
	_, source := streamSource(stream)
	key, group, direct := PunchRequesterIn(stream, m.a.node.PeerNameAt, req)
	observed := PunchObserved(stream, m.a.node.PeerNameAt, req, func(peer string) bool {
		return m.a.node.PeerHasAttr(peer, proto.AttrPunchObserved)
	})
	if req.Op == "punch" && req.Birthday && !observed.IsValid() {
		log.Printf("[punch] request from %q (%s, %s): requester's address unknown (stamp %q by %q not taken)",
			req.From, source, m.a.node.StreamPeer(stream), req.Observed, req.ObservedBy)
	}
	certHash := m.a.serverCertHash()
	t := &punch.Target{
		Gatherer: m.gatherer(bind, nil, 5*time.Second),
		Ctx:      m.a.appCtx,
		Reflect:  &m.refl,
		Creds:    true,
		Birthday: punch.Birthday{Disable: cfg.PunchNoBirthday},
		Observed: observed,
		// a relay's stamp, not the requester's own stream
		ObservedStamped: observed.IsValid() && !direct,
		Gate:            &m.gate,
		Source:          source,
		Key:             key,
		KeyGroup:        group,
		CertSHA256:      certHash,
		Accept: func(req punch.Msg) string {
			if !cfg.AcceptPunch {
				log.Printf("[punch] request from %q refused: accept_punch is off", req.From)
				return "accept_off"
			}
			if err != nil {
				log.Printf("[punch] request from %q: punch interface %q: %v", req.From, cfg.PunchBind, err)
				return "bind"
			}
			if certHash == "" {
				return "server" // no certificate to serve the punched connection with
			}
			return ""
		},
		// the initiator's reflectors first, then any other node we dial
		ReflectorsFor: func(req punch.Msg) []punch.Reflector { return m.reflectorsFor(req.Reflectors, req.From) },
		Serve: m.serveSockets(certHash, ""),
	}
	punch.WriteReply(stream, t.Answer(req))
}

// serveSockets is a target's Serve: a listener with the server's
// certificate, still the one the answer told (certHash); user: only that
// user (its ID) may sign in there.
func (m *punchManager) serveSockets(certHash, user string) func([]net.PacketConn, string, punch.Msg, time.Duration) (<-chan struct{}, error) {
	return func(socks []net.PacketConn, token string, req punch.Msg, window time.Duration) (<-chan struct{}, error) {
		c := m.a.serverCert.Load()
		if c == nil {
			return nil, errors.New("no server certificate")
		}
		if len(c.Certificate) > 0 {
			if sum := sha256.Sum256(c.Certificate[0]); hex.EncodeToString(sum[:]) != certHash {
				return nil, errors.New("server certificate changed")
			}
		}
		return m.startPunchServer(socks, *c, token, req.From, user, window)
	}
}

// PunchRequester: the identity a punch request's limits key on, from this
// node's own view of the stream, never from the request's body alone, and
// whether the stream comes from the requester itself (not relayed). A
// node-access client at this node is its user; a request from a mesh peer
// is that peer ("node:<peer>"), or the user or relayed peer its stamp names
// when the peer is the one that stamped it ("req:user:<name>@<peer>",
// "req:node:<name>@<peer>"); anything else is
// its source address alone. peerAt names the inbound peer at a stream's
// address.
func PunchRequester(stream net.Conn, peerAt func(addr string) string, req punch.Msg) (key string, direct bool) {
	key, _, direct = PunchRequesterIn(stream, peerAt, req)
	return key, direct
}

// PunchRequesterIn is PunchRequester with the requester's group for the
// gate (punch.Gate.AdmitIn): every request a mesh peer delivers, its own
// and those it stamped (its users "req:user:<name>@<peer>", the peers it
// relays for "req:node:<name>@<peer>"), is that peer's ("gw:<peer>"),
// named from the peer this node authenticated, never parsed from a name;
// "" for a user here or an unknown source. Names go into keys whole or as a
// digest (keyName), never clipped.
func PunchRequesterIn(stream net.Conn, peerAt func(addr string) string, req punch.Msg) (key, group string, direct bool) {
	if c, ok := stream.(interface{ AuditIdentity() (string, string) }); ok {
		if _, user := c.AuditIdentity(); user != "" {
			return "user:" + keyName(user), "", true
		}
	}
	hop := ""
	if c, ok := stream.(interface{ PeerName() string }); ok {
		hop = c.PeerName()
	} else if ra := stream.RemoteAddr(); ra != nil && peerAt != nil {
		hop = peerAt(ra.String())
	}
	if hop == "" {
		_, source := streamSource(stream)
		return "src:" + source, "", false
	}
	peer := keyName(hop)
	group = "gw:" + peer
	if kind, name, ok := stampedBy(req.Requester, hop); ok {
		return "req:" + kind + ":" + keyName(name) + "@" + peer, group, false
	}
	return "node:" + peer, group, req.From == hop && req.Requester == ""
}

// stampedBy: the kind ("user", "node") and name of a requester stamp
// "<kind>:<name>@<hop>" that hop wrote (ok = false: none, or another's).
func stampedBy(stamp, hop string) (kind, name string, ok bool) {
	for _, k := range []string{"user", "node"} {
		if rest, found := strings.CutPrefix(stamp, k+":"); found {
			if i := strings.LastIndexByte(rest, '@'); i > 0 && rest[i+1:] == hop {
				return k, rest[:i], true
			}
		}
	}
	return "", "", false
}

// keyName: a name as a gate key holds it: itself when at most 64 bytes
// without control characters, else "#" and a digest of it: a long name is
// never cut down to another's, nor does it push the peer out of the key.
func keyName(s string) string {
	if len(s) <= 64 && !strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return s
	}
	sum := sha256.Sum256([]byte(s))
	return "#" + hex.EncodeToString(sum[:12])
}

// PunchObserved: the requester's address the birthday method may go to
// (invalid: none): the stream's own when it comes from the requester
// itself; else the address the node delivering the request stamped as the
// requester's next hop (core/punch RelayHop), when that node takes part
// (takes: it publishes proto.AttrPunchObserved; an older one passes on
// whatever the requester wrote). Never an address the requester names.
func PunchObserved(stream net.Conn, peerAt func(addr string) string, req punch.Msg, takes func(peer string) bool) netip.Addr {
	if _, direct := PunchRequester(stream, peerAt, req); direct {
		addr, _ := streamSource(stream)
		return addr
	}
	hop := ""
	if c, ok := stream.(interface{ PeerName() string }); ok {
		hop = c.PeerName()
	} else if ra := stream.RemoteAddr(); ra != nil && peerAt != nil {
		hop = peerAt(ra.String())
	}
	if a := punch.StampedObserved(req, hop); a.IsValid() && takes != nil && takes(hop) {
		return a
	}
	return netip.Addr{}
}

// streamSource: the address a stream comes from (its IP; invalid when it
// shows none) and its source key for the punch gate.
func streamSource(stream net.Conn) (netip.Addr, string) {
	ra := stream.RemoteAddr()
	if ra == nil {
		return netip.Addr{}, ""
	}
	ap, err := netip.ParseAddrPort(ra.String())
	if err != nil {
		return netip.Addr{}, ra.String()
	}
	ip := ap.Addr().Unmap().WithZone("")
	return ip, ip.String()
}

// pinCert: a TLS check accepting only the certificate whose SHA-256 is pin
// (hex).
func pinCert(pin string) func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return errors.New("punch: no certificate")
		}
		sum := sha256.Sum256(rawCerts[0])
		if !strings.EqualFold(hex.EncodeToString(sum[:]), pin) {
			return errors.New("punch: the target's certificate is not the one it signalled")
		}
		return nil
	}
}

// punchListener is the target-side hy2 server of one punched connection: it
// accepts exactly the token it issued, and closes when that connection ends
// (or when nobody came).
type punchListener struct {
	*hy2Auth
	m       *punchManager
	token   string
	from    string
	used    atomic.Bool
	conns   atomic.Int32
	stop    chan struct{}
	closeFn func()
	once    sync.Once
}

func (p *punchListener) Authenticate(addr net.Addr, auth string, tx uint64) (bool, string) {
	if p.user == "" && p.m.refl.Observe(auth, addr) {
		return false, ""
	}
	if p.token != "" && auth == p.token && p.used.CompareAndSwap(false, true) {
		log.Printf("[punch] %q connected directly from %s", p.from, addr)
		p.m.mu.Lock()
		p.m.inbound[p.from]++
		p.m.mu.Unlock()
		return true, "system"
	}
	// the initiator's own credentials: a full peer, or a user (node access)
	ok, id := p.hy2Auth.Authenticate(addr, auth, tx)
	if ok && !p.used.CompareAndSwap(false, true) {
		p.hy2Auth.Disconnect(addr, id, nil) // not taken: its device leaves
		ok = false
	}
	if ok {
		log.Printf("[punch] %q connected directly from %s as %s", p.from, addr, id)
		p.m.mu.Lock()
		p.m.inbound[p.from]++
		p.m.mu.Unlock()
		return true, id
	}
	return false, ""
}

func (p *punchListener) Connect(addr net.Addr, id string, tx uint64) { p.conns.Add(1) }

func (p *punchListener) Disconnect(addr net.Addr, id string, err error) {
	p.hy2Auth.Disconnect(addr, id, err)
	if p.conns.Add(-1) <= 0 {
		p.close()
	}
}

func (p *punchListener) close() {
	p.once.Do(func() {
		close(p.stop)
		p.closeFn()
		if p.used.Load() {
			p.m.mu.Lock()
			if p.m.inbound[p.from]--; p.m.inbound[p.from] <= 0 {
				delete(p.m.inbound, p.from)
			}
			p.m.mu.Unlock()
			log.Printf("[punch] %q: punched connection closed", p.from)
		}
	})
}

// startPunchServer serves hy2 on each socket (one per family) for one
// initiator: the first login taken closes the others' chance (the
// listener accepts once). user: see serveSockets.
func (m *punchManager) startPunchServer(socks []net.PacketConn, cert tls.Certificate, token, from, user string, window time.Duration) (<-chan struct{}, error) {
	ctx, cancel := context.WithCancel(m.a.appCtx)
	sysPw := ""
	if sc := m.a.store.Get().Server; sc != nil {
		sysPw = sc.Password
	}
	pl := &punchListener{hy2Auth: &hy2Auth{app: m.a, sysPassword: sysPw, user: user}, m: m, token: token, from: from, stop: make(chan struct{})}
	type server interface {
		Serve() error
		Close() error
	}
	var srvs []server
	for _, sock := range socks {
		srv, err := m.a.newHy2Server(ctx, sock, cert, pl, pl)
		if err != nil {
			cancel()
			for _, s := range srvs {
				s.Close()
			}
			return nil, err
		}
		srvs = append(srvs, srv)
	}
	pl.closeFn = func() {
		cancel()
		for _, s := range srvs {
			s.Close()
		}
		for _, s := range socks {
			s.Close()
		}
		m.mu.Lock()
		m.servers--
		delete(m.listeners, pl)
		m.mu.Unlock()
	}
	m.mu.Lock()
	m.servers++
	m.listeners[pl] = struct{}{}
	m.mu.Unlock()
	for _, s := range srvs {
		go s.Serve()
	}
	// nobody came within the window (+ handshake slack): give the ports back
	go func() {
		select {
		case <-pl.stop:
		case <-time.After(window + 20*time.Second):
			if !pl.used.Load() {
				pl.close()
			}
		}
	}()
	return pl.stop, nil
}

// punchBindFor is the binding of punch_bind ("" = none); listenFor drops
// a source of the other family per socket.
func punchBindFor(spec string) (addrBind, error) {
	if spec == "" {
		return addrBind{}, nil
	}
	_, b, err := splitAddrBind("x:1#" + spec)
	return b, err
}

// ValidPunchBind checks a punch_bind value ("" = default route).
func ValidPunchBind(spec string) error {
	_, err := punchBindFor(spec)
	return err
}

// DropInboundPunches closes every punched connection to this node: the
// initiators punch again (with the current punch interface).
func (a *App) DropInboundPunches() {
	m := a.punch
	if m == nil {
		return
	}
	m.mu.Lock()
	ls := make([]*punchListener, 0, len(m.listeners))
	for pl := range m.listeners {
		ls = append(ls, pl)
	}
	m.mu.Unlock()
	for _, pl := range ls {
		pl.close()
	}
	if len(ls) > 0 {
		log.Printf("[punch] punch interface changed: closed %d punched connection(s)", len(ls))
	}
}

// ---------------------------------------------------------------- initiator

// punchDial is what a dial loop needs to connect a punched route.
type punchDial struct {
	addr     *net.UDPAddr
	factory  hyclient.ConnFactory
	password string
	res      *punch.Result
}

// punchTLS is the TLS check of a dial: for a punched route, ApplyPunchPin;
// nil for other addresses (tls as the entry sets it).
type punchTLS func(tls *hyclient.TLSConfig)

// ApplyPunchPin adds the punched route's pin to tls, set up from entry cl
// as for its configured addresses. The pin (the certificate's SHA-256 its
// target signalled) is a check on top: an insecure entry is held to the
// pin alone, an entry verifying (its CA, else the system's) still verifies
// chain and name, the name being the entry's SNI or its first configured
// address's host (not the virtual punch address).
func ApplyPunchPin(tls *hyclient.TLSConfig, cl ClientEntry, pin string) {
	tls.VerifyPeerCertificate = pinCert(pin)
	// the name the entry's ordinary dial would send (insecure entries too:
	// the dial address "@punch:<name>" must never become the SNI); an IP or
	// no name sends none
	tls.ServerName = cl.SNI
	if tls.ServerName != "" {
		return
	}
	for _, a := range cl.AllAddrs() {
		if !IsPunchAddr(a) {
			tls.ServerName = coreclient.ServerName("", extractPrimaryAddr(a))
			return
		}
	}
}

func (p punchTLS) apply(tls *hyclient.TLSConfig) {
	if p != nil {
		p(tls)
	}
}

// dialTarget resolves a dial address: a punched route is punched first.
// done must be called with whether the connection came up.
func (a *App) dialTarget(ctx context.Context, cl ClientEntry, dialAddr string) (net.Addr, hyclient.ConnFactory, string, punchTLS, func(up bool), error) {
	if !IsPunchAddr(dialAddr) {
		addr, f, _, err := hy2Dial(dialAddr)
		return addr, f, cl.Password, nil, func(bool) {}, err
	}
	pd, err := a.punch.prepare(ctx, cl, dialAddr)
	if err != nil {
		return nil, nil, "", nil, nil, err
	}
	// every target of the current protocol tells its certificate: without
	// it the answer is not one to send this entry's password to
	h := pd.res.CertSHA256
	if h == "" {
		pd.res.Close()
		return nil, nil, "", nil, nil, a.punch.fail(dialAddr, cl.Advanced, errors.New("no_pin: the target told no certificate"))
	}
	pin := punchTLS(func(tls *hyclient.TLSConfig) {
		ApplyPunchPin(tls, cl, h)
		if tls.ServerName == "" {
			// no name: the peer's IP literal, which TLS never sends as SNI
			// (an empty name would make the auth request's transport fill
			// in its URL host)
			if pd.addr != nil {
				tls.ServerName = pd.addr.AddrPort().Addr().Unmap().WithZone("").String()
			}
		}
	})
	return pd.addr, pd.factory, pd.password, pin, func(up bool) {
		if up {
			a.punch.connected(dialAddr, pd.res)
			return
		}
		pd.res.Close()
		a.punch.fail(dialAddr, cl.Advanced, errors.New("handshake"))
	}, nil
}

func (m *punchManager) setStatus(addr, state, reason, mapping string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.setStatusLocked(addr, state, reason, mapping)
}

func (m *punchManager) setStatusLocked(addr, state, reason, mapping string) {
	if state != "connected" && m.live[addr] > 0 {
		return // another connection of the route is up
	}
	st := m.status[addr]
	if st == nil {
		st = &PunchStatus{Addr: addr}
		m.status[addr] = st
	}
	if st.State != state {
		st.Since = time.Now().Unix()
	}
	st.State, st.Reason = state, reason
	if mapping != "" {
		st.Mapping = mapping
	}
}

// connected counts a punched connection established (called by the dial
// loop once its handshake is done) and resets the route's backoff. The
// route reads connected from attached on: until the node has registered
// the connection, a flow to the peer would still take the relays.
func (m *punchManager) connected(addr string, res *punch.Result) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.live[addr]++
	if res != nil {
		m.held[addr] = append(m.held[addr], res)
	}
	delete(m.next, addr)
	if st := m.status[addr]; st != nil {
		st.Retries = 0
	}
}

// attached marks a punched route connected: one of its connections is
// registered with the node, so dials to the peer take it.
func (m *punchManager) attached(addr string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.live[addr] > 0 {
		m.setStatusLocked(addr, "connected", "", "")
	}
}

// attachedWhen calls attached once registered reports true, checking until
// stop is closed (the connection ended).
func (m *punchManager) attachedWhen(addr string, registered func() bool, stop <-chan struct{}) {
	t := time.NewTicker(50 * time.Millisecond)
	defer t.Stop()
	for !registered() {
		select {
		case <-stop:
			return
		case <-t.C:
		}
	}
	select {
	case <-stop:
	default:
		m.attached(addr)
	}
}

// lost ends one connection of a punched route (one connected call each);
// with none left the route is down and the next attempt waits the minimum
// backoff.
func (m *punchManager) lost(addr string, adv *PeerAdvanced) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if h := m.held[addr]; len(h) > 0 {
		h[0].Release()
		if m.held[addr] = h[1:]; len(m.held[addr]) == 0 {
			delete(m.held, addr)
		}
	}
	if m.live[addr] > 1 {
		m.live[addr]--
		return
	}
	delete(m.live, addr)
	m.setStatusLocked(addr, "waiting", "lost", "")
	m.next[addr] = time.Now().Add(adv.retryMin())
}

// Statuses lists every punched route this node is working on. Routes no
// longer configured are forgotten here.
func (m *punchManager) Statuses() []PunchStatus {
	live := map[string]bool{}
	for _, c := range m.a.store.Get().Clients {
		if !c.Disabled {
			for _, a := range c.punchAddrs() {
				live[a] = true
			}
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]PunchStatus, 0, len(m.status))
	for addr, s := range m.status {
		if !live[addr] {
			delete(m.status, addr)
			delete(m.next, addr)
			delete(m.live, addr)
			for _, r := range m.held[addr] {
				r.Release()
			}
			delete(m.held, addr)
			continue
		}
		out = append(out, *s)
	}
	return out
}

func (m *punchManager) fail(addr string, adv *PeerAdvanced, err error) error {
	m.mu.Lock()
	st := m.status[addr]
	retries := 1
	if st != nil && m.live[addr] == 0 {
		st.Retries++
		retries = st.Retries
	}
	d := adv.retryMin()
	for i := 1; i < retries && d < adv.retryMax(); i++ {
		d *= 2
	}
	if d > adv.retryMax() {
		d = adv.retryMax()
	}
	m.next[addr] = time.Now().Add(d)
	m.mu.Unlock()
	// the status carries the reason code; details go to the log
	code, _, _ := strings.Cut(err.Error(), ":")
	m.setStatus(addr, "failed", code, "")
	log.Printf("[punch] %s: %v (retry in %s)", addr, err, d.Round(time.Second))
	return fmt.Errorf("punch %s: %w", addr, err)
}

// prepare runs the punch for one route of cl and returns how to dial it.
func (m *punchManager) prepare(ctx context.Context, cl ClientEntry, addr string) (*punchDial, error) {
	m.mu.Lock()
	next := m.next[addr]
	m.mu.Unlock()
	if time.Now().Before(next) {
		return nil, errPunchBackoff
	}
	if cl.Punch == nil {
		return nil, m.fail(addr, cl.Advanced, punch.ErrNoPath)
	}
	bind := addrBind{}
	if i := strings.LastIndexByte(addr, '#'); i >= 0 {
		var err error
		if _, bind, err = splitAddrBind("x:1" + addr[i:]); err != nil {
			return nil, m.fail(addr, cl.Advanced, err)
		}
	}
	family := cl.Punch.Family
	if !punch.ValidFamily(family) {
		return nil, m.fail(addr, cl.Advanced, fmt.Errorf("%w: family %q", punch.ErrNoPath, family))
	}
	if bind.src != nil {
		// a source address pins the route to its family
		f := punch.IPv4
		if bind.src.To4() == nil {
			f = punch.IPv6
		}
		if family != "" && family != f {
			return nil, m.fail(addr, cl.Advanced, fmt.Errorf("%w: source %s is not %s", punch.ErrNoReflector, bind.src, family))
		}
		family = f
	}
	m.setStatus(addr, "punching", "", "")
	var signal [][]string
	var first []string
	for _, path := range cl.Punch.Signal {
		hops := strings.Split(path, "/")
		if len(hops) == 0 || hops[len(hops)-1] != cl.Name {
			continue
		}
		if st := m.a.PathStatus(path); !st.OK && len(hops) > 1 {
			continue
		}
		signal = append(signal, hops)
		if !contains(first, hops[0]) && hops[0] != cl.Name {
			first = append(first, hops[0])
		}
	}
	// our own mappings: the signalling paths' first hops first, then other
	// outbound peers
	in := &punch.Initiator{Name: m.a.node.Name(),
		Gatherer: m.gatherer(bind, m.reflectorsFor(first, cl.Name), cl.Advanced.probeTimeout()),
		Birthday: cl.Advanced.birthday(),
		Shapes:   true} // each attempt's checks pion- or libwebrtc-shaped
	in.Birthday.Disable = cl.Punch.NoBirthday || m.a.store.Get().PunchNoBirthday
	var res *punch.Result
	err := fmt.Errorf("%w: no usable signalling path", punch.ErrNoPath)
	if len(signal) != 0 {
		res, err = in.Punch(ctx, punch.Request{Target: cl.Name, Signal: signal,
			TargetReflectors: cl.Punch.Reflectors, Family: family, Window: cl.Advanced.window()})
	}
	public := false
	if err != nil && !punch.Answered(err) {
		// the target heard nothing: public services may reach it
		over, perr := m.a.punchPub.punch(ctx, cl, addr, in, family)
		switch {
		case perr == nil:
			res, err, public = over, nil, true
		case !errors.Is(perr, errNoContact) && !errors.Is(perr, errPunchBackoff):
			log.Printf("[punch] %s: no path of the mesh reached it: %v", addr, err)
			err = perr
		}
	}
	if err != nil {
		return nil, m.fail(addr, cl.Advanced, err)
	}
	m.setStatus(addr, "punching", "", res.Addr.String())
	m.mu.Lock()
	if st := m.status[addr]; st != nil {
		st.Kind, st.Family, st.Public = res.Kind, res.Family, public
	}
	m.mu.Unlock()
	// log in with this entry's credentials when the target takes them (the
	// link is then a full peer or node access, adaptively); else with the
	// one-time token (a full peer)
	pw := res.Token
	if res.Creds && cl.Password != "" {
		pw = cl.Password
	}
	return &punchDial{addr: res.Addr, factory: res.Factory(), password: pw, res: res}, nil
}

// watch notices this node's addresses changing and lets every punched
// route try again at once (no backoff). It runs while some entry punches.
func (m *punchManager) watch(ctx context.Context) {
	// permanent UPnP mappings an earlier run left (routers taking only
	// permanent leases keep them when a run ends without deleting them)
	// (and those a failed delete left behind since): at start, then every
	// half hour
	go func() {
		for {
			if !m.a.store.Get().PunchNoPortMap {
				n, err := m.pm.CleanupStale(ctx)
				if n > 0 {
					log.Printf("[punch] removed %d stale permanent port mapping(s)", n)
				}
				if err != nil {
					debugLog("[punch] stale port mappings: %v", err) // most routers have no UPnP
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(30 * time.Minute):
			}
		}
	}()
	for {
		has := false
		for _, c := range m.a.store.Get().Clients {
			if !c.Disabled && len(c.punchAddrs()) > 0 {
				has = true
			}
		}
		if has {
			w := &punch.Watch{Gatherer: m.gatherer(addrBind{}, nil, 5*time.Second),
				ReflectorsFor: func() []punch.Reflector { return m.reflectorsFor(nil) },
				OnChange: func(what string) {
					m.mu.Lock()
					n := len(m.next)
					clear(m.next)
					m.mu.Unlock()
					m.a.punchPub.forgive()
					log.Printf("[punch] addresses changed (%s): %d punched route(s) retry now", what, n)
				}}
			w.PortMap = nil
			wctx, cancel := context.WithTimeout(ctx, 10*time.Minute) // re-read the config now and then
			w.Run(wctx)
			cancel()
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(30 * time.Second):
		}
	}
}

// PunchStatuses lists the punched routes this node is working on.
func (a *App) PunchStatuses() []PunchStatus { return a.punch.Statuses() }

// PunchedPeers maps a direct peer to who set up a live punched connection
// with it: this node (initiator) and/or the peer.
func (a *App) PunchedPeers() map[string][]string {
	m := a.punch
	out := map[string][]string{}
	m.mu.Lock()
	defer m.mu.Unlock()
	for addr, st := range m.status {
		if st.State != "connected" {
			continue
		}
		name := strings.TrimPrefix(addr, punchAddrPrefix)
		if i := strings.IndexByte(name, '#'); i >= 0 {
			name = name[:i]
		}
		if !contains(out[name], a.node.Name()) {
			out[name] = append(out[name], a.node.Name())
		}
	}
	for from := range m.inbound {
		out[from] = append(out[from], from)
	}
	return out
}

func contains(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

// serveReflect answers StreamReflect at a DERP node: the reflector role
// only (probe_token, probe_result, probe_back), for access clients and
// streams through the mesh alike (core/node room.go admits them).
func (m *punchManager) serveReflect(stream net.Conn) {
	defer stream.Close()
	stream.SetDeadline(time.Now().Add(15 * time.Second))
	req, err := punch.ReadMsg(stream)
	if err != nil {
		return
	}
	r, ok := punch.Reply{}, false
	// the requester's identity (the user, the node, a gateway's user as it
	// stamped it, else its address)
	if key, group, _ := PunchRequesterIn(stream, m.a.node.PeerNameAt, req); !m.gate.AdmitReflectIn(key, group) {
		r, ok = punch.Reply{Reason: punch.ErrRefused.Error(), Why: "busy"}, true
	} else {
		r, ok = m.refl.Serve(req)
	}
	if !ok {
		r = punch.Reply{Reason: "bad_request"}
	}
	punch.WriteReply(stream, r)
}

// portmapOptions: the router port mapping client of this install.
func portmapOptions(dataDir string) portmap.Options {
	desc, old := PortmapDescription(dataDir)
	return portmap.Options{Logf: debugLog, Description: desc, OldDescriptions: old}
}

// PortmapDescription: this install's description for its UPnP mappings, a
// random word-like name (nothing fixed in it), kept in
// <data>/portmap.desc (a new one per run without a data directory); old:
// the description an earlier version of this install used.
func PortmapDescription(dataDir string) (desc string, old []string) {
	if dataDir != "" {
		if b, err := os.ReadFile(filepath.Join(dataDir, "portmap.tag")); err == nil {
			if s := strings.TrimSpace(string(b)); len(s) == 8 {
				old = append(old, "udp-portmap "+s)
			}
		}
		if b, err := os.ReadFile(filepath.Join(dataDir, "portmap.desc")); err == nil {
			if s := strings.TrimSpace(string(b)); s != "" && len(s) <= 32 {
				return s, old
			}
		}
	}
	desc = randomName()
	if dataDir != "" {
		os.WriteFile(filepath.Join(dataDir, "portmap.desc"), []byte(desc+"\n"), 0o600)
	}
	return desc, old
}

// randomName: two to four random syllables, sometimes a number after.
func randomName() string {
	const cons, vows = "bdfgklmnprstvz", "aeiou"
	n := func(max int) int {
		var b [1]byte
		rand.Read(b[:])
		return int(b[0]) % max
	}
	var s strings.Builder
	for i := 2 + n(3); i > 0; i-- {
		s.WriteByte(cons[n(len(cons))])
		s.WriteByte(vows[n(len(vows))])
	}
	if n(3) == 0 {
		s.WriteString(" " + strconv.Itoa(2+n(98)))
	}
	return s.String()
}
