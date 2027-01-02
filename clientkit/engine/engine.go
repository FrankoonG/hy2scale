// Package engine is the client's core: it joins gateways by node access,
// keeps the node tree, decides every flow with hy2scale's policy and dials
// it through the exit engine or directly from this device.
//
// The engine knows nothing about TUN devices or the operating system: the
// daemon feeds it flows (from the network stack) and gives it a Control
// that binds the client's own sockets to the physical uplink.
package engine

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/FrankoonG/hy2scale/clientkit/overlay"
	coreclient "github.com/FrankoonG/hy2scale/core/client"
	"github.com/FrankoonG/hy2scale/core/exit"
	"github.com/FrankoonG/hy2scale/core/geoip"
	"github.com/FrankoonG/hy2scale/core/node"
	"github.com/FrankoonG/hy2scale/core/policy"
	"github.com/FrankoonG/hy2scale/core/proto"
	"github.com/FrankoonG/hy2scale/core/punch"
	"github.com/FrankoonG/hy2scale/core/punch/portmap"
	"github.com/FrankoonG/hy2scale/core/udphop"
	hyclient "github.com/apernet/hysteria/core/v2/client"
)

// Control is a socket control function (net.Dialer.Control).
type Control = func(network, address string, c syscall.RawConn) error

// Options are the engine's ties to its host.
type Options struct {
	// Bypass binds a socket of the client's own (gateway connections,
	// direct dials, DNS upstream queries) to the physical uplink so that
	// it never enters the TUN. nil: no binding (no TUN).
	Bypass Control
	// Upstreams reports the uplink's own DNS resolvers ("ip" or
	// "ip:port"), used when the configuration names none. nil: none known.
	Upstreams func() []string
	// Logf logs (nil = log.Printf).
	Logf func(format string, args ...any)
	// PortmapDescription: this install's UPnP mappings' description
	// (PortmapDescription; "" = core's default).
	PortmapDescription string
	// DefaultName is this device's name where the configuration has none.
	DefaultName string
	// Gateway and Gateway6 give the default gateways port mapping asks,
	// where the program cannot read the system's routes (Android); an IPv6
	// link-local one needs its zone. nil: read from the system. The
	// addresses of the host's interfaces have an entry of their own in
	// core, for the whole process: punch.SetHostNetworks.
	Gateway, Gateway6 func() (netip.Addr, error)
	// HostValues gives a flow's values of a host field (FieldApp), asked
	// only when a rule needs them (nil: none).
	HostValues func(ctx context.Context, f Flow, field string) []string
	// HereFamilies reports the address families this device's own way out
	// (its uplink) carries; known false when it cannot tell (nil: both).
	HereFamilies func() (f Families, known bool)
}

// Engine is one running client.
type Engine struct {
	members atomic.Pointer[overlay.Manager]
	opts    Options
	// portmap: one client for every punch, so its live leases are known
	// to the cleanup
	portmap *portmap.Client
	cfg     atomic.Pointer[Config]

	node  *node.Node
	tree  *node.Tree
	exit  *exit.Engine
	pol   *policy.Engine
	res   *resolver
	names *Names
	geo   atomic.Pointer[geoip.Set] // nil: no database
	// geoOwned: geo is the client's store (UseGeoSet); the configuration's
	// geoip paths are then not used
	geoOwned atomic.Bool
	health   exitHealth // how the exits answer

	mu       sync.Mutex
	gateways map[string]*gatewayState // by configured name
	runCtx   context.Context

	noRoute noRoutes // addresses this device had no route to
}

// GatewayStatus is what the client shows for one configured gateway.
type GatewayStatus struct {
	Name string `json:"name"`
	// Actual: the name the gateway reported, when it differs from Name.
	Actual    string    `json:"actual,omitempty"`
	Addr      string    `json:"addr,omitempty"` // the address in use
	Connected bool      `json:"connected"`
	Since     time.Time `json:"since,omitempty"`
	// Mode: "restricted" or "full" (node access mode the gateway granted).
	Mode    string `json:"mode,omitempty"`
	LastErr string `json:"last_error,omitempty"`
	// Phase: connecting (a dial or punch in progress), connected,
	// retrying (waiting until RetryAt), disabled.
	Phase   string    `json:"phase"`
	RetryAt time.Time `json:"retry_at,omitzero"`
	// Punched: the gateway is reached over a punched path.
	Punched bool `json:"punched,omitempty"`
	// Public: that path was signalled over public services.
	Public bool `json:"public,omitempty"`
	// Contact: the gateway can be met over public services.
	Contact bool `json:"contact,omitempty"`
	// Send: how this device sends on the connection, as hysteria settled
	// it in the login: "bbr", "bbr (<profile>)" or "brutal <rate> Mbps".
	Send string `json:"send,omitempty"`
	// AddrLatency: measured round trips per configured address (ms; -1 = down).
	AddrLatency map[string]int `json:"addr_latency,omitempty"`
	// Egress: the gateway's public addresses per family, as it reports
	// them (hy2scale's egress attribute); absent = unknown.
	Egress json.RawMessage `json:"egress,omitempty"`
	// ExitIfaces: the interfaces the gateway offers as an exit interface
	// ([]proto.ExitIface, as it publishes them); absent when it offers
	// no choice (an older node).
	ExitIfaces json.RawMessage `json:"exit_ifaces,omitempty"`
	// While connected: round trip, rates (bytes/s), connections up of
	// those held (several addresses).
	LatencyMs int    `json:"latency_ms,omitempty"`
	TxRate    uint64 `json:"tx_rate,omitempty"`
	RxRate    uint64 `json:"rx_rate,omitempty"`
	Conns     int    `json:"conns,omitempty"`
	ConnsUp   int    `json:"conns_up,omitempty"`
	// Version: the hy2scale version the gateway reported (while
	// connected). NodeOnly: it is older than RoomMinVersion, so no member
	// network is reached through it.
	Version  string `json:"version,omitempty"`
	NodeOnly bool   `json:"node_only,omitempty"`
	// Native: the server refused node access and is a plain Hysteria 2
	// server (an exit only). Phase "unsupported": it refused node access
	// and is a hy2scale node, which is not used then; LatencyMs is still
	// measured.
	Native bool `json:"native,omitempty"`
}

type gatewayState struct {
	cancel context.CancelFunc
	cfg    Gateway
	// bbr: the BBR profile the loop dials with (the gateway's own, else
	// the device's when the loop started)
	bbr string
	st  GatewayStatus
	// wake belongs to the current backoff, or is nil outside backoff.
	wake   chan struct{}
	public publicPunch
}

// CoreVersion is the hy2scale version of the core this client embeds; it
// is what the client tells nodes in its hello (they refuse peers older
// than their minimum compatible version). Update it with the core
// dependency.
const CoreVersion = "1.5.0"

// RoomMinVersion is the first hy2scale release that serves member rooms
// (client networks). An older node takes a room stream for a plain target
// and dials it: only nodes this new are asked for rooms.
const RoomMinVersion = "1.5.0"

// HasRooms: whether a node reporting version v serves member rooms.
func HasRooms(v string) bool { return v != "" && node.VersionAtLeast(v, RoomMinVersion) }

// New builds an engine; Run starts it.
func New(cfg *Config, opts Options) (*Engine, error) {
	if node.NodeVersion == "1.0.0" { // core's unset default
		node.NodeVersion = CoreVersion
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if opts.Logf == nil {
		opts.Logf = log.Printf
	}
	e := &Engine{opts: opts, gateways: map[string]*gatewayState{}, portmap: newPortmap(opts)}
	e.cfg.Store(cfg)
	name := cfg.Name
	if name == "" {
		name = cmp.Or(opts.DefaultName, "hy2scale")
	}
	// A terminal client: no node id (the gateway leaves it out of what it
	// reports); the instance id comes from core per process.
	e.node = node.NewNode(name, false)
	e.node.SetPlainDial(e.dialBypass)
	e.res = newResolver(e)
	e.names = newNames()
	e.exit = exit.New(e.node, (*host)(e))
	e.pol = policy.NewEngine()
	e.loadPolicy(cfg)
	if err := e.loadGeoIP(cfg); err != nil {
		return nil, err
	}
	e.tree = node.NewTree(e.node, e.treeConfig)
	return e, nil
}

func (e *Engine) logf(format string, args ...any) { e.opts.Logf("[engine] "+format, args...) }

func (e *Engine) loadPolicy(cfg *Config) {
	p := cfg.ActivePolicy()
	if p == nil {
		p = policy.NewConfig()
	}
	e.pol.Load(p)
}

// treeConfig is the node tree's view of the configuration.
func (e *Engine) treeConfig() node.TreeConfig {
	cfg := e.cfg.Load()
	// every path is nested here: a gateway publishes only what it nests
	// itself, so the gateways decide (invisible access has no say of its own)
	tc := node.TreeConfig{SelfID: cfg.Instance, Paths: map[string]node.PathConfig{}, NestAll: true}
	for _, p := range cfg.DisabledPaths {
		pc := tc.Paths[p]
		pc.Disabled = true
		tc.Paths[p] = pc
	}
	for _, g := range cfg.Gateways {
		if !g.Disabled {
			tc.Peers = append(tc.Peers, node.ConfiguredPeer{Name: g.Name, MaxRate: max(g.MaxTx, g.MaxRx)})
		}
	}
	return tc
}

// Run starts the engine and blocks until ctx ends.
func (e *Engine) Run(ctx context.Context) {
	e.mu.Lock()
	e.runCtx = ctx
	e.mu.Unlock()
	e.exit.Start(ctx)
	go e.tree.Run(ctx)
	go e.node.StartLatencyProber(ctx)
	go e.node.StartRateTicker(ctx)
	go e.node.RunAttrs(ctx) // the gateways' attributes (egress)
	e.syncGateways()
	go e.watchPunch(ctx)
	go e.cleanPortmaps(ctx)
	<-ctx.Done()
	e.mu.Lock()
	for _, g := range e.gateways {
		g.cancel()
	}
	e.mu.Unlock()
}

// Reload applies a new configuration: gateways are joined or left as
// needed, the policy and the tree settings take effect for new flows.
func (e *Engine) Reload(cfg *Config) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	if err := e.loadGeoIP(cfg); err != nil {
		return err
	}
	old := e.cfg.Swap(cfg)
	e.health.clear()
	e.loadPolicy(cfg)
	e.tree.Kick()
	if old != nil {
		e.syncGateways()
	}
	e.exit.Reroute()
	return nil
}

// syncGateways starts a join loop for every enabled gateway and stops the
// loops of gateways no longer configured (or whose settings changed).
func (e *Engine) syncGateways() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.runCtx == nil {
		return
	}
	cfg := e.cfg.Load()
	want := map[string]Gateway{}
	for _, g := range cfg.Gateways {
		if !g.Disabled {
			want[g.Name] = g
		}
	}
	e.followRenames(want, cfg)
	for name, g := range e.gateways {
		// a change of the device's BBR profile reconnects the gateways
		// that follow it
		if w, ok := want[name]; !ok || !sameGateway(w, g.cfg) || cfg.BBRProfileFor(w) != g.bbr {
			g.cancel()
			delete(e.gateways, name)
		}
	}
	for name, g := range want {
		if _, ok := e.gateways[name]; ok {
			continue
		}
		ctx, cancel := context.WithCancel(e.runCtx)
		gs := &gatewayState{cancel: cancel, cfg: g, bbr: cfg.BBRProfileFor(g), st: GatewayStatus{Name: name}}
		e.gateways[name] = gs
		go e.joinLoop(ctx, gs)
	}
}

func sameGateway(a, b Gateway) bool {
	return a.Name == b.Name && slices.Equal(a.Addrs, b.Addrs) && a.Password == b.Password &&
		a.SNI == b.SNI && a.Insecure == b.Insecure && a.Cert == b.Cert && a.CA == b.CA && samePunch(a.Punch, b.Punch) &&
		a.MaxTx == b.MaxTx && a.MaxRx == b.MaxRx && a.BBRProfile == b.BBRProfile
}

// Retry reports whether the gateway exists and cuts its current backoff short, if any.
func (e *Engine) Retry(name string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	gs := e.gateways[name]
	if gs == nil {
		return false
	}
	gs.publicSoon()
	select {
	case gs.wake <- struct{}{}:
	default:
	}
	return true
}

// Gateways reports every configured gateway.
func (e *Engine) Gateways() []GatewayStatus {
	rates := e.node.PeerRates()
	versions := e.peerVersions()
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []GatewayStatus
	for _, g := range e.cfg.Load().Gateways {
		st := GatewayStatus{Name: g.Name, Contact: g.Contact.Usable()}
		if gs, ok := e.gateways[g.Name]; ok {
			st = gs.st
			st.Contact = e.contactLocked(gs) != nil
		}
		if st.Connected {
			// the peer is registered after the hello: ask core now
			peer := g.Name
			if st.Actual != "" {
				peer = st.Actual
			}
			switch {
			case !e.node.HasPeer(peer):
				st.Connected = false // hello answered, not registered yet
				st.Send = ""
			case st.Native:
				st.Mode = ""
			case e.node.IsRestricted(peer):
				st.Mode = "restricted"
			default:
				st.Mode = "full"
			}
			if st.Connected {
				attrs := e.node.PeerAttrs(peer)
				if eg := attrs[proto.AttrEgress]; len(eg) > 0 {
					st.Egress = eg
				}
				if fs, ok := attrs[proto.AttrExitIfaces]; ok {
					st.ExitIfaces = fs
				}
				st.LatencyMs, _ = e.node.PrimaryLatency(peer)
				if r, ok := rates[peer]; ok {
					st.TxRate, st.RxRate = r.TxRate, r.RxRate
				}
				st.Conns, st.ConnsUp = e.node.PeerConns(peer)
				if !st.Native {
					st.Version = versions[peer]
					st.NodeOnly = !HasRooms(st.Version)
				}
			}
		}
		switch {
		case g.Disabled:
			st.LastErr = "disabled"
			st.Phase = "disabled"
		case st.Connected:
			st.Phase = "connected"
		case st.Phase == "" || st.Phase == "connected":
			st.Phase = "connecting"
		}
		out = append(out, st)
	}
	return out
}

// peerVersions: the version each connected peer reported, by name.
func (e *Engine) peerVersions() map[string]string {
	versions := make(map[string]string)
	for _, peer := range e.node.Peers() {
		versions[peer.Name] = peer.Version
	}
	return versions
}

// setStatus updates gs's status while gs is still the gateway's current
// join loop: a loop cancelled by a reload must not overwrite its
// successor's status.
func (e *Engine) setStatus(gs *gatewayState, f func(*GatewayStatus)) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if cur, ok := e.gateways[gs.cfg.Name]; ok && cur == gs {
		f(&gs.st)
	}
}

// joinLoop keeps one gateway joined until ctx ends.
func (e *Engine) joinLoop(ctx context.Context, gs *gatewayState) {
	backoff := 2 * time.Second
	for ctx.Err() == nil {
		start := time.Now()
		e.setStatus(gs, func(s *GatewayStatus) { s.Phase, s.RetryAt = "connecting", time.Time{} })
		addr, err := e.join(ctx, gs)
		e.setStatus(gs, func(s *GatewayStatus) {
			s.Connected, s.Send, s.LatencyMs = false, "", 0
			if err != nil && ctx.Err() == nil {
				s.LastErr = err.Error()
			}
			if addr != "" {
				s.Addr = addr
			}
		})
		if ctx.Err() != nil {
			return
		}
		if time.Since(start) > time.Minute {
			backoff = 2 * time.Second
		}
		e.logf("gateway %s: %v (retry in %v)", gs.cfg.Name, err, backoff)
		wake := make(chan struct{}, 1)
		retryAt := time.Now().Add(backoff)
		e.setStatus(gs, func(s *GatewayStatus) {
			gs.wake = wake
			s.Phase, s.RetryAt = "retrying", retryAt
		})
		timer := time.NewTimer(time.Until(retryAt))
		select {
		case <-ctx.Done():
		case <-timer.C:
		case <-wake:
		case <-e.relayBack(gs):
			e.relayUsed(gs)
		}
		timer.Stop()
		e.setStatus(gs, func(s *GatewayStatus) {
			gs.wake = nil
			s.Phase, s.RetryAt = "connecting", time.Time{}
		})
		backoff = min(backoff*2, 30*time.Second)
	}
}

// join tries the gateway's addresses in order, then punches if configured,
// then meets it over public services if it gave a contact. It returns when
// the attachment ends.
func (e *Engine) join(ctx context.Context, gs *gatewayState) (string, error) {
	g := gs.cfg
	tlsCfg, err := tlsConfig(g)
	if err != nil {
		return "", err
	}
	var lastErr error
	for _, addr := range g.Addrs {
		ra, factory, err := e.resolveGateway(ctx, addr, time.Duration(g.HopInterval)*time.Second)
		if err != nil {
			lastErr = err
			continue
		}
		if g.Obfs != "" {
			factory = obfsFactory{inner: factory, psk: g.Obfs}
		}
		client, send, err := dialGateway(factory, ra, addr, gs.dial(tlsCfg))
		if err != nil {
			lastErr = fmt.Errorf("%s: %w", addr, err)
			continue
		}
		answered, err := e.attachGateway(ctx, gs, client, addr, send)
		if answered || ctx.Err() != nil {
			return addr, err
		}
		lastErr = err
	}
	if g.Punch != nil && ctx.Err() == nil {
		addr, err := e.joinPunched(ctx, gs, tlsCfg)
		if addr != "" || punch.Answered(err) || ctx.Err() != nil {
			return addr, err
		}
		lastErr = err
	}
	if ctx.Err() == nil && !signInRefused(lastErr) {
		addr, err := e.joinPublic(ctx, gs, tlsCfg)
		switch {
		case addr != "" || ctx.Err() != nil:
			return addr, err
		case errors.Is(err, errPublicSkipped):
		case lastErr != nil:
			lastErr = fmt.Errorf("%w; public services: %v", lastErr, err)
		default:
			lastErr = fmt.Errorf("public services: %w", err)
		}
	}
	if lastErr == nil {
		lastErr = errors.New("no way to the gateway")
	}
	return "", lastErr
}

// gatewayDial is what every login to one gateway uses.
type gatewayDial struct {
	password string
	tls      hyclient.TLSConfig
	// maxTx, maxRx: Brutal rates (bytes/s; 0 = BBR for that direction)
	maxTx, maxRx uint64
	bbr          string // BBR profile where not Brutal ("" = standard)
}

func (gs *gatewayState) dial(tlsCfg hyclient.TLSConfig) gatewayDial {
	return gatewayDial{password: gs.cfg.Password, tls: tlsCfg, maxTx: gs.cfg.MaxTx, maxRx: gs.cfg.MaxRx, bbr: gs.bbr}
}

// dialGateway logs in to a gateway at addr. host is the address as dialled
// ("name:port" or "ip:port"): with no SNI configured, a name is sent and
// checked, an IP is not sent but the certificate is still checked against
// it, as on hy2scale nodes. send says how this device sends on the
// connection (GatewayStatus.Send).
func dialGateway(factory hyclient.ConnFactory, addr net.Addr, host string, d gatewayDial) (hyclient.Client, string, error) {
	tlsCfg := d.tls
	tlsCfg.ServerName = coreclient.ServerName(tlsCfg.ServerName, host)
	client, info, err := hyclient.NewClient(&hyclient.Config{
		ConnFactory: factory,
		ServerAddr:  addr,
		Auth:        d.password,
		TLSConfig:   tlsCfg,
		QUICConfig: hyclient.QUICConfig{
			InitialStreamReceiveWindow: 8 << 20, MaxStreamReceiveWindow: 8 << 20,
			InitialConnectionReceiveWindow: 16 << 20, MaxConnectionReceiveWindow: 16 << 20,
		},
		// as hy2scale nodes dial their peers: Brutal only for a direction
		// with a rate, BBR (with the profile) elsewhere
		CongestionConfig: hyclient.CongestionConfig{BBRProfile: d.bbr},
		BandwidthConfig:  hyclient.BandwidthConfig{MaxTx: d.maxTx, MaxRx: d.maxRx},
	})
	if err != nil {
		return nil, "", err
	}
	return client, sendMode(info.Tx, d.bbr), nil
}

// sendMode names the congestion control of a connection's sending side as
// hy2scale nodes log it: Brutal at the rate settled in the login (tx,
// bytes/s), or BBR with its profile.
func sendMode(tx uint64, bbr string) string {
	if tx > 0 {
		return "brutal " + strconv.FormatFloat(float64(tx)*8/1e6, 'f', -1, 64) + " Mbps"
	}
	if bbr != "" {
		return "bbr (" + bbr + ")"
	}
	return "bbr"
}

func (e *Engine) attachGateway(ctx context.Context, gs *gatewayState, client hyclient.Client, addr, send string) (bool, error) {
	defer client.Close()
	g := gs.cfg
	answered := false
	attached, detach := context.WithCancel(ctx)
	defer detach()
	err := e.node.AttachAccess(ctx, g.Name, client, func(actual string) bool {
		answered = true
		e.mu.Lock()
		gs.publicSoon()
		e.mu.Unlock()
		e.setStatus(gs, func(s *GatewayStatus) {
			s.Connected, s.Since, s.Addr, s.LastErr, s.Send = true, time.Now(), addr, "", send
			s.Actual, s.Native = "", false
			if actual != g.Name {
				s.Actual = actual
			}
		})
		if actual != g.Name {
			e.logf("gateway %s reports the name %q", g.Name, actual)
		}
		e.tree.Kick()
		go e.fetchAttrs(ctx, actual)
		go e.followContact(attached, gs, client)
		return true
	})
	if errors.Is(err, node.ErrAccessRefused) && ctx.Err() == nil {
		// a plain Hysteria 2 server refuses the hello too: an exit then
		// (a hy2scale node without node access for this user is not used)
		return e.attachNative(ctx, gs, client, addr, send)
	}
	return answered, err
}

// fetchAttrs reads a gateway's attributes (egress, exit interfaces) as
// soon as it is registered, instead of at core's next 30 s round.
func (e *Engine) fetchAttrs(ctx context.Context, peer string) {
	for i := 0; i < 40 && ctx.Err() == nil; i++ {
		if e.node.HasPeer(peer) {
			if at, err := e.node.AttrsOf(peer); err == nil && at != nil {
				e.node.SetPeerAttrs(peer, at)
			}
			return
		}
		select {
		case <-ctx.Done():
		case <-time.After(250 * time.Millisecond):
		}
	}
}

func tlsConfig(g Gateway) (hyclient.TLSConfig, error) {
	// ServerName: the entry's SNI; dialGateway fills in the dialled host
	// when it is empty.
	t := hyclient.TLSConfig{ServerName: g.SNI, InsecureSkipVerify: g.Insecure}
	if g.CA != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(g.CA)) {
			return t, fmt.Errorf("gateway %s: ca: no certificate", g.Name)
		}
		t.RootCAs = pool
	}
	if g.Cert != "" {
		t.VerifyPeerCertificate = pinCert(g.Cert)
	}
	_ = tls.VersionTLS13
	return t, nil
}

// connFactory opens the hy2 client's UDP socket bound to the uplink.
type connFactory struct{ ctl Control }

func (f connFactory) New(addr net.Addr) (net.PacketConn, error) {
	lc := net.ListenConfig{Control: f.ctl}
	network := "udp"
	if ua, ok := addr.(*net.UDPAddr); ok {
		if ua.IP.To4() != nil {
			network = "udp4"
		} else {
			network = "udp6"
		}
	}
	return lc.ListenPacket(context.Background(), network, "")
}

// dialBypass dials from this device with the uplink binding. A host name
// is resolved by the engine's resolver (over the uplink), never by the
// system resolver: once the client's DNS is installed that is the client.
func (e *Engine) dialBypass(ctx context.Context, network, addr string) (net.Conn, error) {
	d := net.Dialer{Control: e.opts.Bypass, Timeout: 15 * time.Second}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return d.DialContext(ctx, network, addr)
	}
	ips, err := e.res.lookup(ctx, host)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for _, ip := range ips {
		c, err := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return c, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("%s: no address", host)
	}
	return nil, lastErr
}

// hopPorts: whether a gateway address's port part lists several ports
// ("5565,44000-45000"), for Hysteria 2 port hopping.
func hopPorts(port string) bool { return strings.ContainsAny(port, ",-") }

// firstPort is the first port of a port list ("5565,44000-45000" -> "5565").
func firstPort(port string) string {
	if !hopPorts(port) {
		return port
	}
	if ports := udphop.ParsePortUnion(port).Ports(); len(ports) > 0 {
		return strconv.Itoa(int(ports[0]))
	}
	return port
}

// resolveGateway resolves a gateway address: one port, or several, where
// the connection hops between them; every socket keeps the uplink binding.
func (e *Engine) resolveGateway(ctx context.Context, addr string, hop time.Duration) (net.Addr, hyclient.ConnFactory, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, nil, err
	}
	if !hopPorts(port) {
		ra, err := e.resolveUDP(ctx, addr)
		return ra, connFactory{e.opts.Bypass}, err
	}
	union := udphop.ParsePortUnion(port)
	if union == nil || len(union.Ports()) == 0 {
		return nil, nil, udphop.InvalidPortError{PortStr: port}
	}
	ra, err := e.resolveUDP(ctx, net.JoinHostPort(host, firstPort(port)))
	if err != nil {
		return nil, nil, err
	}
	return &udphop.UDPHopAddr{IP: ra.IP, Ports: union.Ports(), PortStr: port}, hopFactory{e.opts.Bypass, hop}, nil
}

// hopFactory opens a port-hopping connection whose every new socket has
// the uplink binding.
type hopFactory struct {
	ctl      Control
	interval time.Duration // 0 = the default
}

func (f hopFactory) New(addr net.Addr) (net.PacketConn, error) {
	ha := addr.(*udphop.UDPHopAddr)
	return udphop.NewUDPHopPacketConn(ha, udphop.HopIntervalConfig{Min: f.interval, Max: f.interval}, func() (net.PacketConn, error) {
		return connFactory{f.ctl}.New(&net.UDPAddr{IP: ha.IP})
	})
}

// resolveUDP resolves a gateway address with the engine's resolver.
func (e *Engine) resolveUDP(ctx context.Context, addr string) (*net.UDPAddr, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	p, err := net.LookupPort("udp", port)
	if err != nil {
		return nil, err
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip.Unmap(), uint16(p))), nil
	}
	ips, err := e.res.lookup(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("resolve %s: %w", host, err)
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("resolve %s: no address", host)
	}
	return &net.UDPAddr{IP: ips[0], Port: p}, nil
}

// Node exposes the core node (status views).
func (e *Engine) Node() *node.Node { return e.node }

// Tree exposes the node tree (status views).
func (e *Engine) Tree() *node.Tree { return e.tree }

// Exit exposes the exit engine (status views).
func (e *Engine) Exit() *exit.Engine { return e.exit }

// Names is the table of names the client's DNS answered, by address.
func (e *Engine) Names() *Names { return e.names }

// Config returns the configuration in effect (do not modify it).
func (e *Engine) Config() *Config { return e.cfg.Load() }

// UseGeoSet makes set the GeoIP databases: the client's store, which
// changes it in place as databases are installed, updated or removed.
func (e *Engine) UseGeoSet(set *geoip.Set) {
	e.geoOwned.Store(true)
	if old := e.geo.Swap(set); old != nil && old != set {
		old.Close()
	}
}

// loadGeoIP opens cfg's databases (replacing the loaded set), unless the
// store provides them.
func (e *Engine) loadGeoIP(cfg *Config) error {
	if e.geoOwned.Load() {
		return nil
	}
	if len(cfg.GeoIP) == 0 {
		if old := e.geo.Swap(nil); old != nil {
			old.Close()
		}
		return nil
	}
	set := geoip.NewSet()
	for _, p := range cfg.GeoIP {
		if _, err := set.Add(p); err != nil {
			set.Close()
			return fmt.Errorf("geoip %s: %w", p, err)
		}
	}
	if old := e.geo.Swap(set); old != nil {
		old.Close()
	}
	return nil
}

// GeoIP is the lookup rules use (nil without a database); the capture
// analysis must use the same one.
func (e *Engine) GeoIP() func(netip.Addr) (string, uint) {
	if s := e.geo.Load(); s != nil && s.Available() {
		return s.PolicyGeoIP
	}
	return nil
}

// GeoPlace is GeoIP with the place (first-level region and city, English
// names) for region and city conditions; nil without a database.
func (e *Engine) GeoPlace() func(netip.Addr) (country, region, city string, asn uint) {
	if s := e.geo.Load(); s != nil && s.Available() {
		return s.PolicyPlace
	}
	return nil
}

// GeoLookup describes ip with the loaded GeoIP databases (lang: en, zh,
// ko, …); ok is false without a database.
func (e *Engine) GeoLookup(ip netip.Addr, lang string) (geoip.Result, bool) {
	s := e.geo.Load()
	if s == nil || !s.Available() {
		return geoip.Result{}, false
	}
	return s.Lookup(ip, lang), true
}
