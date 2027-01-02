// Package client assembles a running client: the TUN and the system state
// that sends traffic into it (platform), the network stack that turns the
// TUN's packets into flows (netstack), the engine that decides and dials
// them, the DNS server, and the capture set derived from the policy.
//
// The kernel only decides whether a flow reaches the client; the client
// asks the platform for exactly the capture set (plus host routes for DNS
// answers that need them) and keeps the system in that state: after every
// system change it is told about, and periodically, it applies the wanted
// state again, and the platform repairs whatever differs.
package client

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/FrankoonG/hy2scale/clientkit/capture"
	"github.com/FrankoonG/hy2scale/clientkit/discovery"
	"github.com/FrankoonG/hy2scale/clientkit/dnssrv"
	"github.com/FrankoonG/hy2scale/clientkit/engine"
	"github.com/FrankoonG/hy2scale/clientkit/netstack"
	"github.com/FrankoonG/hy2scale/clientkit/overlay"
	"github.com/FrankoonG/hy2scale/clientkit/platform"
	"github.com/FrankoonG/hy2scale/core/mesh"
	"github.com/FrankoonG/hy2scale/core/policy"
	"github.com/FrankoonG/hy2scale/core/sockmark"
)

// The client's own addresses, inside the TUN: the benchmark range
// (RFC 2544) for IPv4 and a fixed ULA for IPv6 (built from bytes).
var (
	TunAddr4 = netip.AddrFrom4([4]byte{198, 19, 121, 1})
	DNSAddr4 = netip.AddrFrom4([4]byte{198, 19, 121, 2})
	TunAddr6 = netip.AddrFrom16([16]byte{0xfd, 0x68, 0x79, 0x32, 0x73, 0x63, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})
	DNSAddr6 = netip.AddrFrom16([16]byte{0xfd, 0x68, 0x79, 0x32, 0x73, 0x63, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2})
)

// Options of a client.
type Options struct {
	Platform platform.Platform
	// TunName: the device name hint; MTU: its MTU (0 = 1400).
	TunName string
	MTU     int
	// MaxPrefixes caps the capture routes per family (0 = 4096).
	MaxPrefixes int
	// Reconcile: the periodic re-apply (0 = 10 s).
	Reconcile time.Duration
	// Connect: capture traffic as soon as Run starts.
	Connect bool
	// OnLoss controls capture-loss protection (empty = block).
	OnLoss string
	Logf   func(format string, args ...any)
	// PortmapDescription: this install's UPnP mappings' description
	// (engine.PortmapDescription).
	PortmapDescription string
	// DefaultName is this device's name where the configuration has none.
	DefaultName string
	// Gateway and Gateway6 give the default gateways, where the program
	// cannot read the system's routes (engine.Options).
	Gateway, Gateway6 func() (netip.Addr, error)
}

// Client is one running client.
type Client struct {
	overlay    atomic.Pointer[overlay.Manager]
	rules      atomic.Pointer[ruleSession]
	packet     atomic.Pointer[packetRuntime]
	packetHold atomic.Pointer[[]engine.PacketRoute]
	opts       Options
	plat       platform.Platform
	processes  processLookup
	eng        *engine.Engine
	// hostCheck: member networks kept off the host (hostconflict.go)
	hostCheck hostConflicts
	// tunAddrs: the addresses last given to the Tun (ownSource)
	tunAddrs atomic.Pointer[[]netip.Addr]
	// sentBackLog: when a connection sent back was last logged (Unix time)
	sentBackLog atomic.Int64
	// public: the exits this device's connections to public services use
	public publicWay
	// uplinkFam: the uplink's families, read at most every few seconds
	uplinkFam uplinkFamilyCache
	rival     rivalCache
	// browser finds members' services for the system, where its own mDNS
	// cannot (nil elsewhere)
	browser atomic.Pointer[discovery.Browser]

	an    atomic.Pointer[capture.Analyzer]
	set   atomic.Pointer[capture.Set]
	hosts *hostRoutes

	// mu serialises the system state: publishing and releasing the TUN,
	// every Apply, and reloads.
	mu             sync.Mutex
	tun            platform.Tun // nil while not running
	tunMTU         int
	extra          []netip.Prefix // kept during a reload: the old capture set
	stats          Stats
	onLoss         string
	guard          platform.CaptureGuard
	guarded        []netip.Prefix
	guardInstalled bool

	uplinkDNS atomic.Pointer[[]string]
	flows     *flows
	dohAddrs  atomic.Pointer[map[netip.Addr]struct{}]
	dohNames  map[string][]netip.Addr // guarded by mu
	dohWake   chan struct{}
	proxyCtx  context.Context // guarded by mu
	proxy     *proxyListener

	// connMu serialises Connect and Disconnect; sess is the capture
	// session (nil = off).
	connMu sync.Mutex
	runCtx context.Context // set by Run
	sess   *session
	state  atomic.Pointer[State]
}

// session is one period of capture: the TUN, its stack and the reconcile
// loop.
type session struct {
	injectDiscovery func(netip.AddrPort, netip.AddrPort, []byte) error
	cancel          context.CancelFunc
	done            chan struct{}
}

// Capture states.
const (
	StateOff        = "off"
	StateConnecting = "connecting"
	StateOn         = "on"
	StateError      = "error" // the last connect failed or the session died
)

// State is whether the client captures traffic.
type State struct {
	State string    `json:"state"`
	Since time.Time `json:"since"`
	Error string    `json:"error,omitempty"`
}

// Stats counts what the client did to keep the system state.
type Stats struct {
	Applies    int       `json:"applies"`
	Repairs    int       `json:"repairs"` // applies that had to change something after the first
	LastRepair time.Time `json:"last_repair,omitzero"`
	LastReport string    `json:"last_report,omitempty"`
	LastError  string    `json:"last_error,omitempty"`
	// Shadowed: routes of another interface, more specific than a capture
	// route, that take part of the capture set away (found at the last
	// Apply; the client does not remove them).
	Shadowed []string `json:"shadowed,omitempty"`
}

// New builds a client for cfg; Run starts it.
func New(cfg *engine.Config, opts Options) (*Client, error) {
	if opts.Platform == nil {
		return nil, errors.New("client: no platform")
	}
	mode, err := NormalizeOnLoss(opts.OnLoss)
	if err != nil {
		return nil, err
	}
	opts.OnLoss = mode
	if opts.MTU == 0 {
		opts.MTU = 1400
	}
	if opts.MaxPrefixes == 0 {
		opts.MaxPrefixes = 4096
	}
	if opts.Reconcile == 0 {
		opts.Reconcile = 10 * time.Second
	}
	if opts.Logf == nil {
		opts.Logf = log.Printf
	}
	// Every socket core opens itself (DNS proxy upstreams, hole punching,
	// probes) gets the uplink binding too. Not sockmark.Install: that
	// would also bind net.DefaultResolver, whose servers are the client's
	// own DNS inside the TUN once it is installed.
	sockmark.SetControl(sockmark.ControlFunc(opts.Platform.BypassControl()))
	c := &Client{opts: opts, plat: opts.Platform, onLoss: mode, hosts: newHostRoutes(), flows: newFlows()}
	c.dohWake = make(chan struct{}, 1)
	c.setState(StateOff, nil)
	empty := []string{}
	c.uplinkDNS.Store(&empty)
	eng, err := engine.New(cfg, engine.Options{
		Bypass:    opts.Platform.BypassControl(),
		Upstreams: func() []string { return *c.uplinkDNS.Load() },
		Logf:      opts.Logf,

		PortmapDescription: opts.PortmapDescription,
		DefaultName:        opts.DefaultName,
		Gateway:            opts.Gateway,
		Gateway6:           opts.Gateway6,
		HostValues:         c.hostValues,
		HereFamilies:       c.uplinkFamilies,
	})
	if err != nil {
		return nil, err
	}
	c.eng = eng
	an, set, err := c.analyze(cfg)
	if err != nil {
		return nil, err
	}
	c.an.Store(an)
	c.set.Store(set)
	mesh.SetPublicControl(c.publicControl)
	return c, nil
}

func (c *Client) logf(format string, args ...any) { c.opts.Logf("[client] "+format, args...) }

// Engine exposes the engine (status views).
func (c *Client) Engine() *engine.Engine { return c.eng }

// Capture returns the current capture set.
func (c *Client) Capture() *capture.Set {
	set := c.set.Load()
	if c.rules.Load() == nil {
		return set
	}
	var extra []netip.Prefix
	for _, prefix := range c.dohRoutes() {
		if !set.Contains(prefix.Addr()) {
			extra = append(extra, prefix)
		}
	}
	if len(extra) == 0 {
		return set
	}
	combined := *set
	combined.Prefixes = guardSet(set.Prefixes, extra)
	return &combined
}

// Stats returns the reconcile counters.
func (c *Client) Stats() Stats {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.stats
}

// always: the client's own addresses, captured whatever the policy says.
func always() []netip.Prefix {
	return []netip.Prefix{netip.PrefixFrom(DNSAddr4, 32), netip.PrefixFrom(DNSAddr6, 128)}
}

// PreviewCapture is the capture set cfg would have, without applying it.
func (c *Client) PreviewCapture(cfg *engine.Config) (*capture.Set, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	_, set, err := c.analyze(cfg)
	return set, err
}

// analyze computes the capture analysis of cfg's policy.
func (c *Client) analyze(cfg *engine.Config) (*capture.Analyzer, *capture.Set, error) {
	active := cfg.ActivePolicy()
	p := active
	if p == nil || cfg.MembersOnly() {
		// nothing drawn in by the rules: no prefixes, no names' hosts
		p = policy.NewConfig()
	}
	geo, place := c.eng.GeoIP(), c.eng.GeoPlace()
	if geo == nil && len(cfg.GeoIP) > 0 {
		// a reload adding databases is analysed before the engine opens
		// them: with a lookup present the analysis treats geo conditions
		// as unknown (captures more), never as false
		geo = func(netip.Addr) (string, uint) { return "", 0 }
		place = func(netip.Addr) (string, string, string, uint) { return "", "", "", 0 }
	}
	mandatory := always()
	for _, route := range cfg.PacketRoutes {
		mandatory = append(mandatory, route.Prefix)
	}
	opts := capture.Options{MaxPrefixes: c.opts.MaxPrefixes, Always: mandatory, GeoIP: geo, GeoPlace: place}
	an, err := capture.New(p, policy.Direct, opts)
	if err != nil {
		return nil, nil, err
	}
	// the rule mode's dynamic way of the same rules, when the set taken is
	// another (the full or members-only way): told in the status, so the
	// way can be shown as it would work
	dynamic := func() *capture.Set {
		if cfg.Capture.Defaults().Mode != engine.CaptureRule || !cfg.RulesActive() || active == nil {
			return nil
		}
		da, err := capture.New(active, policy.Direct, opts)
		if err != nil {
			return nil
		}
		ds, err := da.Set()
		if err != nil {
			return nil
		}
		return ds
	}
	if cfg.FullCapture() {
		return an, &capture.Set{Full4: true, Full6: true, Prefixes: []netip.Prefix{
			netip.PrefixFrom(netip.IPv4Unspecified(), 0), netip.PrefixFrom(netip.IPv6Unspecified(), 0),
		}, Dynamic: dynamic()}, nil
	}
	set, err := an.Set()
	if err != nil {
		return nil, nil, err
	}
	if cfg.MembersOnly() {
		set.Dynamic = dynamic()
	}
	for _, k := range set.Causes {
		if k.Full {
			c.logf("rule %s/%s (%s) captures all traffic of a family", k.Policy, k.Rule, k.Path)
		}
	}
	return an, set, nil
}

// wantLocked is the system state the client wants now (c.mu held).
func (c *Client) wantLocked() platform.Config {
	want := platform.Config{
		MTU:   c.tunMTU,
		Addrs: []netip.Prefix{netip.PrefixFrom(TunAddr4, 32), netip.PrefixFrom(TunAddr6, 128)},
	}
	if c.rules.Load() != nil {
		want.Routes = splitDefaultRoutes(c.ruleRoutesLocked())
		want.DNS = []netip.Addr{DNSAddr4, DNSAddr6}
		want.BlockOtherDNS = c.plat.Capabilities().BlockOtherDNS
	}
	c.overlaySystem(&want)
	return want
}

func (c *Client) ruleRoutesLocked() []netip.Prefix {
	set := c.set.Load().Prefixes
	routes := slices.Clone(set)
	routes = append(routes, c.extra...)
	// a host inside the capture set's own prefixes needs no route (nor
	// guard filter) of its own: each change makes Windows authorize every
	// connection again, and with rules that capture everything every new
	// name would change them
	routes = append(routes, uncovered(c.hosts.wanted(), set)...)
	routes = append(routes, c.dohRoutes()...)
	if manager := c.overlay.Load(); manager != nil {
		routes = append(routes, overlayExitRoutes(manager)...)
	}
	return routes
}

// errNotRunning: the client has no TUN (not started, or stopped).
var errNotRunning = errors.New("client: not running")

// apply makes the system match the wanted state and counts repairs.
// repair says whether a change found here means something was disturbed
// (an event or the periodic check) rather than asked for.
func (c *Client) apply(why string, repair bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.applyLocked(why, repair)
}

func (c *Client) applyLocked(why string, repair bool) error {
	if c.tun == nil {
		return errNotRunning
	}
	var rep platform.Report
	err := c.applySystemLocked(&rep)
	c.stats.Applies++
	var shadowed []string // a new slice: Stats hands the old one out
	for _, p := range rep.Shadowed {
		shadowed = append(shadowed, p.String())
	}
	c.stats.Shadowed = shadowed
	changed := rep
	changed.Shadowed = nil // reported, not repaired
	if repair && !changed.Empty() {
		c.stats.Repairs++
		c.stats.LastRepair = time.Now()
		c.stats.LastReport = fmt.Sprintf("%s: %+v", why, rep)
		c.logf("repaired system state after %s: %+v", why, rep)
	}
	if err != nil {
		// once per kind of failure: a lasting one (an address another
		// adapter holds) would fill the log at every check
		if err.Error() != c.stats.LastError {
			c.logf("apply (%s): %v", why, err)
		}
		c.stats.LastError = err.Error()
	} else {
		c.stats.LastError = ""
	}
	return err
}

func (c *Client) applySystemLocked(report *platform.Report) error {
	want := c.wantLocked()
	addrs := make([]netip.Addr, 0, len(want.Addrs))
	for _, p := range want.Addrs {
		addrs = append(addrs, p.Addr().Unmap())
	}
	c.tunAddrs.Store(&addrs)
	if c.guard != nil && c.rules.Load() == nil {
		if err := c.guard.RemoveCaptureGuard(c.tun); err != nil {
			return err
		}
		c.guard, c.guarded, c.guardInstalled = nil, nil, false
	}
	if c.guard == nil {
		var err error
		*report, err = c.plat.Apply(c.tun, want)
		return err
	}
	excluded := c.guardExcludedLocked()
	next := excludeGuardPrefixes(c.ruleRoutesLocked(), excluded)
	union := excludeGuardPrefixes(guardSet(c.guarded, next), excluded)
	if err := c.syncGuardLocked(union); err != nil {
		return err
	}
	var err error
	*report, err = c.plat.Apply(c.tun, want)
	if err != nil {
		return err
	}
	if !slices.Equal(union, next) {
		return c.syncGuardLocked(next)
	}
	return nil
}

// onAnswer records a DNS answer and, when the policy may need them,
// installs host routes before the answer leaves. A route is only treated
// as installed after an Apply that included it succeeded; a query for an
// address still pending waits for (and repeats) that Apply.
func (c *Client) onAnswer(ctx context.Context, name string, addrs []netip.Addr, ttl time.Duration) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if c.rules.Load() == nil {
		return nil
	}
	c.eng.Names().Record(name, addrs, ttl)
	if !c.an.Load().Domain(name, addrs) {
		return nil
	}
	if !c.hosts.add(addrs, ttl) && (c.guard == nil || c.guardInstalled) {
		return nil // every address already installed
	}
	if coveredBy(c.set.Load().Prefixes, addrs) && (c.guard == nil || c.guardInstalled) {
		c.hosts.confirm(addrs) // already captured (and guarded) by the set
		return nil
	}
	if err := c.applyLocked("dns", false); err != nil {
		return fmt.Errorf("host routes for %s: %w", name, err)
	}
	c.hosts.confirm(addrs)
	return nil
}

func (c *Client) setState(st string, err error) {
	s := &State{State: st, Since: time.Now()}
	if err != nil {
		s.Error = err.Error()
	}
	c.state.Store(s)
}

// State reports whether the client captures traffic.
func (c *Client) State() State { return *c.state.Load() }

// Run runs the engine (gateways, node tree) until ctx ends; capture is
// switched with Connect and Disconnect (Options.Connect: at once). On
// return everything the client installed is removed.
func (c *Client) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	c.connMu.Lock()
	if c.eng.Config().DNSUpstreams == "" {
		if err := c.refreshUplinkDNS(); err != nil {
			c.logf("initial DNS discovery: %v", err)
		}
	}
	c.runCtx = ctx
	c.mu.Lock()
	c.proxyCtx = ctx
	if address := c.eng.Config().Proxy.Address(); address != "" {
		listener, err := net.Listen("tcp", address)
		if err != nil {
			c.logf("proxy listen: %v", err)
		} else {
			c.installProxyLocked(listener)
		}
	}
	c.mu.Unlock()
	c.connMu.Unlock()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); c.eng.Run(ctx) }()
	wg.Add(1)
	go func() { defer wg.Done(); c.watchPublic(ctx) }()
	if c.opts.Connect {
		if err := c.Connect(); err != nil {
			c.logf("connect: %v", err)
		}
	} else if err := c.SetOverlay(c.overlay.Load()); err != nil {
		c.logf("network: %v", err)
	}
	<-ctx.Done()
	c.mu.Lock()
	c.installProxyLocked(nil)
	c.proxyCtx = nil
	c.mu.Unlock()
	c.Disconnect()
	wg.Wait()
	return nil
}

// ErrNoRun: Connect before Run, or after it ended.
var ErrNoRun = errors.New("client: not running")

// Connect starts capturing: it checks the prerequisites, opens the TUN and
// applies the system state. It returns once traffic is captured, or with
// the reason it is not (the state is then StateError).
func (c *Client) Connect() error {
	return c.ConnectWithTun(c.opts.TunName, c.opts.MTU)
}

// ConnectWithTun uses the given device options for a new session only.
func (c *Client) ConnectWithTun(name string, mtu int) error {
	return c.ConnectWithTunOnLoss(name, mtu, c.opts.OnLoss)
}

// ConnectWithTunOnLoss applies the device and guard settings to a new session.
func (c *Client) ConnectWithTunOnLoss(name string, mtu int, onLoss string) error {
	c.connMu.Lock()
	defer c.connMu.Unlock()
	if c.sess != nil && c.rules.Load() != nil {
		return nil
	}
	if c.runCtx == nil || c.runCtx.Err() != nil {
		return ErrNoRun
	}
	c.setState(StateConnecting, nil)
	if mtu == 0 {
		mtu = 1400
	}
	mode, err := NormalizeOnLoss(onLoss)
	if err == nil {
		err = c.enableRulesLocked(name, mtu, mode)
	}
	if err != nil {
		c.setState(StateError, err)
		return err
	}
	c.setState(StateOn, nil)
	return nil
}

// followUplinkDNS reads the uplink's resolvers again after a change that
// can bring others: another uplink, but also another network on the same
// interface (its address or DNS changes, the uplink does not). The old
// ones stay when the uplink has none right now.
func (c *Client) followUplinkDNS(kind platform.EventKind) {
	switch kind {
	case platform.EventDefault, platform.EventAddress, platform.EventDNS:
	default:
		return
	}
	if c.eng.Config().DNSUpstreams != "" {
		return
	}
	old := c.UplinkDNS()
	if err := c.refreshUplinkDNS(); err != nil {
		return
	}
	if now := c.UplinkDNS(); !slices.Equal(old, now) {
		c.logf("uplink DNS: %s", strings.Join(now, ", "))
	}
}

func (c *Client) refreshUplinkDNS() error {
	upstreams, err := c.plat.UplinkDNS()
	if err != nil {
		return err
	}
	if len(upstreams) == 0 {
		return errors.New("uplink reports no DNS servers")
	}
	servers := make([]string, 0, len(upstreams))
	for _, addr := range upstreams {
		servers = append(servers, addr.String())
	}
	c.uplinkDNS.Store(&servers)
	return nil
}

func (c *Client) connectLocked(name string, mtu int, mode string) error {
	if mtu == 0 {
		mtu = 1400
	}
	c.mu.Lock()
	c.onLoss = mode
	c.mu.Unlock()
	var guard platform.CaptureGuard
	if mode == OnLossBlock {
		var supported bool
		guard, supported = c.plat.(platform.CaptureGuard)
		if !supported {
			return errors.New("capture guard unavailable on this platform")
		}
	}
	// Without a usable upstream the client's DNS could only fail: refuse
	// before touching the system.
	if c.rules.Load() != nil && c.eng.Config().DNSUpstreams == "" {
		if err := c.refreshUplinkDNS(); err != nil {
			return fmt.Errorf("no DNS upstream: %w", err)
		}
	}
	tun, err := c.plat.OpenTun(name, mtu)
	if err != nil {
		return fmt.Errorf("tun: %w", err)
	}
	ctx, cancel := context.WithCancel(c.runCtx)
	var dohUpdates []dohResult
	if c.rules.Load() != nil && blocksDoH(c.eng.Config()) {
		dohUpdates = c.resolveDoH(ctx)
	}
	h := &handler{client: c, ctx: ctx, cancel: cancel, dns: dnssrv.Server{
		Dial:        c.dialRuleDNS,
		LookupLocal: c.lookupLocal,
		Services:    c.lookupServices,
		BlockName:   c.blockDNSName,
		Families: func() (bool, bool) {
			f := c.eng.GlobalFamilies()
			return f.V4, f.V6
		},
		// under the rules, an address the rules send to an exit without
		// its family is not given out
		KeepAddr: c.eng.AnswerCarried,
		OnAnswer: func(name string, addrs []netip.Addr, ttl time.Duration) error {
			return c.onAnswer(ctx, name, addrs, ttl)
		},
	}}
	packetDev := &packetTun{Tun: tun, client: c}
	ns, err := netstack.New(packetDev, h)
	if err != nil {
		h.stop()
		tun.Close()
		return err
	}
	h.stack = ns
	c.mu.Lock()
	c.updateDoHLocked(dohUpdates)
	c.tun, c.tunMTU = tun, mtu
	c.guard = guard
	err = c.applyLocked("start", false)
	c.mu.Unlock()
	if err != nil {
		h.stop()
		c.stop()
		ns.Close()
		return fmt.Errorf("apply: %w", err)
	}
	c.plat.FlushDNSCache()

	sess := &session{cancel: h.stop, done: make(chan struct{}), injectDiscovery: ns.InjectDiscovery}
	c.sess = sess
	if manager := c.overlay.Load(); manager != nil {
		c.bindOverlayDiscovery(manager, sess)
	}
	go func() {
		var wg sync.WaitGroup
		wg.Add(5)
		go func() { defer wg.Done(); packetDev.runMesh(ctx) }()
		go func() { defer wg.Done(); packetDev.run(ctx) }()
		go func() { defer wg.Done(); c.reconcile(ctx) }()
		go func() { defer wg.Done(); c.watchDoH(ctx, c.dohWake) }()
		errc := make(chan error, 1)
		go func() { defer wg.Done(); errc <- ns.Run(ctx) }()
		var err error
		select {
		case <-ctx.Done():
		case err = <-errc:
		}
		h.stop()
		// Release and close under the lock: a late Apply then finds no
		// TUN. Closing the TUN unblocks the stack's reader.
		c.stop()
		ns.Close()
		wg.Wait()
		h.active.Wait()
		// done first: Disconnect waits for it holding connMu
		close(sess.done)
		if err != nil {
			c.logf("capture ended: %v", err)
			c.connMu.Lock()
			if c.sess == sess {
				c.sess = nil
				if manager := c.overlay.Load(); manager != nil {
					c.bindOverlayDiscovery(manager, nil)
				}
				if rules := c.rules.Swap(nil); rules != nil {
					rules.cancel()
				}
				c.setState(StateError, err)
			}
			c.connMu.Unlock()
		}
	}()
	return nil
}

// Disconnect stops capturing and removes what Connect installed.
func (c *Client) Disconnect() {
	c.connMu.Lock()
	defer c.connMu.Unlock()
	if rules := c.rules.Swap(nil); rules != nil {
		rules.cancel()
	}
	if c.runCtx != nil && c.runCtx.Err() == nil && c.hasOverlay() {
		if err := c.refreshOverlayLocked(); err != nil {
			c.setState(StateError, err)
			return
		}
	} else {
		c.closeTunLocked()
	}
	c.setState(StateOff, nil)
}

// Flows lists the live flows and the recently ended ones.
func (c *Client) Flows() (live, recent []FlowInfo) { return c.flows.Live(), c.flows.Recent() }

// CloseFlow ends a live flow (0: every live flow); it reports how many
// were closed.
func (c *Client) CloseFlow(id uint64) int {
	if id == 0 {
		return c.flows.CloseAll()
	}
	if c.flows.Close(id) {
		return 1
	}
	return 0
}

// Traffic reports the traffic totals.
func (c *Client) Traffic() Traffic { return c.flows.traffic() }

// TunName is the capture interface's system name ("" while off).
func (c *Client) TunName() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.tun == nil {
		return ""
	}
	return c.tun.Name()
}

// Platform exposes the platform (status views).
func (c *Client) Platform() platform.Platform { return c.plat }

// UplinkDNS reports the resolvers the client forwards to when the
// configuration names none (learned at connect).
func (c *Client) UplinkDNS() []string { return *c.uplinkDNS.Load() }

// Analyzer exposes the capture analysis of the policy in effect.
func (c *Client) Analyzer() *capture.Analyzer { return c.an.Load() }

// HostRoutes lists the host routes installed for DNS answers (not those
// the capture set's prefixes cover).
func (c *Client) HostRoutes() []netip.Prefix {
	c.mu.Lock()
	defer c.mu.Unlock()
	return uncovered(c.hosts.wanted(), c.set.Load().Prefixes)
}

// stop releases the system state and forgets the TUN. Safe to call after
// the TUN was closed (closing also releases).
func (c *Client) stop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.tun == nil {
		return
	}
	if err := c.plat.Release(c.tun); err != nil {
		c.logf("release: %v", err)
	}
	if c.guard != nil {
		if err := c.guard.RemoveCaptureGuard(c.tun); err != nil {
			c.stats.LastError = err.Error()
			c.logf("remove capture guard: %v", err)
		} else {
			c.guardInstalled = false
		}
	}
	c.guard, c.guarded = nil, nil
	c.dohNames = nil
	c.dohAddrs.Store(nil)
	c.tun.Close()
	c.tun = nil
}

// reconcile re-applies on system changes and periodically, and expires
// host routes.
func (c *Client) reconcile(ctx context.Context) {
	ev, err := c.plat.Watch(ctx)
	if err != nil {
		c.logf("watch: %v (periodic reconcile only)", err)
	}
	// The resolvers were read before the start, which can take seconds; at
	// boot the network comes up right then, and no event will tell.
	c.followUplinkDNS(platform.EventDefault)
	t := time.NewTicker(c.opts.Reconcile)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case e, ok := <-ev:
			if !ok {
				ev = nil
				continue
			}
			if e.Kind == platform.EventDefault || e.Kind == platform.EventAddress {
				c.uplinkFam.forget()
				c.eng.UplinkChanged()
			}
			c.followUplinkDNS(e.Kind)
			c.apply(fmt.Sprintf("event %d %s", e.Kind, e.Detail), true)
			if e.Kind == platform.EventDefault {
				c.signalDoH()
			}
		case <-t.C:
			c.followUplinkDNS(platform.EventDefault)
			c.mu.Lock()
			if c.hosts.expire() {
				c.applyLocked("expiry", false)
			} else {
				c.applyLocked("periodic", true)
			}
			c.mu.Unlock()
			c.eng.Names().Expire()
		}
	}
}

// Reload applies a new configuration. The new capture set is installed
// together with the old one before the engine switches to the new
// policy, and the old one is removed only after: no flow the new policy
// sends to an exit, or denies, can leave directly in between. When the
// union cannot be installed the old configuration stays.
func (c *Client) Reload(cfg *engine.Config) error {
	return c.ReloadAndCommit(cfg, nil)
}

// ReloadAndCommit applies cfg, then calls commit while other reloads and
// platform updates are excluded. A failing apply or commit restores the
// previous runtime configuration where possible. commit must not call Client.
func (c *Client) ReloadAndCommit(cfg *engine.Config, commit func() error) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	an, set, err := c.analyze(cfg)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	oldConfig, oldAnalyzer, oldSet := c.eng.Config(), c.an.Load(), c.set.Load()
	if c.tun != nil && (len(oldConfig.PacketRoutes) != 0 || len(cfg.PacketRoutes) != 0) {
		hold := append(slices.Clone(oldConfig.PacketRoutes), cfg.PacketRoutes...)
		c.packetHold.Store(&hold)
		defer c.packetHold.Store(nil)
	}
	var proxyCandidate net.Listener
	proxyAddress := cfg.Proxy.Address()
	proxyEndpoint, _ := netip.ParseAddrPort(proxyAddress)
	oldProxyEndpoint, _ := netip.ParseAddrPort(oldConfig.Proxy.Address())
	endpointChanged := proxyEndpoint.Port() != oldProxyEndpoint.Port() ||
		proxyEndpoint.Addr().Unmap() != oldProxyEndpoint.Addr().Unmap()
	updateProxy := c.proxyCtx != nil && c.proxyCtx.Err() == nil &&
		(endpointChanged || (proxyAddress != "" && c.proxy == nil))
	if updateProxy && proxyAddress != "" {
		proxyCandidate, err = net.Listen("tcp", proxyAddress)
		if err != nil {
			return fmt.Errorf("proxy listen: %w", err)
		}
		defer func() {
			if proxyCandidate != nil {
				proxyCandidate.Close()
			}
		}()
	}
	active := c.tun != nil
	if !active && cfg.DNSUpstreams == "" && len(c.UplinkDNS()) == 0 {
		if err := c.refreshUplinkDNS(); err != nil {
			c.logf("reload DNS discovery: %v", err)
		}
	}
	swapped := false
	rollback := func(cause error) error {
		if swapped {
			if active && c.extra == nil {
				c.extra = oldSet.Prefixes
				if err := c.applyLocked("reload rollback union", false); err != nil {
					c.extra = nil
					return errors.Join(cause, fmt.Errorf("rollback incomplete: could not restore previous capture coverage: %w", err))
				}
			}
			if err := c.eng.Reload(oldConfig); err != nil {
				c.extra = nil
				return errors.Join(cause, fmt.Errorf("rollback incomplete: runtime still uses the uncommitted configuration: %w", err))
			}
		}
		c.an.Store(oldAnalyzer)
		c.set.Store(oldSet)
		c.extra = nil
		if active {
			err := c.applyLocked("reload rollback", false)
			if swapped {
				c.plat.FlushDNSCache()
			}
			if err != nil {
				return errors.Join(cause, fmt.Errorf("rollback incomplete: previous engine configuration restored but platform state may differ: %w", err))
			}
		}
		return cause
	}
	c.set.Store(set)
	if active {
		c.extra = oldSet.Prefixes
		if err := c.applyLocked("reload union", false); err != nil {
			return rollback(fmt.Errorf("reload: capture routes: %w", err))
		}
	}
	if err := c.eng.Reload(cfg); err != nil {
		return rollback(err)
	}
	swapped = true
	c.an.Store(an)
	c.extra = nil
	if cfg.MembersOnly() {
		// the names' routes the rules wanted go with them, not at their TTL
		c.hosts.clear()
	}
	if active {
		if err := c.applyLocked("reload", false); err != nil {
			return rollback(fmt.Errorf("reload: finalize capture routes: %w", err))
		}
	}
	if commit != nil {
		if err := commit(); err != nil {
			return rollback(fmt.Errorf("publish configuration: %w", err))
		}
	}
	if updateProxy {
		c.installProxyLocked(proxyCandidate)
		proxyCandidate = nil
	}
	if active {
		c.plat.FlushDNSCache()
		if !blocksDoH(oldConfig) || cfg.DNSUpstreams != oldConfig.DNSUpstreams {
			c.signalDoH()
		}
	}
	return nil
}
