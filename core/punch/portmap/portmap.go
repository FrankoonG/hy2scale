// Package portmap asks the local router to forward a UDP port: PCP
// (RFC 6887), NAT-PMP (RFC 6886) and UPnP IGD (v1 and v2). It yields
// port-mapping candidates for hole punching. Nothing happens unless Map or
// Probe is called; every socket goes through core/sockmark.
//
// Map tries the protocols at once: PCP and NAT-PMP share the gateway's port
// 5351 (PCP first, NAT-PMP when the server answers version 0 or not at
// all), UPnP discovery runs beside them and maps only when neither did, so
// one Map creates at most one mapping. Preference: PCP, NAT-PMP, UPnP. The
// protocol that worked is remembered per gateway and tried alone first next
// time.
//
// Gaps: no PCP ANNOUNCE listening (a router restart is noticed at the next
// renewal), no PCP PEER / THIRD_PARTY, no UPnP pinholes (WANIPv6
// FirewallControl): IPv6 pinholes come from PCP only.
package portmap

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/FrankoonG/hy2scale/core/sockmark"
)

// Protocol names (Lease.Proto, Probe, Options.Disable).
const (
	PCP    = "pcp"
	NATPMP = "natpmp"
	UPnP   = "upnp"
)

// Options configure a Client. The zero value is usable.
type Options struct {
	// Gateway and Gateway6 override default-gateway discovery (IPv4 /
	// IPv6). An IPv6 link-local gateway needs its zone.
	Gateway  func() (netip.Addr, error)
	Gateway6 func() (netip.Addr, error)
	Disable  []string // protocols to skip: "pcp", "natpmp", "upnp"
	Logf     func(format string, a ...any)
	// Timeout bounds one Map, renewal or Probe (default 4s).
	Timeout time.Duration
	// PMPPort and SSDPPort replace the well-known ports 5351 (PCP and
	// NAT-PMP) and 1900 (SSDP), for tests.
	PMPPort, SSDPPort uint16
	// Description is this install's UPnP mappings' description, the same
	// across restarts ("" = "udp-portmap"): CleanupStale removes only
	// mappings with it, one of OldDescriptions (this install's earlier
	// ones) or an earlier version's. Several instances on one LAN address
	// must use different ones; nothing fixed in it should mark the product.
	Description     string
	OldDescriptions []string
}

// Client maps ports on the default gateway. Safe for concurrent use.
type Client struct {
	o     Options
	mu    sync.Mutex
	known map[netip.Addr]string   // gateway → the protocol that worked
	igds  map[netip.Addr]*igd     // gateway → its discovered IGD
	held  map[netip.AddrPort]bool // UPnP mappings of live leases (gateway, external port)
}

// New returns a Client; it opens nothing until used.
func New(o Options) *Client {
	return &Client{o: o, known: map[netip.Addr]string{}, igds: map[netip.Addr]*igd{}, held: map[netip.AddrPort]bool{}}
}

// CleanupStale deletes the permanent UPnP mappings earlier runs on this
// host left behind (a router taking only permanent leases keeps them when a
// run ends without deleting them): UDP, to this host's LAN address, with
// this package's description (Options.Description or OldDescriptions, or one of an
// earlier version), none of a live lease. It returns how many it deleted. Call it at startup.
func (c *Client) CleanupStale(ctx context.Context) (int, error) {
	if !c.enabled(UPnP) {
		return 0, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 4*c.timeout())
	defer cancel()
	gw, err := c.gateway(false)
	if err != nil {
		return 0, err
	}
	src, err := c.sourceTo(ctx, gw)
	if err != nil {
		return 0, err
	}
	g, err := c.findIGD(ctx, src, gw)
	if err != nil {
		return 0, err
	}
	held := func(port uint16) bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.held[netip.AddrPortFrom(gw, port)]
	}
	hc := httpClient(src)
	defer hc.CloseIdleConnections()
	removed := 0
	var errs []error
	for i := range g.services {
		s := &g.services[i]
		ports, err := g.stale(ctx, hc, s, src, held)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, p := range ports {
			if held(p) {
				continue
			}
			if err := g.remove(ctx, s, p); err != nil {
				errs = append(errs, err)
				continue
			}
			removed++
			c.logf("upnp: removed a stale permanent mapping of UDP %d on %s", p, gw)
		}
	}
	return removed, errors.Join(errs...)
}

var errGatewayChanged = errors.New("portmap: gateway changed")

func (c *Client) logf(format string, a ...any) {
	if c.o.Logf != nil {
		c.o.Logf("portmap: "+format, a...)
	}
}

func (c *Client) enabled(p string) bool { return !slices.Contains(c.o.Disable, p) }

func (c *Client) timeout() time.Duration {
	if c.o.Timeout > 0 {
		return c.o.Timeout
	}
	return 4 * time.Second
}

func (c *Client) pmpPort() uint16 {
	if c.o.PMPPort != 0 {
		return c.o.PMPPort
	}
	return 5351
}

func (c *Client) ssdpPort() uint16 {
	if c.o.SSDPPort != 0 {
		return c.o.SSDPPort
	}
	return 1900
}

func (c *Client) gateway(v6 bool) (netip.Addr, error) {
	f := defaultGateway4
	if v6 {
		f = defaultGateway6
		if c.o.Gateway6 != nil {
			f = c.o.Gateway6
		}
	} else if c.o.Gateway != nil {
		f = c.o.Gateway
	}
	gw, err := f()
	if err != nil {
		return netip.Addr{}, err
	}
	if !v6 {
		gw = gw.Unmap()
	}
	if !gw.IsValid() || gw.Is4() == v6 {
		return netip.Addr{}, errNoGateway
	}
	return gw, nil
}

// sourceTo is the local address the system uses towards gw.
func (c *Client) sourceTo(ctx context.Context, gw netip.Addr) (netip.Addr, error) {
	conn, err := sockmark.DialContext(ctx, "udp", netip.AddrPortFrom(gw, c.pmpPort()).String())
	if err != nil {
		return netip.Addr{}, err
	}
	defer conn.Close()
	ua, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		return netip.Addr{}, errors.New("portmap: no local address")
	}
	a, _ := netip.AddrFromSlice(ua.IP)
	return a.Unmap(), nil
}

// mapping is one granted mapping.
type mapping struct {
	proto string
	gw    netip.Addr
	local netip.AddrPort // the internal address mapped
	ext   netip.AddrPort
	life  time.Duration // granted
	at    time.Time     // granted at
	nonce [12]byte      // PCP
	igd   *igd          // UPnP
	svc   *igdService   // UPnP
}

func (m *mapping) expires() time.Time { return m.at.Add(m.life) }

// Map asks the router to forward external UDP to local, the socket's own
// address. When local's IP is unspecified (0.0.0.0, or [::] of a
// dual-stack socket), the LAN source address the system uses towards the
// IPv4 gateway is mapped (Lease.Local tells which). An explicit global IPv6
// address opens a PCP pinhole on the IPv6 gateway instead.
//
// Map returns within Options.Timeout (or ctx). The lease then lives on its
// own (ctx no longer matters): it is renewed before it expires, re-created
// when lost, and deleted by Close. lifetime 0 means 2h.
func (c *Client) Map(ctx context.Context, local netip.AddrPort, lifetime time.Duration) (*Lease, error) {
	if lifetime <= 0 {
		lifetime = 2 * time.Hour
	}
	if local.Port() == 0 {
		return nil, errors.New("portmap: local port 0")
	}
	m, err := c.establish(ctx, local, lifetime, nil)
	if err != nil {
		return nil, err
	}
	lctx, cancel := context.WithCancel(context.Background())
	l := &Lease{c: c, req: local, life: lifetime, m: m, ch: make(chan netip.AddrPort, 1),
		ctx: lctx, cancel: cancel, done: make(chan struct{})}
	go l.run()
	return l, nil
}

// establish creates a mapping: the remembered protocol first, else all.
// prev (a lost mapping) gives the external port and nonce to ask for again.
func (c *Client) establish(ctx context.Context, local netip.AddrPort, life time.Duration, prev *mapping) (*mapping, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout())
	defer cancel()
	ip := local.Addr().Unmap()
	v6 := ip.Is6() && !ip.IsUnspecified()
	gw, err := c.gateway(v6)
	if err != nil {
		return nil, err
	}
	if !ip.IsValid() || ip.IsUnspecified() {
		if ip, err = c.sourceTo(ctx, gw); err != nil {
			return nil, err
		}
	}
	local = netip.AddrPortFrom(ip.WithZone(""), local.Port())
	m := &mapping{gw: gw, local: local}
	if prev != nil && prev.gw == gw && prev.local == local {
		m.ext, m.nonce = prev.ext, prev.nonce
	} else {
		rand.Read(m.nonce[:])
	}
	if v6 {
		if !c.enabled(PCP) {
			return nil, errors.New("portmap: IPv6 needs pcp")
		}
		m.proto = PCP
		return m, c.mapWith(ctx, m, life)
	}
	c.mu.Lock()
	p := c.known[gw]
	c.mu.Unlock()
	if p != "" && c.enabled(p) {
		m.proto = p
		if err := c.mapWith(ctx, m, life); err == nil {
			return m, nil
		} else {
			c.logf("%s on %s failed (%v): trying all", p, gw, err)
		}
		c.mu.Lock()
		delete(c.known, gw)
		delete(c.igds, gw)
		c.mu.Unlock()
	}
	if err := c.race(ctx, m, life); err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.known[gw] = m.proto
	c.mu.Unlock()
	c.logf("%s mapped %s → %s on %s (%v)", m.proto, m.ext, m.local, gw, m.life)
	return m, nil
}

// race runs 5351 (PCP, then NAT-PMP) and UPnP discovery at once; UPnP maps
// only when 5351 did not.
func (c *Client) race(ctx context.Context, m *mapping, life time.Duration) error {
	type found struct {
		g   *igd
		err error
	}
	var upnpCh chan found
	uctx, ucancel := context.WithCancel(ctx)
	defer ucancel()
	if c.enabled(UPnP) {
		upnpCh = make(chan found, 1)
		go func() {
			g, err := c.findIGD(uctx, m.local.Addr(), m.gw)
			upnpCh <- found{g, err}
		}()
	}
	var errs []error
	if c.enabled(PCP) || c.enabled(NATPMP) {
		err := c.map5351(ctx, m, life)
		if err == nil {
			return nil
		}
		errs = append(errs, err)
	}
	if upnpCh != nil {
		f := <-upnpCh
		if f.err == nil {
			m.proto, m.igd = UPnP, f.g
			err := c.mapWith(ctx, m, life)
			if err == nil {
				return nil
			}
			errs = append(errs, err)
		} else {
			errs = append(errs, fmt.Errorf("upnp: %w", f.err))
		}
	}
	if len(errs) == 0 {
		return errors.New("portmap: every protocol disabled")
	}
	return fmt.Errorf("portmap: no mapping on %s: %w", m.gw, errors.Join(errs...))
}

// map5351: PCP MAP with a NAT-PMP external-address query beside it (that
// creates nothing); NAT-PMP maps only when PCP failed.
func (c *Client) map5351(ctx context.Context, m *mapping, life time.Duration) error {
	gwap := netip.AddrPortFrom(m.gw, c.pmpPort())
	type ext struct {
		ip  netip.Addr
		err error
	}
	var pmpCh chan ext
	if c.enabled(NATPMP) {
		pmpCh = make(chan ext, 1)
		go func() {
			ip, _, err := pmpExternal(ctx, m.local.Addr(), gwap)
			pmpCh <- ext{ip, err}
		}()
	}
	var errs []error
	if c.enabled(PCP) {
		m.proto = PCP
		err := c.mapWith(ctx, m, life)
		if err == nil {
			return nil
		}
		errs = append(errs, fmt.Errorf("pcp: %w", err))
	}
	if pmpCh != nil {
		e := <-pmpCh
		if e.err != nil {
			errs = append(errs, fmt.Errorf("natpmp: %w", e.err))
		} else {
			m.proto = NATPMP
			err := c.pmpMapWith(ctx, m, life, e.ip)
			if err == nil {
				return nil
			}
			errs = append(errs, fmt.Errorf("natpmp: %w", err))
		}
	}
	return errors.Join(errs...)
}

// mapWith creates or renews m with m.proto, asking for m.ext. On success m
// holds the grant.
func (c *Client) mapWith(ctx context.Context, m *mapping, life time.Duration) error {
	gwap := netip.AddrPortFrom(m.gw, c.pmpPort())
	switch m.proto {
	case PCP:
		sugg := m.ext
		if !sugg.IsValid() {
			sugg = netip.AddrPortFrom(netip.Addr{}, m.local.Port())
		}
		g, err := pcpMap(ctx, m.local.Addr(), gwap, m.nonce, m.local.Port(), sugg, life)
		if code, ok := err.(pcpError); ok && code == pcpCannotProvideExternal {
			g, err = pcpMap(ctx, m.local.Addr(), gwap, m.nonce, m.local.Port(), netip.AddrPort{}, life)
		}
		if err != nil {
			return err
		}
		m.ext, m.life, m.at = g.ext, g.life, time.Now()
		return nil
	case NATPMP:
		ip, _, err := pmpExternal(ctx, m.local.Addr(), gwap)
		if err != nil {
			return err
		}
		return c.pmpMapWith(ctx, m, life, ip)
	case UPnP:
		if m.igd == nil {
			g, err := c.findIGD(ctx, m.local.Addr(), m.gw)
			if err != nil {
				return err
			}
			m.igd = g
		}
		svc, ip, port, err := m.igd.add(ctx, m.local, m.ext.Port(), life)
		if err != nil {
			c.mu.Lock()
			delete(c.igds, m.gw)
			c.mu.Unlock()
			return err
		}
		m.svc, m.ext, m.life, m.at = svc, netip.AddrPortFrom(ip, port), life, time.Now()
		c.mu.Lock()
		c.held[netip.AddrPortFrom(m.gw, port)] = true
		c.mu.Unlock()
		return nil
	}
	return fmt.Errorf("portmap: unknown protocol %q", m.proto)
}

func (c *Client) pmpMapWith(ctx context.Context, m *mapping, life time.Duration, ip netip.Addr) error {
	if !ip.Is4() || ip.IsUnspecified() {
		return fmt.Errorf("no external address (%v)", ip)
	}
	sugg := m.ext.Port()
	if sugg == 0 {
		sugg = m.local.Port()
	}
	port, granted, _, err := pmpMap(ctx, m.local.Addr(), netip.AddrPortFrom(m.gw, c.pmpPort()), m.local.Port(), sugg, life)
	if err != nil {
		return err
	}
	m.ext, m.life, m.at = netip.AddrPortFrom(ip, port), granted, time.Now()
	return nil
}

// findIGD returns the gateway's IGD (cached).
func (c *Client) findIGD(ctx context.Context, src, gw netip.Addr) (*igd, error) {
	c.mu.Lock()
	g := c.igds[gw]
	c.mu.Unlock()
	if g != nil && g.src == src {
		return g, nil
	}
	g, err := discoverIGD(ctx, src, gw, c.ssdpPort())
	if err != nil {
		return nil, err
	}
	g.desc, g.old = c.o.Description, c.o.OldDescriptions
	c.mu.Lock()
	c.igds[gw] = g
	c.mu.Unlock()
	return g, nil
}

// unmap deletes m (best effort).
func (c *Client) unmap(ctx context.Context, m *mapping) error {
	gwap := netip.AddrPortFrom(m.gw, c.pmpPort())
	switch m.proto {
	case PCP:
		_, err := pcpMap(ctx, m.local.Addr(), gwap, m.nonce, m.local.Port(), netip.AddrPort{}, 0)
		return err
	case NATPMP:
		_, _, _, err := pmpMap(ctx, m.local.Addr(), gwap, m.local.Port(), 0, 0)
		return err
	case UPnP:
		if m.igd == nil || m.svc == nil {
			return nil
		}
		c.mu.Lock()
		delete(c.held, netip.AddrPortFrom(m.gw, m.ext.Port()))
		c.mu.Unlock()
		return m.igd.remove(ctx, m.svc, m.ext.Port())
	}
	return nil
}

// renew renews m in place of a copy (same protocol and gateway).
func (c *Client) renew(ctx context.Context, m *mapping, life time.Duration) (*mapping, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout())
	defer cancel()
	gw, err := c.gateway(m.gw.Is6())
	if err != nil {
		return nil, err
	}
	if gw != m.gw {
		return nil, errGatewayChanged
	}
	n := *m
	if err := c.mapWith(ctx, &n, life); err != nil {
		return nil, err
	}
	return &n, nil
}

// Probe reports which protocols the IPv4 gateway answers, without mapping
// (diagnostics). Disabled protocols are left out.
func (c *Client) Probe(ctx context.Context) (map[string]bool, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout())
	defer cancel()
	gw, err := c.gateway(false)
	if err != nil {
		return nil, err
	}
	src, err := c.sourceTo(ctx, gw)
	if err != nil {
		return nil, err
	}
	gwap := netip.AddrPortFrom(gw, c.pmpPort())
	out := map[string]bool{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	probe := func(p string, f func() error) {
		if !c.enabled(p) {
			return
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := f()
			if err != nil {
				c.logf("probe %s on %s: %v", p, gw, err)
			}
			mu.Lock()
			out[p] = err == nil
			mu.Unlock()
		}()
	}
	probe(PCP, func() error { return pcpAnnounce(ctx, src, gwap) })
	probe(NATPMP, func() error { _, _, err := pmpExternal(ctx, src, gwap); return err })
	probe(UPnP, func() error { _, err := c.findIGD(ctx, src, gw); return err })
	wg.Wait()
	return out, nil
}

// Lease is a granted mapping kept alive until Close.
type Lease struct {
	c    *Client
	req  netip.AddrPort // as asked (re-mapped from this when lost)
	life time.Duration

	mu   sync.Mutex
	m    *mapping
	lost bool

	ch     chan netip.AddrPort
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
	once   sync.Once
	err    error
}

// External is the mapped public address; the zero value while the mapping
// is lost (expired without renewal, being re-created).
func (l *Lease) External() netip.AddrPort {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.lost {
		return netip.AddrPort{}
	}
	return l.m.ext
}

// Local is the internal address mapped (the LAN source when Map got an
// unspecified IP).
func (l *Lease) Local() netip.AddrPort {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.m.local
}

// Proto is "pcp", "natpmp" or "upnp".
func (l *Lease) Proto() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.m.proto
}

// Gateway is the router holding the mapping.
func (l *Lease) Gateway() netip.Addr {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.m.gw
}

// Changes delivers External whenever it changes (the zero value when the
// mapping is lost); only the latest value is kept. Closed by Close.
func (l *Lease) Changes() <-chan netip.AddrPort { return l.ch }

func (l *Lease) publish(v netip.AddrPort) {
	for {
		select {
		case l.ch <- v:
			return
		default:
		}
		select {
		case <-l.ch:
		default:
		}
	}
}

// run renews at half the granted lifetime; a failed renewal is retried
// until the mapping expires, then it is re-created from scratch (any
// protocol, the current gateway) with backoff.
func (l *Lease) run() {
	defer close(l.done)
	var retry time.Duration
	for {
		l.mu.Lock()
		m, lost := l.m, l.lost
		l.mu.Unlock()
		wait := retry
		if wait == 0 {
			wait = max(m.life/2, time.Second)
		}
		t := time.NewTimer(wait)
		select {
		case <-l.ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		var n *mapping
		var err error
		if !lost {
			n, err = l.c.renew(l.ctx, m, l.life)
			if err != nil && (errors.Is(err, errGatewayChanged) || !time.Now().Before(m.expires())) {
				l.mu.Lock()
				l.lost, lost = true, true
				l.mu.Unlock()
				l.publish(netip.AddrPort{})
				l.c.logf("%s mapping %s lost: %v", m.proto, m.ext, err)
			}
		}
		if lost {
			n, err = l.c.establish(l.ctx, l.req, l.life, m)
		}
		if l.ctx.Err() != nil {
			return
		}
		if err != nil {
			l.c.logf("renewing %s %s: %v", m.proto, m.ext, err)
			if lost {
				retry = min(max(retry*2, 2*time.Second), time.Minute)
			} else {
				retry = max(m.life/8, time.Second)
			}
			continue
		}
		retry = 0
		l.mu.Lock()
		l.m, l.lost = n, false
		l.mu.Unlock()
		if lost || n.ext != m.ext {
			l.publish(n.ext)
		}
	}
}

// Close stops renewing and deletes the mapping (best effort, bounded). The
// error is the deletion's.
func (l *Lease) Close() error {
	l.once.Do(func() {
		l.cancel()
		<-l.done
		l.mu.Lock()
		m := l.m
		l.mu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		l.err = l.c.unmap(ctx, m)
		cancel()
		close(l.ch)
	})
	return l.err
}
