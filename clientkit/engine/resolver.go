package engine

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/FrankoonG/hy2scale/core/policy"

	"github.com/FrankoonG/hy2scale/clientkit/dnssrv"
)

// resolver resolves names on this device through upstream servers reached
// over the uplink. It must never use the system resolver: once the client
// installs its own DNS, the system resolver is the client itself.
type resolver struct {
	e *Engine
	r *net.Resolver

	mu sync.Mutex
	// silent: upstreams that did not answer, until when they go last
	silent map[string]time.Time
}

// silentFor: how long an upstream that did not answer goes last.
const silentFor = 30 * time.Second

func newResolver(e *Engine) *resolver {
	rs := &resolver{e: e}
	rs.r = &net.Resolver{PreferGo: true, Dial: (&dnssrv.Server{Dial: rs.dial}).Resolver()}
	return rs
}

// upstreams: the configured servers, else those the host reports (the
// uplink's own resolvers, captured before the client installed its DNS).
func (rs *resolver) upstreams() []string {
	var out []string
	add := func(s string) {
		if s = strings.TrimSpace(s); s == "" {
			return
		}
		if _, _, err := net.SplitHostPort(s); err != nil {
			s = net.JoinHostPort(s, "53")
		}
		out = append(out, s)
	}
	for _, s := range strings.Split(rs.e.cfg.Load().DNSUpstreams, ",") {
		add(s)
	}
	if len(out) == 0 && rs.e.opts.Upstreams != nil {
		for _, s := range rs.e.opts.Upstreams() {
			add(s)
		}
	}
	return out
}

// ErrNoUpstream: no DNS upstream is configured or known.
var ErrNoUpstream = errors.New("no DNS upstream: configure one or let the daemon report the uplink's")

// pick chooses an upstream: in the order configured, as the system does,
// those that did not answer lately last, and not one this query has tried.
func (rs *resolver) pick(ctx context.Context, ups []string) string {
	now := time.Now()
	rs.mu.Lock()
	defer rs.mu.Unlock()
	order := make([]string, 0, len(ups))
	var last []string
	for _, up := range ups {
		if until, ok := rs.silent[up]; ok && now.Before(until) {
			last = append(last, up)
		} else {
			order = append(order, up)
		}
	}
	order = append(order, last...)
	attempts := dnssrv.AttemptsOf(ctx)
	if attempts == nil {
		return order[0]
	}
	server, silent := attempts.Pick(order)
	if silent != "" {
		if rs.silent == nil {
			rs.silent = map[string]time.Time{}
		}
		rs.silent[silent] = now.Add(silentFor)
	}
	return server
}

// dial opens a connection to an upstream over the uplink.
func (rs *resolver) dial(ctx context.Context, network string) (net.Conn, error) {
	return rs.dialUpstream(ctx, network, nil)
}

func (rs *resolver) dialUpstream(ctx context.Context, network string, cfg *Config) (net.Conn, error) {
	if cfg != nil && cfg.Capture.Mode == CaptureGlobal {
		if conn, ok, err := rs.e.dialExitDNS(ctx, network, cfg); ok {
			return conn, err
		}
	}
	ups := rs.upstreams()
	if cfg != nil && cfg.Capture.Mode == CaptureGlobal {
		// through the exit to resolvers out there; inside the tunnel,
		// UDP too is out of reach of anything on the way
		ups = rs.e.remoteDNS(cfg)
	}
	if len(ups) == 0 {
		return nil, ErrNoUpstream
	}
	up := rs.pick(ctx, ups)
	if cfg != nil && cfg.Capture.Mode == CaptureGlobal {
		conn, _, err := rs.e.dialExit(policy.WithDecided(ctx), globalDecision(cfg), network, up, 0)
		return conn, err
	}
	d := net.Dialer{Control: rs.e.opts.Bypass, Timeout: 5 * time.Second}
	return d.DialContext(ctx, network, up)
}

func (rs *resolver) lookup(ctx context.Context, name string) ([]net.IP, error) {
	addrs, err := rs.r.LookupNetIP(ctx, "ip", name)
	if err != nil {
		return nil, err
	}
	out := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, net.IP(a.Unmap().AsSlice()))
	}
	return out, nil
}

// Names remembers which name each address was answered for (the client's
// DNS answers), for dst_domain of flows to those addresses.
type Names struct {
	mu sync.RWMutex
	m  map[netip.Addr]nameEntry
}

type nameEntry struct {
	name    string
	expires time.Time
}

// minNameTTL keeps a name a little past short TTLs: applications reuse
// addresses after their TTL ends.
const minNameTTL = 10 * time.Minute

func newNames() *Names { return &Names{m: map[netip.Addr]nameEntry{}} }

// Record notes that name resolved to addrs with ttl.
func (n *Names) Record(name string, addrs []netip.Addr, ttl time.Duration) {
	exp := time.Now().Add(max(ttl, minNameTTL))
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, a := range addrs {
		n.m[a.Unmap()] = nameEntry{name: name, expires: exp}
	}
}

// Lookup returns the name addr was last answered for ("" = none).
func (n *Names) Lookup(addr netip.Addr) string {
	n.mu.RLock()
	en, ok := n.m[addr.Unmap()]
	n.mu.RUnlock()
	if !ok || time.Now().After(en.expires) {
		return ""
	}
	return en.name
}

// Expire drops entries past their time.
func (n *Names) Expire() {
	now := time.Now()
	n.mu.Lock()
	defer n.mu.Unlock()
	for a, en := range n.m {
		if now.After(en.expires) {
			delete(n.m, a)
		}
	}
}

// DialDNS opens a connection to a DNS upstream for the client's DNS server.
func (e *Engine) DialDNS(ctx context.Context, network string) (net.Conn, error) {
	return e.res.dialUpstream(ctx, network, e.cfg.Load())
}

// LookupDirect resolves host for network ("ip", "ip4" or "ip6") through
// the upstreams reached over the uplink whatever the capture mode, for the
// daemon's own traffic that must leave directly (never through an exit).
func (e *Engine) LookupDirect(ctx context.Context, network, host string) ([]netip.Addr, error) {
	addresses, err := e.res.r.LookupNetIP(ctx, network, host)
	for index := range addresses {
		addresses[index] = addresses[index].Unmap()
	}
	return addresses, err
}

// LookupHost resolves host with the client's DNS routing mode.
func (e *Engine) LookupHost(ctx context.Context, host string) ([]netip.Addr, error) {
	resolver := e.res.r
	if cfg := e.cfg.Load(); cfg.Capture.Mode == CaptureGlobal {
		resolver = &net.Resolver{PreferGo: true, Dial: (&dnssrv.Server{Dial: func(ctx context.Context, _ string) (net.Conn, error) {
			return e.res.dialUpstream(ctx, "tcp", cfg)
		}, Network: "tcp"}).Resolver()}
	}
	addresses, err := resolver.LookupNetIP(ctx, "ip", host)
	for index := range addresses {
		addresses[index] = addresses[index].Unmap()
	}
	return addresses, err
}
