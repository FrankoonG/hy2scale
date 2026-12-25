// Package pubip detects the public (external) IPv4 or IPv6 address seen by
// the internet when connecting through a specific interface.
//
// The caller supplies the dial and resolve functions, so the probe traffic
// (including DNS) leaves through whatever interface or user-space stack the
// caller binds them to. The package only ever asks for the requested family:
// STUN probes dial "udp4"/"udp6", HTTP probes dial "tcp4"/"tcp6", and DNS is
// resolved with "ip4"/"ip6". There is never a fallback to the other family.
//
// Server entries:
//
//	stun:host:port        RFC 5389/8489 Binding request (port defaults to 3478)
//	https://host/path     plain-text IP or Cloudflare-trace style "ip=" body
//	http://host/path      same, without TLS (meant for private/test servers)
package pubip

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/FrankoonG/hy2scale/core/sockmark"
)

// DialFunc dials a connection. network is always one of tcp4, tcp6, udp4,
// udp6 and address is an "ip:port" literal of the matching family.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// ResolveFunc resolves host to addresses. network is "ip4" or "ip6".
type ResolveFunc func(ctx context.Context, network, host string) ([]netip.Addr, error)

// Result is the outcome of one Detect call.
type Result struct {
	IP      netip.Addr // detected address; invalid when Err != nil
	Server  string     // server entry that answered (or the last one tried on failure)
	Err     error
	Checked time.Time
}

// PerServerTimeout bounds the time spent on a single server entry
// (resolution, dial and exchange). The overall Detect call is additionally
// bounded by its ctx.
var PerServerTimeout = 4 * time.Second

// stunRetransmit is the delay before the single STUN retransmission.
const stunRetransmit = 1500 * time.Millisecond

// maxAddrsPerServer limits how many resolved addresses of one host are tried.
const maxAddrsPerServer = 2

// The default servers come from the public-services list ([ip]); nothing is
// built in. Until a list has been accepted there are none, and detection
// with no configured servers finds nothing.
var defaults atomic.Pointer[[]string]

// SetDefaults replaces the default servers (the list's, in order).
func SetDefaults(servers []string) {
	c := slices.Clone(servers)
	defaults.Store(&c)
}

// Defaults are the default servers (nil before a list).
func Defaults() []string {
	if p := defaults.Load(); p != nil {
		return slices.Clone(*p)
	}
	return nil
}

// Detect tries servers in order and returns the first valid address of the
// requested family (4 or 6). If every server fails, the last error is
// returned. dial and resolve may be nil, in which case the system dialer and
// resolver are used (no interface binding).
func Detect(ctx context.Context, family int, dial DialFunc, resolve ResolveFunc, servers []string) Result {
	res := Result{}
	if family != 4 && family != 6 {
		res.Err = fmt.Errorf("pubip: invalid family %d", family)
		res.Checked = time.Now()
		return res
	}
	if len(servers) == 0 {
		res.Err = errors.New("pubip: no servers")
		res.Checked = time.Now()
		return res
	}
	if dial == nil {
		dial = sockmark.Dialer(net.Dialer{}).DialContext
	}
	if resolve == nil {
		resolve = net.DefaultResolver.LookupNetIP
	}
	p := &prober{family: family, dial: dial, resolve: resolve}
	var lastErr error
	for _, s := range servers {
		if err := ctx.Err(); err != nil {
			if lastErr == nil {
				lastErr = err
			} else {
				lastErr = fmt.Errorf("%w (last: %v)", err, lastErr)
			}
			break
		}
		res.Server = s
		sctx, cancel := context.WithTimeout(ctx, PerServerTimeout)
		ip, err := p.probe(sctx, s)
		cancel()
		if err == nil {
			res.IP = ip
			res.Err = nil
			res.Checked = time.Now()
			return res
		}
		lastErr = fmt.Errorf("pubip: %s: %w", s, err)
	}
	res.Err = lastErr
	res.Checked = time.Now()
	return res
}

type prober struct {
	family  int
	dial    DialFunc
	resolve ResolveFunc
}

func (p *prober) suffix() string {
	if p.family == 6 {
		return "6"
	}
	return "4"
}

func (p *prober) probe(ctx context.Context, server string) (netip.Addr, error) {
	switch {
	case strings.HasPrefix(server, "stun:"):
		return p.probeSTUN(ctx, strings.TrimPrefix(server, "stun:"))
	case strings.HasPrefix(server, "https://"), strings.HasPrefix(server, "http://"):
		return p.probeHTTP(ctx, server)
	default:
		return netip.Addr{}, fmt.Errorf("unsupported server entry")
	}
}

// lookup returns up to maxAddrsPerServer addresses of the probe family for
// host. IP literals are accepted only when they match the family.
func (p *prober) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		a = a.Unmap()
		if !p.familyOK(a) {
			return nil, fmt.Errorf("address %s is not IPv%d", a, p.family)
		}
		return []netip.Addr{a}, nil
	}
	addrs, err := p.resolve(ctx, "ip"+p.suffix(), host)
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, a := range addrs {
		a = a.Unmap()
		if p.familyOK(a) {
			out = append(out, a)
			if len(out) == maxAddrsPerServer {
				break
			}
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no IPv%d address for %s", p.family, host)
	}
	return out, nil
}

func (p *prober) familyOK(a netip.Addr) bool {
	if p.family == 4 {
		return a.Is4()
	}
	return a.Is6() && !a.Is4In6()
}

// validAnswer reports whether a is a usable public-address answer of the
// probe family.
func (p *prober) validAnswer(a netip.Addr) error {
	if !a.IsValid() {
		return errors.New("invalid address in answer")
	}
	a = a.Unmap()
	if !p.familyOK(a) {
		return fmt.Errorf("answer %s is not IPv%d", a, p.family)
	}
	if a.Zone() != "" || a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() ||
		a.IsLinkLocalUnicast() || a.IsInterfaceLocalMulticast() {
		return fmt.Errorf("answer %s is not a usable public address", a)
	}
	return nil
}
