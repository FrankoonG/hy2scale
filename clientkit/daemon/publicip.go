package daemon

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/FrankoonG/hy2scale/core/mesh"
	"github.com/FrankoonG/hy2scale/clientkit/api"
)

// PublicIP finds this device's public IPv4 and IPv6 addresses as seen when
// it connects directly: over the uplink, never through the capture or an
// exit. Per family it asks the STUN servers first, then the HTTPS lookups;
// the first answer wins. A family that is not found keeps no address.
//
// Set the fields before Run or Detect; they are not changed afterwards.
type PublicIP struct {
	// Servers: "stun:host:port" entries and https URLs (an HTTPS GET that
	// answers with the address as text), in order of preference.
	Servers func() []string
	// Control binds a socket to the uplink (the platform's BypassControl);
	// nil: no binding.
	Control func(network, address string, c syscall.RawConn) error
	// Resolve resolves host for network "ip4" or "ip6" over the uplink;
	// nil: only address literals are usable.
	Resolve func(ctx context.Context, network, host string) ([]netip.Addr, error)
	// TLS for the HTTPS lookups (nil: the system roots).
	TLS       *tls.Config
	UserAgent string
	// Enabled: public services may be used now (nil: always). While it
	// reports false, no detection runs and no address is kept.
	Enabled func() bool
	// Local gives the uplink's own address of a family (4 or 6), shown
	// when no public one is found (nil: none).
	Local func(fam int) netip.Addr
	// Uplink names the current uplink; a change detects again at once
	// (nil: only the interval).
	Uplink func() string
	// STUNBudget and HTTPBudget bound each phase of one family
	// (0: 3 s and 4 s); Interval is the time between detections (0: 10
	// minutes); Poll how often Enabled and Uplink are read (0: 15 s).
	STUNBudget, HTTPBudget time.Duration
	Interval, Poll         time.Duration
	// OnChange is told the public addresses (zero: none) whenever they
	// change (nil: nobody).
	OnChange func(v4, v6 netip.Addr)

	mu     sync.Mutex
	v4, v6 PublicAddr
}

// set keeps the addresses found and tells OnChange when they differ.
func (p *PublicIP) set(v4, v6 PublicAddr) {
	p.mu.Lock()
	changed := p.v4.Addr != v4.Addr || p.v6.Addr != v6.Addr
	p.v4, p.v6 = v4, v6
	p.mu.Unlock()
	if changed && p.OnChange != nil {
		p.OnChange(v4.Addr, v6.Addr)
	}
}

// PublicAddr is a detected address and when it was last seen.
type PublicAddr struct {
	Addr netip.Addr
	Seen time.Time
}

// maxSTUNRace: how many STUN servers of one family are asked at once.
const maxSTUNRace = 4

// Current returns the addresses last found (zero: none).
func (p *PublicIP) Current() (v4, v6 PublicAddr) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.v4, p.v6
}

// Shown is what the status reports per family: the public address found,
// else the uplink's own address.
func (p *PublicIP) Shown() (v4, v6 netip.Addr) {
	a, b := p.Current()
	v4, v6 = a.Addr, b.Addr
	if p.Local != nil {
		if !v4.IsValid() {
			v4 = p.Local(4)
		}
		if !v6.IsValid() {
			v6 = p.Local(6)
		}
	}
	return v4, v6
}

// Clear forgets both addresses.
func (p *PublicIP) Clear() { p.set(PublicAddr{}, PublicAddr{}) }

// Detect looks for both families now, keeps what it found (a family not
// found is cleared) and returns it.
func (p *PublicIP) Detect(ctx context.Context) (v4, v6 PublicAddr) {
	if p.Enabled != nil && !p.Enabled() {
		p.Clear()
		return
	}
	var servers []string
	if p.Servers != nil {
		servers = p.Servers()
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); v4 = p.family(ctx, 4, servers) }()
	go func() { defer wg.Done(); v6 = p.family(ctx, 6, servers) }()
	wg.Wait()
	p.set(v4, v6)
	return v4, v6
}

// Run detects at once, then every Interval and whenever the uplink changes
// or detection becomes enabled, until ctx ends.
func (p *PublicIP) Run(ctx context.Context) {
	interval, poll := p.Interval, p.Poll
	if interval <= 0 {
		interval = 10 * time.Minute
	}
	if poll <= 0 {
		poll = 15 * time.Second
	}
	uplink := func() string {
		if p.Uplink == nil {
			return ""
		}
		return p.Uplink()
	}
	enabled := func() bool { return p.Enabled == nil || p.Enabled() }
	lastUplink, wasEnabled := uplink(), enabled()
	p.Detect(ctx)
	next := time.NewTimer(interval)
	defer next.Stop()
	tick := time.NewTicker(poll)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-next.C:
		case <-tick.C:
			now, on := uplink(), enabled()
			changed := now != lastUplink
			lastUplink = now
			if !on {
				if wasEnabled {
					p.Clear()
				}
				wasEnabled = false
				continue
			}
			if wasEnabled && !changed {
				continue
			}
			wasEnabled = true
			if changed {
				p.Clear() // the old network's addresses are not this one's
			}
		}
		p.Detect(ctx)
		if !next.Stop() {
			select {
			case <-next.C:
			default:
			}
		}
		next.Reset(interval)
	}
}

// family tries the STUN servers (raced), then the HTTPS lookups in order.
func (p *PublicIP) family(ctx context.Context, fam int, servers []string) PublicAddr {
	var stun, lookups []string
	for _, s := range servers {
		switch {
		case strings.HasPrefix(s, "stun:"):
			stun = append(stun, strings.TrimPrefix(s, "stun:"))
		case strings.HasPrefix(s, "https://"):
			lookups = append(lookups, s)
		}
	}
	if len(stun) > 0 {
		budget := p.STUNBudget
		if budget <= 0 {
			budget = 3 * time.Second
		}
		phase, cancel := context.WithTimeout(ctx, budget)
		a, err := p.raceSTUN(phase, fam, stun[:min(len(stun), maxSTUNRace)])
		cancel()
		if err == nil {
			return PublicAddr{Addr: a, Seen: time.Now()}
		}
	}
	if len(lookups) > 0 {
		budget := p.HTTPBudget
		if budget <= 0 {
			budget = 4 * time.Second
		}
		phase, cancel := context.WithTimeout(ctx, budget)
		defer cancel()
		for _, u := range lookups {
			if phase.Err() != nil {
				break
			}
			if a, err := p.lookupHTTPS(phase, fam, u); err == nil {
				return PublicAddr{Addr: a, Seen: time.Now()}
			}
		}
	}
	return PublicAddr{}
}

func (p *PublicIP) raceSTUN(ctx context.Context, fam int, servers []string) (netip.Addr, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		addr netip.Addr
		err  error
	}
	results := make(chan result, len(servers))
	for _, s := range servers {
		go func() {
			a, err := p.probeSTUN(ctx, fam, s)
			results <- result{a, err}
		}()
	}
	err := errors.New("no STUN server")
	for range servers {
		r := <-results
		if r.err == nil {
			return r.addr, nil
		}
		err = r.err
	}
	return netip.Addr{}, err
}

func (p *PublicIP) probeSTUN(ctx context.Context, fam int, server string) (netip.Addr, error) {
	host, portText, err := net.SplitHostPort(server)
	if err != nil {
		return netip.Addr{}, err
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return netip.Addr{}, fmt.Errorf("STUN port %q", portText)
	}
	addrs, err := p.resolve(ctx, fam, host)
	if err != nil {
		return netip.Addr{}, err
	}
	network := familyNet("udp", fam)
	listen := net.ListenConfig{Control: p.Control}
	for _, a := range addrs {
		socket, err := listen.ListenPacket(ctx, network, "")
		if err != nil {
			return netip.Addr{}, err
		}
		mapped, err := mesh.ProbeSTUN(ctx, socket, netip.AddrPortFrom(a, uint16(port)))
		socket.Close()
		if err == nil {
			if err = usablePublic(mapped.Addr(), fam); err == nil {
				return mapped.Addr().Unmap(), nil
			}
		}
		if ctx.Err() != nil {
			return netip.Addr{}, ctx.Err()
		}
	}
	return netip.Addr{}, fmt.Errorf("STUN %s: no answer", server)
}

// lookupHTTPS asks one HTTPS lookup, connecting over fam only.
func (p *PublicIP) lookupHTTPS(ctx context.Context, fam int, target string) (netip.Addr, error) {
	u, err := url.Parse(target)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return netip.Addr{}, errors.New("bad lookup URL")
	}
	dialer := net.Dialer{Control: p.Control}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if p.TLS != nil {
		tlsConfig = p.TLS.Clone()
	}
	transport := &http.Transport{
		Proxy: nil, // the lookup must leave over the uplink, never a proxy
		DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			addrs, err := p.resolve(ctx, fam, host)
			if err != nil {
				return nil, err
			}
			for _, a := range addrs {
				conn, dialErr := dialer.DialContext(ctx, familyNet("tcp", fam), net.JoinHostPort(a.String(), port))
				if dialErr == nil {
					return conn, nil
				}
				err = dialErr
				if ctx.Err() != nil {
					break
				}
			}
			return nil, err
		},
		TLSClientConfig:        tlsConfig,
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxResponseHeaderBytes: 16 << 10,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(_ *http.Request, via []*http.Request) error {
		if len(via) >= 3 {
			return errors.New("too many redirects")
		}
		return nil
	}}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return netip.Addr{}, err
	}
	if p.UserAgent != "" {
		request.Header.Set("User-Agent", p.UserAgent)
	}
	request.Header.Set("Accept", "text/plain, */*")
	response, err := client.Do(request)
	if err != nil {
		return netip.Addr{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return netip.Addr{}, fmt.Errorf("lookup status %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 512))
	if err != nil && len(body) == 0 {
		return netip.Addr{}, err
	}
	a, err := parseIPBody(body)
	if err != nil {
		return netip.Addr{}, err
	}
	if err := usablePublic(a, fam); err != nil {
		return netip.Addr{}, err
	}
	return a, nil
}

// resolve returns at most two addresses of fam for host.
func (p *PublicIP) resolve(ctx context.Context, fam int, host string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		a = a.Unmap()
		if !inFamily(a, fam) {
			return nil, fmt.Errorf("%s is not IPv%d", a, fam)
		}
		return []netip.Addr{a}, nil
	}
	if p.Resolve == nil {
		return nil, fmt.Errorf("%s: no resolver", host)
	}
	addrs, err := p.Resolve(ctx, familyNet("ip", fam), host)
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, a := range addrs {
		if a = a.Unmap(); inFamily(a, fam) {
			out = append(out, a)
			if len(out) == 2 {
				break
			}
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s: no IPv%d address", host, fam)
	}
	return out, nil
}

func familyNet(base string, fam int) string {
	if fam == 6 {
		return base + "6"
	}
	return base + "4"
}

func inFamily(a netip.Addr, fam int) bool {
	if fam == 4 {
		return a.Is4()
	}
	return a.Is6() && !a.Is4In6()
}

// usablePublic: a is a public unicast address of fam.
func usablePublic(a netip.Addr, fam int) error {
	a = a.Unmap()
	if !inFamily(a, fam) || a.Zone() != "" || !a.IsGlobalUnicast() || a.IsPrivate() {
		return fmt.Errorf("%s is not a public IPv%d address", a, fam)
	}
	return nil
}

// parseIPBody reads a lookup's answer: a bare address, or "ip=" on a line
// of a key=value listing (as Cloudflare's /cdn-cgi/trace serves).
func parseIPBody(body []byte) (netip.Addr, error) {
	text := strings.TrimSpace(string(body))
	if a, err := netip.ParseAddr(text); err == nil {
		return a.Unmap(), nil
	}
	scanner := bufio.NewScanner(strings.NewReader(text))
	for scanner.Scan() {
		key, value, ok := strings.Cut(strings.TrimSpace(scanner.Text()), "=")
		if !ok || strings.TrimSpace(key) != "ip" {
			continue
		}
		if a, err := netip.ParseAddr(strings.TrimSpace(value)); err == nil {
			return a.Unmap(), nil
		}
	}
	return netip.Addr{}, errors.New("no address in the lookup's answer")
}

// newPublicIP ties the detector to the list in use, the uplink and the
// engine's direct resolver. Finding the device's own address is not
// rendezvous: it runs whatever the public-services switch says.
func (k *Control) newPublicIP() *PublicIP {
	p := &PublicIP{UserAgent: k.userAgent()}
	// members see this device's public addresses (core keeps only public
	// unicast ones)
	p.OnChange = func(v4, v6 netip.Addr) {
		if m := k.OverlayManager(); m != nil {
			m.SetPublicAddrs(v4, v6)
		}
	}
	p.Servers = func() []string {
		if u := k.rendezvous.list; u != nil {
			return u.List().IPLookups()
		}
		return nil
	}
	p.Enabled = func() bool { return k.rendezvous.list != nil }
	if k.c != nil {
		p.Control = k.c.Platform().BypassControl()
		p.Resolve = k.c.Engine().LookupDirect
		p.Local = func(fam int) netip.Addr {
			u, err := k.c.Platform().Uplink()
			if err != nil {
				return netip.Addr{}
			}
			return uplinkAddr(u.Index, fam)
		}
		p.Uplink = func() string {
			u, err := k.c.Platform().Uplink()
			if err != nil {
				return ""
			}
			return fmt.Sprintf("%s/%d/%t/%t", u.Name, u.Index, u.V4, u.V6)
		}
	}
	return p
}

// PublicIP is the detector of this device's public addresses. A host may
// change its fields before Sample starts it (the development harness
// points it at local servers).
func (k *Control) PublicIP() *PublicIP { return k.publicIP }

func (k *Control) publicIPStatus() api.PublicIP {
	var out api.PublicIP
	if k.publicIP == nil {
		return out
	}
	v4, v6 := k.publicIP.Shown()
	if v4.IsValid() {
		out.IPv4 = v4.String()
	}
	if v6.IsValid() {
		out.IPv6 = v6.String()
	}
	return out
}

// uplinkAddr is the interface's first usable address of a family (4 or 6):
// not loopback, link-local or unspecified.
func uplinkAddr(index, fam int) netip.Addr {
	if index <= 0 {
		return netip.Addr{}
	}
	ifc, err := net.InterfaceByIndex(index)
	if err != nil {
		return netip.Addr{}
	}
	addrs, err := ifc.Addrs()
	if err != nil {
		return netip.Addr{}
	}
	for _, a := range addrs {
		prefix, err := netip.ParsePrefix(a.String())
		if err != nil {
			continue
		}
		ip := prefix.Addr().Unmap()
		if !inFamily(ip, fam) || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
			continue
		}
		return ip
	}
	return netip.Addr{}
}
