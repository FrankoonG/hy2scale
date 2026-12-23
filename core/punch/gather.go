package punch

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/FrankoonG/hy2scale/core/sockmark"
)

// PortMapFunc asks the local router to forward external UDP to local (a
// socket's address; an unspecified IP = the source towards the router).
// release ends the mapping.
type PortMapFunc func(ctx context.Context, local netip.AddrPort) (external netip.AddrPort, release func(), err error)

// Gatherer collects one side's candidates.
type Gatherer struct {
	Call   Caller
	Listen ListenFunc // nil = DefaultListen
	// Reflectors in preference order (MaxReflectors are probed per family).
	Reflectors []Reflector
	PortMap    PortMapFunc // nil = no port mapping
	// Mappings: when no reflector gave a mapping, the addresses other
	// servers (STUN) saw from sock, one new destination each, in probing
	// order; they are classified and offered like reflector mappings.
	Mappings func(ctx context.Context, sock net.PacketConn) []string
	// Guesses: when Mappings gave none for sock, addresses that may be sock's
	// all the same: the other side sends plain checks to them and nothing
	// else follows from them (no classification, prediction or birthday
	// method, no public address of this side; no_reflector stays the reason).
	Guesses func(sock net.PacketConn) []string
	// Manual: addresses the operator says this side is reached at: "ip" (the
	// socket's port) or "ip:port" (forwarded to the socket's port by the
	// operator).
	Manual  []string
	Timeout time.Duration // per probe (default 5 s)
	Logf    func(string, ...any)
	// Own: whether the interface with these addresses is one of this
	// program's own (a member network's); none of its addresses is offered.
	// nil = none is.
	Own func(addrs []netip.Addr) bool
	// Site: private addresses of the other side that this side is in contact
	// with already (its signalling runs over a connection to one): they are
	// of a site this side is on, whatever mapping either side knows.
	Site []netip.Addr
	// AllowLoopback: the other side's loopback candidates are taken (tests
	// on one host); never otherwise.
	AllowLoopback bool
}

// DefaultListen opens a socket through sockmark (the application's hook
// applies).
func DefaultListen(network string, _ net.IP, port int) (net.PacketConn, error) {
	return sockmark.ListenUDP(network, &net.UDPAddr{Port: port})
}

// Gathered is one family's socket and candidates.
type Gathered struct {
	Family string
	Sock   net.PacketConn
	Cands  []Cand
	// Mapped: the mappings reflectors saw, in probing order; Symmetric:
	// they differ in port (random or sequential, see NAT).
	Mapped    []string
	Symmetric bool
	NAT       NAT
	// Err: why no reflector mapping was learnt (the other candidates may
	// still work).
	Err error
	// MapErr: why the router gave no port mapping.
	MapErr  error
	release []func()
}

// Release ends the family's port mapping (the socket stays open).
func (g *Gathered) Release() {
	for _, f := range g.release {
		f()
	}
	g.release = nil
}

// Close releases the mapping and closes the socket.
func (g *Gathered) Close() {
	g.Release()
	if g.Sock != nil {
		g.Sock.Close()
	}
}

// Has reports whether the family has a candidate of kind.
func (g *Gathered) Has(kind string) bool {
	for _, c := range g.Cands {
		if c.Kind == kind {
			return true
		}
	}
	return false
}

func (gt *Gatherer) logf(f string, a ...any) {
	if gt.Logf != nil {
		gt.Logf(f, a...)
	}
}

// Gather opens the family's socket and collects its candidates: host,
// reflector mappings, the router's port mapping, manual. err only when the
// socket cannot be opened.
func (gt *Gatherer) Gather(ctx context.Context, family string) (*Gathered, error) {
	listen := gt.Listen
	if listen == nil {
		listen = DefaultListen
	}
	timeout := gt.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	g := &Gathered{Family: family}
	network := Network(family)
	var raddr net.IP
	for _, rf := range gt.Reflectors {
		if ua := rf.addrIn(family); ua != nil {
			raddr = ua.IP
			break
		}
	}
	hits, port, err := probe(ctx, gt.Call, listen, gt.Reflectors, family, 0, timeout, gt.logf)
	if err != nil && port == 0 && err != ErrNoReflector {
		return nil, err
	}
	var mapped []string
	for _, h := range hits {
		mapped = append(mapped, h.addr)
	}
	g.Mapped, g.Err = mapped, err
	sock, err := listen(network, raddr, port)
	if err != nil {
		return nil, err
	}
	g.Sock = sock
	port = sock.LocalAddr().(*net.UDPAddr).Port
	if len(mapped) == 0 && gt.Mappings != nil {
		mctx, cancel := context.WithTimeout(ctx, 2*timeout)
		for _, m := range gt.Mappings(mctx, sock) {
			if a, err := netip.ParseAddrPort(m); err == nil && FamilyOf(a.Addr()) == family {
				mapped = append(mapped, netip.AddrPortFrom(a.Addr().Unmap(), a.Port()).String())
			}
		}
		cancel()
		if len(mapped) > 0 {
			g.Mapped, g.Err = mapped, nil
		}
	}
	g.NAT.Mapping, g.NAT.Delta = Classify(mapped)
	g.Symmetric = g.NAT.Mapping == MapRandom || g.NAT.Mapping == MapSequential
	seen := map[string]bool{}
	add := func(addr, kind string) {
		if !seen[addr] {
			seen[addr] = true
			g.Cands = append(g.Cands, Cand{Addr: addr, Kind: kind})
		}
	}
	host := hostIPs(sock, family, gt.Own)
	for _, ip := range host {
		add(netip.AddrPortFrom(ip, uint16(port)).String(), KindHost)
	}
	if !g.Symmetric {
		for _, m := range mapped {
			add(m, KindSrflx)
		}
	}
	if g.NAT.Mapping == MapSequential {
		for _, a := range Predict(mapped[len(mapped)-1], g.NAT.Delta) {
			add(a, KindPredict)
		}
	}
	if len(mapped) == 0 && gt.Guesses != nil {
		for _, m := range gt.Guesses(sock) {
			if a, err := netip.ParseAddrPort(m); err == nil && FamilyOf(a.Addr()) == family {
				add(netip.AddrPortFrom(a.Addr().Unmap(), a.Port()).String(), KindPredict)
			}
		}
	}
	var routerExt netip.Addr
	if gt.PortMap != nil {
		local := netip.AddrPortFrom(netip.IPv4Unspecified(), uint16(port))
		if family == IPv6 {
			local = netip.AddrPortFrom(netip.IPv6Unspecified(), uint16(port))
		}
		if la, ok := sock.LocalAddr().(*net.UDPAddr); ok {
			if ip, ok := netip.AddrFromSlice(la.IP); ok && !ip.IsUnspecified() {
				local = netip.AddrPortFrom(ip.Unmap(), uint16(port))
			}
		}
		pctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		ext, release, err := gt.PortMap(pctx, local)
		cancel()
		switch {
		case err != nil:
			g.MapErr = err // most routers have none: not logged
		case ext.IsValid() && FamilyOf(ext.Addr()) == family:
			add(ext.String(), KindMap)
			g.release = append(g.release, release)
			routerExt = ext.Addr()
		default:
			release()
		}
	}
	for _, m := range gt.Manual {
		host, p, err := net.SplitHostPort(m)
		if err != nil {
			host, p = m, strconv.Itoa(port)
		}
		ip, err := netip.ParseAddr(host)
		if err != nil || FamilyOf(ip) != family {
			continue
		}
		pn, err := strconv.Atoi(p)
		if err != nil || pn <= 0 || pn > 65535 {
			continue
		}
		add(netip.AddrPortFrom(ip.Unmap(), uint16(pn)).String(), KindManual)
	}
	// the filtering is not probed (a reflector's packets from another port
	// would follow the probe logins): unknown
	g.NAT.PortMap = g.Has(KindMap)
	g.NAT.CGNAT = BehindCGNAT(host, routerExt)
	return g, nil
}

// GatherAll gathers every family concurrently; families whose socket fails
// are left out (their error logged).
func (gt *Gatherer) GatherAll(ctx context.Context, families []string) []*Gathered {
	out := make([]*Gathered, len(families))
	var wg sync.WaitGroup
	for i, f := range families {
		wg.Add(1)
		go func() {
			defer wg.Done()
			g, err := gt.Gather(ctx, f)
			if err != nil {
				gt.logf("[punch] %s socket: %v", f, err)
				return
			}
			out[i] = g
		}()
	}
	wg.Wait()
	res := out[:0]
	for _, g := range out {
		if g != nil {
			res = append(res, g)
		}
	}
	return res
}

// maxHost bounds the host candidates per family.
const maxHost = 8

// hostIPs: the socket's own address when it is bound to one, else the
// usable addresses of the system's interfaces in family (at most maxHost, see
// OrderHost).
func hostIPs(sock net.PacketConn, family string, own func([]netip.Addr) bool) []netip.Addr {
	if la, ok := sock.LocalAddr().(*net.UDPAddr); ok {
		if ip, ok := netip.AddrFromSlice(la.IP); ok && !ip.Unmap().IsUnspecified() {
			ip = ip.Unmap()
			if FamilyOf(ip) == family {
				return []netip.Addr{ip}
			}
			return nil
		}
	}
	ips := OrderHost(systemIPs(family, own))
	if len(ips) > maxHost {
		ips = ips[:maxHost]
	}
	return ips
}

// overlayRanges: mostly given to virtual interfaces (this program's networks,
// other VPNs, a client's own TUN), but a LAN may use them too.
var overlayRanges = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("fc00::/7"),
}

// OrderHost puts interface addresses in the order they are offered: few are,
// and virtual interfaces must not crowd out the LAN's address. Those of
// overlayRanges come last; otherwise the order is kept.
func OrderHost(ips []netip.Addr) []netip.Addr {
	var first, last []netip.Addr
	for _, ip := range ips {
		ip = ip.Unmap()
		if slices.ContainsFunc(overlayRanges, func(p netip.Prefix) bool { return p.Contains(ip) }) {
			last = append(last, ip)
		} else {
			first = append(first, ip)
		}
	}
	return append(first, last...)
}
