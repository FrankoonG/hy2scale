package mesh

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/FrankoonG/hy2scale/core/punch"
)

// A mapping (server-reflexive address) is advertised only when two
// independent observers agree on its IP: STUN servers of different operators,
// or members reflecting it. One STUN operator, a poisoned DNS answer for its
// name or one member cannot make this device advertise an address of their
// choosing on their own. Ports may differ between observers (a NAT giving a
// port per destination); all mappings with the agreed IP are kept.
func (plane *relay) publicPunchGatherer(gatherer punch.Gatherer) punch.Gatherer {
	public := plane.manager.publicLanes.Load()
	if public == nil {
		return gatherer
	}
	gatherer.Mappings = func(ctx context.Context, socket net.PacketConn) []string {
		ctx, stop := context.WithCancel(ctx)
		defer stop()
		stopPlane := context.AfterFunc(plane.packets.ctx, stop)
		defer stopPlane()
		changed := public.catalog.Changed()
		go func() {
			select {
			case <-changed:
				stop()
			case <-ctx.Done():
			}
		}()
		local, ok := socket.LocalAddr().(*net.UDPAddr)
		if !ok {
			return nil
		}
		ipv4 := local.IP.To4() != nil
		var observed []mappingObservation
		successes := 0
		var failures []string
		for _, endpoint := range public.catalog.stunServers() {
			// past publicMappingServers only until two agree: a network may
			// send some destinations out by another public address
			if ctx.Err() != nil || successes >= publicMappingServers && len(agreedMappings(observed)) != 0 {
				break
			}
			started := time.Now()
			address, err := discoverPublicMapping(ctx, socket, endpoint.Address, ipv4)
			if ctx.Err() != nil {
				break
			}
			if err == nil {
				stamp, latency := time.Now(), time.Since(started).Milliseconds()
				public.catalog.SetHealth(endpoint.ID, &PublicHealth{LastOK: &stamp, LatencyMS: &latency})
				observed = append(observed, mappingObservation{address, "stun/" + publicOperator(publicEndpointHost(endpoint))})
				successes++
				continue
			}
			public.catalog.SetHealth(endpoint.ID, &PublicHealth{Error: "binding unavailable"})
			reason := "no answer"
			if errors.Is(err, errSTUNName) {
				reason = "name not resolved"
			}
			failures = append(failures, publicEndpointHost(endpoint)+": "+reason)
		}
		mapped := agreedMappings(observed)
		if len(mapped) == 0 && ctx.Err() == nil && public == plane.manager.publicLanes.Load() && !public.catalog.Snapshot().NeverPublic {
			observed = append(observed, plane.gatherMemberReflections(ctx, socket, ipv4)...)
			if ctx.Err() == nil {
				mapped = agreedMappings(observed)
			}
		}
		if len(mapped) == 0 && ipv4 {
			public.noteUnmapped(successes, failures)
		} else if ipv4 {
			public.unmapped.Store(nil)
		}
		// remembered as this device's own (an exit refuses it) only when a
		// STUN server reported it and another observer agreed: members
		// reflecting alone could otherwise make the exit refuse any address
		// or push its real one out
		if len(mapped) != 0 {
			if addr, err := netip.ParseAddrPort(mapped[0]); err == nil && stunConfirmed(observed, addr.Addr()) {
				plane.manager.noteOwnPublic(addr.Addr())
			}
		}
		return mapped
	}
	return gatherer
}

// noteUnmapped logs that a punch learnt no public address and which STUN
// servers failed, once until that changes.
func (public *publicTransport) noteUnmapped(answered int, failures []string) {
	slices.Sort(failures)
	note := strings.Join(failures, ", ")
	switch {
	case answered > 1:
		note = fmt.Sprintf("%d answered, no two with the same address; %s", answered, note)
	case answered == 1:
		note = "one answered, which is not enough; " + note
	case note == "":
		note = "no server to ask"
	}
	if last := public.unmapped.Swap(&note); last == nil || *last != note {
		slog.Info("no public address agreed on for a punch", "stun", note)
	}
}

type mappingObservation struct {
	addr   netip.AddrPort
	source string // the observer: a STUN operator or a member
}

// agreedMappings: the observed mappings whose IP at least two independent
// observers reported (the IP most of them reported, when several are).
func agreedMappings(observed []mappingObservation) []string {
	sources := make(map[netip.Addr]map[string]bool)
	for _, item := range observed {
		ip := item.addr.Addr().Unmap()
		if sources[ip] == nil {
			sources[ip] = make(map[string]bool)
		}
		sources[ip][item.source] = true
	}
	var best netip.Addr
	for ip, seen := range sources {
		if len(seen) >= 2 && (!best.IsValid() || len(seen) > len(sources[best]) || len(seen) == len(sources[best]) && ip.Less(best)) {
			best = ip
		}
	}
	if !best.IsValid() && len(sources) == 1 {
		// one member and nothing else (no STUN server answered): taken at
		// its word, its answer crosses an authenticated channel (no DNS, no
		// forgery on the way), unlike a lone STUN answer
		for ip, seen := range sources {
			for source := range seen {
				if len(seen) == 1 && strings.HasPrefix(source, "member/") {
					best = ip
				}
			}
		}
	}
	if !best.IsValid() {
		return nil
	}
	// every observation is kept, repeats included: the punch reads the NAT's
	// behaviour (a port kept per destination or not) from them
	var mapped []string
	for _, item := range observed {
		if item.addr.Addr().Unmap() == best {
			mapped = append(mapped, item.addr.String())
		}
	}
	return mapped
}

// publicMappingServers: STUN servers asked per punch socket (two tell a
// port per destination apart; three tell sequential from random).
const publicMappingServers = 3

// stunMappingBudget: how long one STUN server is given, its name's lookup
// included. stunResolveTimeout: how long that lookup goes on past the
// budget, so that a late answer (DNS over HTTPS to a far resolver: TCP, TLS,
// then the query) still fills the resolver's cache and the next asking finds
// it at once, instead of every asking giving up on the same slow lookup.
const (
	stunMappingBudget  = 1500 * time.Millisecond
	stunResolveTimeout = 8 * time.Second
)

var errSTUNName = errors.New("reflector address unavailable")

func discoverPublicMapping(ctx context.Context, socket net.PacketConn, address string, ipv4 bool) (netip.AddrPort, error) {
	return discoverMapping(ctx, address, ipv4, func(ctx context.Context, server netip.AddrPort) (netip.AddrPort, error) {
		return ProbeSTUN(ctx, socket, server)
	})
}

// discoverMapping resolves the STUN server address and probes it with probe,
// both within stunMappingBudget; the lookup itself runs on (see
// stunResolveTimeout).
func discoverMapping(ctx context.Context, address string, ipv4 bool, probe func(context.Context, netip.AddrPort) (netip.AddrPort, error)) (netip.AddrPort, error) {
	budget, stop := context.WithTimeout(ctx, stunMappingBudget)
	defer stop()
	type answer struct {
		server netip.AddrPort
		err    error
	}
	resolved := make(chan answer, 1)
	go func() {
		lookup, stop := context.WithTimeout(ctx, stunResolveTimeout)
		defer stop()
		server, err := resolvePublicSTUN(lookup, address, ipv4)
		resolved <- answer{server, err}
	}()
	var server netip.AddrPort
	select {
	case result := <-resolved:
		if result.err != nil {
			return netip.AddrPort{}, fmt.Errorf("%w: %w", errSTUNName, result.err)
		}
		server = result.server
	case <-budget.Done():
		return netip.AddrPort{}, errSTUNName
	}
	return probe(budget, server)
}

// PublicResolver resolves the host names of public services (STUN servers,
// relays, brokers). A device whose system resolver cannot be trusted (it may
// be polluted) supplies its own: DNS over HTTPS, or resolution through a node.
type PublicResolver func(ctx context.Context, network, host string) ([]netip.Addr, error)

var publicResolver atomic.Pointer[PublicResolver]

// SetPublicResolver replaces the system resolver for public services; nil
// restores it.
func SetPublicResolver(resolver PublicResolver) {
	if resolver == nil {
		publicResolver.Store(nil)
		return
	}
	publicResolver.Store(&resolver)
}

// lookupPublicHost resolves host ("ip", "ip4" or "ip6") with the public resolver.
func lookupPublicHost(ctx context.Context, network, host string) ([]netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{addr.Unmap()}, nil
	}
	if resolver := publicResolver.Load(); resolver != nil {
		return (*resolver)(ctx, network, host)
	}
	return net.DefaultResolver.LookupNetIP(ctx, network, host)
}

// dialPublicTCP dials host:port, resolving host with the public resolver.
func dialPublicTCP(ctx context.Context, host, port string) (net.Conn, error) {
	var dialer net.Dialer
	if publicResolver.Load() == nil {
		return dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	}
	ips, err := lookupPublicHost(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	var errs []error
	for _, ip := range ips {
		conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		errs = append(errs, err)
		if ctx.Err() != nil {
			break
		}
	}
	if len(errs) == 0 {
		return nil, errors.New("public host unavailable")
	}
	return nil, errors.Join(errs...)
}

func resolvePublicSTUN(ctx context.Context, address string, ipv4 bool) (netip.AddrPort, error) {
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return netip.AddrPort{}, err
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		return netip.AddrPort{}, err
	}
	family := "ip6"
	if ipv4 {
		family = "ip4"
	}
	ips, err := lookupPublicHost(ctx, family, host)
	if err == nil {
		for index := range ips {
			ips[index] = ips[index].Unmap()
		}
		ips = slices.DeleteFunc(ips, func(ip netip.Addr) bool { return ip.Is4() != ipv4 })
	}
	if err != nil || len(ips) == 0 {
		return netip.AddrPort{}, errors.New("reflector address unavailable")
	}
	return netip.AddrPortFrom(ips[0], uint16(port)), nil
}

// stunConfirmed: ip was observed by a STUN server and by at least one other
// independent observer.
func stunConfirmed(observed []mappingObservation, ip netip.Addr) bool {
	sources, stun := map[string]bool{}, false
	for _, item := range observed {
		if item.addr.Addr().Unmap() != ip.Unmap() {
			continue
		}
		sources[item.source] = true
		stun = stun || strings.HasPrefix(item.source, "stun/")
	}
	return stun && len(sources) >= 2
}
