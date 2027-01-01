package mesh

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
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
//
// What servers told without agreeing goes to device now and then as a guess
// (takeGuess): a network may send each destination out by another address.
func (plane *relay) publicPunchGatherer(device DeviceID, gatherer punch.Gatherer) punch.Gatherer {
	public := plane.manager.publicLanes.Load()
	if public == nil {
		return gatherer
	}
	var guesses sync.Map // of the IPv4 socket (true) and the IPv6 one
	gatherer.Guesses = func(socket net.PacketConn) []string {
		local, ok := socket.LocalAddr().(*net.UDPAddr)
		if !ok {
			return nil
		}
		addresses, _ := guesses.LoadAndDelete(local.IP.To4() != nil)
		out, _ := addresses.([]string)
		return out
	}
	gatherer.Mappings = func(ctx context.Context, socket net.PacketConn) []string {
		ctx, stop := public.whileUnchanged(ctx)
		defer stop()
		stopPlane := context.AfterFunc(plane.packets.ctx, stop)
		defer stopPlane()
		asked, ok := public.observeSTUN(ctx, socket)
		if !ok {
			return nil
		}
		observed, ipv4 := asked.observed, asked.ipv4
		mapped := agreedMappings(observed)
		if len(mapped) == 0 && ctx.Err() == nil && public == plane.manager.publicLanes.Load() && !public.catalog.Snapshot().NeverPublic {
			observed = append(observed, plane.gatherMemberReflections(ctx, socket, ipv4)...)
			if ctx.Err() == nil {
				mapped = agreedMappings(observed)
			}
		}
		// (a member on this LAN sees a private address, which tells nothing)
		reflected := slices.ContainsFunc(observed, func(item mappingObservation) bool {
			return strings.HasPrefix(item.source, "member/") && !punch.PrivateAddr(item.addr.Addr().Unmap())
		})
		if len(mapped) == 0 && ctx.Err() == nil && !reflected {
			if told := unagreedMappings(observed); len(told) == 2 && plane.manager.takeGuess(device, time.Now()) {
				guesses.Store(ipv4, []string{told[0].String(), told[1].String()})
			}
		}
		public.noteAsked(asked, len(mapped) != 0)
		plane.manager.noteMapped(mapped, observed)
		return mapped
	}
	return gatherer
}

// PublicMappings learns a punch socket's public addresses from the public
// STUN servers alone (punch.Gatherer.Mappings of a punch outside any member
// network): only what servers of two operators agree on. It asks nobody
// while public services are off.
func (manager *Manager) PublicMappings() func(ctx context.Context, socket net.PacketConn) []string {
	return func(ctx context.Context, socket net.PacketConn) []string {
		public := manager.publicLanes.Load()
		if public == nil {
			return nil
		}
		ctx, stop := public.whileUnchanged(ctx)
		defer stop()
		asked, ok := public.observeSTUN(ctx, socket)
		if !ok {
			return nil
		}
		mapped := agreedMappings(asked.observed)
		public.noteAsked(asked, len(mapped) != 0)
		manager.noteMapped(mapped, asked.observed)
		return mapped
	}
}

// noteMapped remembers an address learned as this device's own (an exit
// refuses it) only when a STUN server reported it and another observer
// agreed: members reflecting alone could otherwise make the exit refuse any
// address or push its real one out.
func (manager *Manager) noteMapped(mapped []string, observed []mappingObservation) {
	if len(mapped) == 0 {
		return
	}
	if addr, err := netip.ParseAddrPort(mapped[0]); err == nil && stunConfirmed(observed, addr.Addr()) {
		manager.noteOwnPublic(addr.Addr())
	}
}

// whileUnchanged is ctx, ended when the public settings change.
func (public *publicTransport) whileUnchanged(ctx context.Context) (context.Context, context.CancelFunc) {
	ctx, stop := context.WithCancel(ctx)
	changed := public.catalog.Changed()
	go func() {
		select {
		case <-changed:
			stop()
		case <-ctx.Done():
		}
	}()
	return ctx, stop
}

// askedSTUN is what the STUN servers told of a socket.
type askedSTUN struct {
	observed []mappingObservation
	ipv4     bool
	answered int
	failures []string
}

// noteAsked logs once that a punch learnt no public IPv4 address.
func (public *publicTransport) noteAsked(asked askedSTUN, mapped bool) {
	switch {
	case !asked.ipv4:
	case mapped:
		public.unmapped.Store(nil)
	default:
		public.noteUnmapped(asked.answered, asked.failures)
	}
}

// observeSTUN asks the STUN servers for the address of socket (not ok: a
// socket that is not UDP).
func (public *publicTransport) observeSTUN(ctx context.Context, socket net.PacketConn) (asked askedSTUN, ok bool) {
	local, ok := socket.LocalAddr().(*net.UDPAddr)
	if !ok {
		return asked, false
	}
	asked.ipv4 = local.IP.To4() != nil
	for _, endpoint := range public.catalog.stunServers() {
		// past publicMappingServers only until two agree: a network may
		// send some destinations out by another public address
		if ctx.Err() != nil || asked.answered >= publicMappingServers && len(agreedMappings(asked.observed)) != 0 {
			break
		}
		address, err := public.askSTUN(ctx, endpoint, asked.ipv4, func(ctx context.Context, server netip.AddrPort) (netip.AddrPort, error) {
			return ProbeSTUN(ctx, socket, server)
		})
		if ctx.Err() != nil {
			break
		}
		if err == nil {
			asked.observed = append(asked.observed, mappingObservation{address, "stun/" + publicOperator(publicEndpointHost(endpoint))})
			asked.answered++
			continue
		}
		reason := "no answer"
		if errors.Is(err, errSTUNName) {
			reason = "name not resolved"
		}
		asked.failures = append(asked.failures, publicEndpointHost(endpoint)+": "+reason)
	}
	return asked, true
}

// guessEvery: how often a device is offered addresses STUN servers did not
// agree on: one of them may be a lying server's choice, and the device sends
// its checks there.
const guessEvery = 10 * time.Minute

func (manager *Manager) takeGuess(device DeviceID, now time.Time) bool {
	manager.guessMu.Lock()
	defer manager.guessMu.Unlock()
	maps.DeleteFunc(manager.guessed, func(_ DeviceID, at time.Time) bool { return now.Sub(at) >= guessEvery })
	if _, lately := manager.guessed[device]; lately {
		return false
	}
	if manager.guessed == nil {
		manager.guessed = make(map[DeviceID]time.Time)
	}
	manager.guessed[device] = now
	return true
}

// unagreedMappings: one mapping per public IP that servers of different
// operators told, at most two, in a fixed order. A private one takes two that
// agree: a server alone must not send the peer into its own LAN.
func unagreedMappings(observed []mappingObservation) []netip.AddrPort {
	var out []netip.AddrPort
	operators := make(map[string]bool)
	for _, item := range observed {
		if len(out) == 2 || !strings.HasPrefix(item.source, "stun/") || punch.PrivateAddr(item.addr.Addr().Unmap()) || operators[item.source] ||
			slices.ContainsFunc(out, func(address netip.AddrPort) bool { return address.Addr() == item.addr.Addr() }) {
			continue
		}
		operators[item.source] = true
		out = append(out, item.addr)
	}
	slices.SortFunc(out, netip.AddrPort.Compare)
	return out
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

// askSTUN is discoverMapping, its outcome noted as the server's health (one
// that failed is asked last: stunServers).
func (public *publicTransport) askSTUN(ctx context.Context, endpoint PublicEndpoint, ipv4 bool, probe func(context.Context, netip.AddrPort) (netip.AddrPort, error)) (netip.AddrPort, error) {
	started := time.Now()
	address, err := discoverMapping(ctx, endpoint.Address, ipv4, probe)
	switch {
	case ctx.Err() != nil:
	case err == nil:
		stamp, latency := time.Now(), time.Since(started).Milliseconds()
		public.catalog.SetHealth(endpoint.ID, &PublicHealth{LastOK: &stamp, LatencyMS: &latency})
	default:
		public.catalog.SetHealth(endpoint.ID, &PublicHealth{Error: "binding unavailable"})
	}
	return address, err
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
	dialer := net.Dialer{Control: publicControl}
	if publicResolver.Load() == nil {
		return dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	}
	ips, err := lookupPublicHost(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	return dialAddresses(ctx, ips, func(ctx context.Context, ip netip.Addr) (net.Conn, error) {
		return dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), port))
	})
}

const (
	dialFamilyDelay = 300 * time.Millisecond // the other address family follows after this, as in net.Dialer
	dialAddressMin  = 2 * time.Second        // the least time one address gets of what is left
)

// dialAddresses connects to one of ips as net.Dialer does for a name: one
// after the other within a family, none taking more than its share of the
// time left (a silent first address leaves some for the next), the other
// family beside it after a moment or once the first has failed.
func dialAddresses(ctx context.Context, ips []netip.Addr, dial func(context.Context, netip.Addr) (net.Conn, error)) (net.Conn, error) {
	if len(ips) == 0 {
		return nil, errors.New("public host unavailable")
	}
	var families [2][]netip.Addr
	for _, ip := range ips {
		index := 0
		if ip.Unmap().Is4() != ips[0].Unmap().Is4() {
			index = 1
		}
		families[index] = append(families[index], ip)
	}
	type result struct {
		conn net.Conn
		err  error
	}
	serial := func(ctx context.Context, ips []netip.Addr) (out result) {
		var errs []error
		for index, ip := range ips {
			attempt, cancel := ctx, context.CancelFunc(func() {})
			if deadline, ok := ctx.Deadline(); ok {
				left := time.Until(deadline)
				attempt, cancel = context.WithTimeout(ctx, max(left/time.Duration(len(ips)-index), dialAddressMin))
			}
			conn, err := dial(attempt, ip)
			cancel()
			if err == nil {
				return result{conn: conn}
			}
			errs = append(errs, err)
			if ctx.Err() != nil {
				break
			}
		}
		return result{err: errors.Join(errs...)}
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan result, 2)
	pending := 1
	go func() { results <- serial(ctx, families[0]) }()
	var second <-chan time.Time
	if len(families[1]) != 0 {
		timer := time.NewTimer(dialFamilyDelay)
		defer timer.Stop()
		second = timer.C
	}
	var errs []error
	for {
		select {
		case <-second:
		case got := <-results:
			pending--
			if got.err == nil {
				if pending != 0 {
					go func() { // the other one may have connected as well
						if late := <-results; late.conn != nil {
							_ = late.conn.Close()
						}
					}()
				}
				return got.conn, nil
			}
			errs = append(errs, got.err)
			if second == nil {
				if pending == 0 {
					return nil, errors.Join(errs...)
				}
				continue
			}
		}
		second = nil
		pending++
		go func() { results <- serial(ctx, families[1]) }()
	}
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
