package app

import (
	"context"
	"errors"
	"log"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/FrankoonG/hy2scale/core/mesh"
	"github.com/FrankoonG/hy2scale/core/policy"
	"github.com/FrankoonG/hy2scale/core/publist"
	"github.com/FrankoonG/hy2scale/core/room"
)

// Member networks (core/mesh). This node is one member of each network it
// joins, equal to the client members: it joins the rooms of its own hub like
// any access client. Its member addresses live on a kernel TUN per network
// (hy2m<n>); without /dev/net/tun only exit and relay flows of other
// members work, which never touch the TUN.

type meshNode struct {
	a    *App
	path string // <data>/mesh/config.yaml

	mu   sync.Mutex // the configuration and its file
	cfg  mesh.Config
	mgr  *mesh.Manager
	ctrl *mesh.Controller
	pub  *meshPublic

	runsMu sync.Mutex
	runs   map[string]*meshRun // network id → its data plane
	kick   chan struct{}

	// refused: network id → why its data plane is off on this host (its
	// ranges overlap the host's addresses or routes)
	refusedMu sync.Mutex
	refused   map[string]string

	// names: the dialled nodes' host names as last resolved (host check)
	namesMu sync.Mutex
	names   map[string]resolvedName
}

// MeshRangeConflict: a network's range overlaps an address or route the
// host already has; its data plane stays off (no TUN, no route).
type MeshRangeConflict struct {
	Range, Host netip.Prefix
}

func (e *MeshRangeConflict) Error() string {
	return "range " + e.Range.String() + " overlaps " + e.Host.String() + " on this host"
}

// MeshHostConflict: the first of want overlapping a host prefix (an
// address's or a route's), as a *MeshRangeConflict; nil when none does.
// Default routes, and the halves a VPN uses in their place (0.0.0.0/1 and
// 128.0.0.0/1, ::/1 and 8000::/1), are not the host's own ranges.
func MeshHostConflict(want, host []netip.Prefix) error {
	for _, w := range want {
		if !w.IsValid() {
			continue
		}
		w = w.Masked()
		for _, h := range host {
			if h.IsValid() && h.Bits() > 1 && h.Addr().Is4() == w.Addr().Is4() && h.Overlaps(w) {
				return &MeshRangeConflict{Range: w, Host: h.Masked()}
			}
		}
	}
	return nil
}

// meshWantPrefixes: what a network's data plane would install on the host:
// its ranges, or a lone member address without one.
func meshWantPrefixes(v mesh.NetworkView) []netip.Prefix {
	var out []netip.Prefix
	switch {
	case v.IPv4Prefix.IsValid():
		out = append(out, v.IPv4Prefix.Masked())
	case v.IPv4.IsValid():
		out = append(out, netip.PrefixFrom(v.IPv4, 32))
	}
	switch {
	case v.IPv6Prefix.IsValid():
		out = append(out, v.IPv6Prefix.Masked())
	case v.IPv6.IsValid():
		out = append(out, netip.PrefixFrom(v.IPv6, 128))
	}
	return out
}

// routeTypes: the leading words of `ip route` lines that name a route type.
var routeTypes = map[string]bool{"unicast": true, "local": true, "broadcast": true, "multicast": true, "anycast": true,
	"unreachable": true, "blackhole": true, "prohibit": true, "throw": true, "nat": true}

// ParseIPRoutes reads the destinations of `ip route show table all`
// output: default routes, and routes through dev own, left out.
func ParseIPRoutes(out, own string) []netip.Prefix {
	var prefixes []netip.Prefix
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 && routeTypes[fields[0]] {
			fields = fields[1:]
		}
		if len(fields) == 0 || fields[0] == "default" {
			continue
		}
		if i := slices.Index(fields, "dev"); i >= 0 && i+1 < len(fields) && fields[i+1] == own {
			continue
		}
		var p netip.Prefix
		if strings.Contains(fields[0], "/") {
			var err error
			if p, err = netip.ParsePrefix(fields[0]); err != nil {
				continue
			}
		} else {
			a, err := netip.ParseAddr(fields[0])
			if err != nil {
				continue
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if p.Bits() == 0 {
			continue
		}
		prefixes = append(prefixes, p.Masked())
	}
	return prefixes
}

// ParseDefaultGateways reads the gateways of the default routes ("default
// via <ip>", any table) in `ip route show table all` output, routes through
// dev own left out.
func ParseDefaultGateways(out, own string) []netip.Addr {
	var gws []netip.Addr
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 && routeTypes[fields[0]] {
			fields = fields[1:]
		}
		if len(fields) < 3 || fields[0] != "default" {
			continue
		}
		if i := slices.Index(fields, "dev"); i >= 0 && i+1 < len(fields) && fields[i+1] == own {
			continue
		}
		if i := slices.Index(fields, "via"); i >= 0 && i+1 < len(fields) {
			if a, err := netip.ParseAddr(fields[i+1]); err == nil && !slices.Contains(gws, a.WithZone("")) {
				gws = append(gws, a.WithZone(""))
			}
		}
	}
	return gws
}

// ParseResolvConf reads the nameservers of a resolv.conf.
func ParseResolvConf(content string) []netip.Addr {
	var out []netip.Addr
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "nameserver" {
			if a, err := netip.ParseAddr(fields[1]); err == nil {
				out = append(out, a.Unmap().WithZone(""))
			}
		}
	}
	return out
}

// AddrPrefixes: each address as a prefix of its own.
func AddrPrefixes(addrs []netip.Addr) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(addrs))
	for _, a := range addrs {
		if a.IsValid() {
			a = a.Unmap().WithZone("")
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	return out
}

// protectedPrefixes: addresses the host depends on whatever route reaches
// them (a default one too): no member network may take them over. The
// system's resolvers, this node's own (its dns setting, as an exit), and
// the addresses of the nodes it dials (their literal IPs; host names
// resolved, at most maxProtectedNames).
func (m *meshNode) protectedPrefixes(ctx context.Context) []netip.Prefix {
	var addrs []netip.Addr
	for _, f := range []string{"/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"} {
		if b, err := os.ReadFile(f); err == nil {
			addrs = append(addrs, ParseResolvConf(string(b))...)
		}
	}
	for _, u := range m.a.exitDNSUpstreams() {
		addrs = append(addrs, u.Addr())
	}
	var names []string
	add := func(dial string) {
		if dial == "" || IsPunchAddr(dial) {
			return
		}
		host, _, err := net.SplitHostPort(extractPrimaryAddr(dial))
		if err != nil {
			return
		}
		if a, err := netip.ParseAddr(host); err == nil {
			addrs = append(addrs, a)
		} else if !slices.Contains(names, host) && len(names) < maxProtectedNames {
			names = append(names, host)
		}
	}
	for _, c := range m.a.store.Get().Clients {
		if c.Disabled {
			continue
		}
		for _, d := range c.AllAddrs() {
			add(d)
		}
		if v, ok := m.a.primaryDial.Load(c.Addr); ok {
			s, _ := v.(string)
			add(s)
		}
	}
	addrs = append(addrs, m.resolveNames(ctx, names)...)
	return AddrPrefixes(addrs)
}

// resolveNames: the addresses of names, each looked up at most every five
// minutes (16 at once, 5 s in all).
func (m *meshNode) resolveNames(ctx context.Context, names []string) []netip.Addr {
	m.namesMu.Lock()
	if m.names == nil {
		m.names = map[string]resolvedName{}
	}
	var stale []string
	for _, n := range names {
		if r, ok := m.names[n]; !ok || time.Since(r.at) > 5*time.Minute {
			stale = append(stale, n)
		}
	}
	m.namesMu.Unlock()
	if len(stale) > 0 {
		rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		var wg sync.WaitGroup
		sem := make(chan struct{}, 16)
		for _, n := range stale {
			wg.Add(1)
			sem <- struct{}{}
			go func() {
				defer wg.Done()
				defer func() { <-sem }()
				ips, err := net.DefaultResolver.LookupNetIP(rctx, "ip", n)
				if err != nil {
					return
				}
				m.namesMu.Lock()
				m.names[n] = resolvedName{ips: ips, at: time.Now()}
				m.namesMu.Unlock()
			}()
		}
		wg.Wait()
		cancel()
	}
	m.namesMu.Lock()
	defer m.namesMu.Unlock()
	var out []netip.Addr
	for _, n := range names {
		out = append(out, m.names[n].ips...)
	}
	for n := range m.names {
		if !slices.Contains(names, n) {
			delete(m.names, n)
		}
	}
	return out
}

type resolvedName struct {
	ips []netip.Addr
	at  time.Time
}

// meshRecheck: how often a running data plane checks the host again (a
// VPN coming up, a new route, another resolver).
const meshRecheck = 15 * time.Second

// maxProtectedNames: the host names of dialled nodes resolved for the
// check.
const maxProtectedNames = 256

// interfacePrefixes: the prefixes of the host's interface addresses, the
// interface own left out.
func interfacePrefixes(own string) []netip.Prefix {
	var out []netip.Prefix
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	for _, iface := range ifaces {
		if iface.Name == own {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(ipnet.IP)
			if !ok {
				continue
			}
			ones, _ := ipnet.Mask.Size()
			ip = ip.Unmap()
			if ip.Is4() && ones > 32 {
				ones -= 96
			}
			out = append(out, netip.PrefixFrom(ip, ones).Masked())
		}
	}
	return out
}

// setRefused records (reason "" clears) why id's data plane is off; it
// tells whether the reason changed.
func (m *meshNode) setRefused(id, reason string) bool {
	m.refusedMu.Lock()
	defer m.refusedMu.Unlock()
	if m.refused[id] == reason {
		return false
	}
	if reason == "" {
		delete(m.refused, id)
	} else {
		if m.refused == nil {
			m.refused = make(map[string]string)
		}
		m.refused[id] = reason
	}
	return true
}

// DataPlaneRefused: network id → why its data plane is off on this host
// (its ranges overlap the host's addresses or routes).
func (m *meshNode) DataPlaneRefused() map[string]string {
	m.refusedMu.Lock()
	defer m.refusedMu.Unlock()
	return maps.Clone(m.refused)
}

// meshRun is the data plane of one enabled network.
type meshRun struct {
	cancel context.CancelFunc
	done   chan struct{}
	key    meshRunKey
}

// meshRunKey: the addresses a run was set up with; a change restarts it.
type meshRunKey struct {
	ipv4, ipv6     netip.Addr
	prefix4, pref6 netip.Prefix
}

// localMemberSeq numbers this node's own memberships of its hub.
var localMemberSeq atomic.Uint64

// nodeMeshRoom joins rooms of this node's own hub in-process.
type nodeMeshRoom struct {
	ctx context.Context
	hub *room.Hub
}

func (r nodeMeshRoom) Join(ctx context.Context, id mesh.RoomID) (mesh.MemberStream, error) {
	local, remote := net.Pipe()
	// each membership of this node's own is an owner of its own: they never
	// share one budget or one room's seats (a pipe shows no address)
	owner := "local:" + strconv.FormatUint(localMemberSeq.Add(1), 10)
	go r.hub.ServeAs(r.ctx, local, owner)
	return mesh.JoinCoreRoom(ctx, id, remote)
}

// startMesh loads the member networks and starts their data planes.
func (a *App) startMesh(ctx context.Context) {
	m := &meshNode{a: a, runs: make(map[string]*meshRun), kick: make(chan struct{}, 1)}
	if a.dataDir != "" {
		m.path = filepath.Join(a.dataDir, "mesh", "config.yaml")
	}
	if b, err := os.ReadFile(m.path); err == nil {
		if err := yaml.Unmarshal(b, &m.cfg); err != nil {
			log.Printf("[mesh] %s: %v", m.path, err)
			m.cfg = mesh.Config{}
		}
	}
	m.mgr = mesh.NewManager(nodeMeshRoom{ctx: ctx, hub: a.node.Rooms()}, m.saveMembers)
	m.mgr.SetMembershipSaver(m.saveMembership)
	m.mgr.SetExitResolvers(a.exitDNSUpstreams) // as an exit, members' DNS is answered with ours (exit_dns.go)
	m.pub = newMeshPublic(a.dataDir)
	mesh.SetPublicResolver(mesh.DoHResolver()) // relay and STUN names not from the (maybe polluted) system resolver
	m.mgr.SetPublicRendezvous(m.pub.catalog, newMeshPublicLane, m.pub.dhtOptions())
	a.startPublicList(ctx, func(l *publist.List) { m.pub.catalog.SetList(MeshList(l)) },
		func() bool { return !m.pub.catalog.Snapshot().NeverPublic })
	m.cfg.DeviceName = a.store.Get().NodeID
	if err := m.mgr.Apply(m.cfg.Clone()); err != nil {
		log.Printf("[mesh] apply: %v", err)
	}
	m.ctrl = mesh.NewController(m.mgr, mesh.ControllerStore{
		Lock: &m.mu,
		Load: m.loadLocked,
		Save: m.saveLocked,
	}, m.apply, m.poke)
	a.mesh = m
	go m.reconcileLoop(ctx)
	go m.publicAddrsLoop(ctx)
	a.persisters.Add(1) // the other members are told that this one goes
	go func() { defer a.persisters.Done(); <-ctx.Done(); m.mgr.Close() }()
}

// Mesh is the member-network state (nil before Run).
func (a *App) Mesh() *meshNode { return a.mesh }

// Public is the public-rendezvous catalog (error if its settings failed to load).
func (m *meshNode) Public() (*mesh.PublicCatalog, error) { return m.pub.Catalog() }

// Controller manages the member networks.
func (m *meshNode) Controller() *mesh.Controller { return m.ctrl }

func (m *meshNode) loadLocked() mesh.Config {
	c := m.cfg.Clone()
	c.DeviceName = m.a.store.Get().NodeID
	return c
}

func (m *meshNode) saveLocked(c mesh.Config) error {
	before := m.cfg
	m.cfg = c
	if err := m.writeLocked(); err != nil {
		m.cfg = before
		return err
	}
	return nil
}

func (m *meshNode) apply(c mesh.Config) error {
	if err := m.mgr.Apply(c); err != nil {
		return err
	}
	m.poke()
	return nil
}

func (m *meshNode) writeLocked() error {
	if m.path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(m.path), 0o700); err != nil {
		return err
	}
	b, err := yaml.Marshal(m.cfg)
	if err != nil {
		return err
	}
	tmp := m.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, m.path)
}

func (m *meshNode) index(id string) int {
	return slices.IndexFunc(m.cfg.Networks, func(n mesh.NetworkConfig) bool { return n.NetworkID != "" && n.NetworkID == id })
}

func (m *meshNode) saveMembers(id string, members []mesh.Record) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	i := m.index(id)
	if i < 0 {
		return nil
	}
	m.cfg.Networks[i].Members = slices.Clone(members)
	return m.writeLocked()
}

func (m *meshNode) saveMembership(id string, state mesh.MembershipConfig) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	i := m.index(id)
	if i < 0 {
		return errors.New("network not found")
	}
	m.cfg.Networks[i].Membership = state
	return m.writeLocked()
}

func (m *meshNode) poke() {
	select {
	case m.kick <- struct{}{}:
	default:
	}
}

// reconcileLoop keeps one data plane per enabled network.
func (m *meshNode) reconcileLoop(ctx context.Context) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		m.reconcile(ctx)
		select {
		case <-ctx.Done():
			m.runsMu.Lock()
			for _, r := range m.runs {
				r.cancel()
			}
			m.runsMu.Unlock()
			return
		case <-t.C:
		case <-m.kick:
		}
	}
}

func (m *meshNode) reconcile(ctx context.Context) {
	want := make(map[string]mesh.NetworkView)
	for _, v := range m.mgr.List() {
		if v.Enabled && !v.Quarantined {
			want[v.ID] = v
		}
	}
	m.refusedMu.Lock()
	for id := range m.refused {
		if _, ok := want[id]; !ok {
			delete(m.refused, id)
		}
	}
	m.refusedMu.Unlock()
	m.runsMu.Lock()
	defer m.runsMu.Unlock()
	for id, r := range m.runs {
		select {
		case <-r.done:
			delete(m.runs, id)
			continue
		default:
		}
		v, ok := want[id]
		if !ok || keyOf(v) != r.key {
			r.cancel()
			<-r.done
			delete(m.runs, id)
		}
	}
	for id, v := range want {
		if _, ok := m.runs[id]; ok {
			continue
		}
		link, err := m.mgr.PacketLink(id)
		if err != nil {
			continue
		}
		rctx, cancel := context.WithCancel(ctx)
		r := &meshRun{cancel: cancel, done: make(chan struct{}), key: keyOf(v)}
		m.runs[id] = r
		go func() {
			defer close(r.done)
			defer cancel()
			m.run(rctx, link, v)
			m.poke()
		}()
	}
}

func keyOf(v mesh.NetworkView) meshRunKey {
	return meshRunKey{v.IPv4, v.IPv6, v.IPv4Prefix, v.IPv6Prefix}
}

// run carries one network's packets between its link and its TUN.
func (m *meshNode) run(ctx context.Context, link *mesh.PacketLink, v mesh.NetworkView) {
	link.SetOutboundDial(m.dialExit("tcp"), m.dialExit("udp"))
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		select {
		case <-link.Done():
			cancel()
		case <-ctx.Done():
		}
	}()
	name := m.tunName(v.ID)
	tun, err := openMeshTUN(name, link.MTU(), v, m.protectedPrefixes(ctx))
	var conflict *MeshRangeConflict
	if errors.As(err, &conflict) {
		// the network's range would take over the host's own: nothing is
		// installed; checked again each minute (and whenever the range
		// changes, which restarts the run)
		if m.setRefused(v.ID, conflict.Error()) {
			log.Printf("[mesh] %s: %v: data plane off (no TUN, no route on this host)", v.Name, conflict)
		}
		drain(ctx, link, time.Minute)
		return
	}
	m.setRefused(v.ID, "")
	if err != nil {
		log.Printf("[mesh] %s: no TUN (%v): exit and relay only", v.Name, err)
		drain(ctx, link, 0)
		return
	}
	defer tun.Close()
	go func() {
		<-ctx.Done()
		tun.Close()
	}()
	// the host changes under a running network: what it would now refuse
	// stops it (its TUN and routes go; the next start refuses it until the
	// conflict is gone)
	go func() {
		t := time.NewTicker(meshRecheck)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			var c *MeshRangeConflict
			if err := checkMeshHost(name, v, m.protectedPrefixes(ctx)); errors.As(err, &c) {
				m.setRefused(v.ID, c.Error())
				log.Printf("[mesh] %s: %v: data plane stopped (TUN and routes removed)", v.Name, c)
				cancel()
				return
			}
		}
	}()
	go func() {
		defer cancel()
		buf := make([]byte, 65535)
		for {
			n, err := tun.Read(buf)
			if err != nil {
				return
			}
			if n > 0 {
				link.WritePacket(buf[:n])
			}
		}
	}()
	buf := make([]byte, 65535)
	for {
		n, err := link.ReadPacket(ctx, buf)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		if _, err := tun.Write(buf[:n]); err != nil && ctx.Err() != nil {
			return
		}
	}
}

// drain reads and drops the link's packets for this host (they have
// nowhere to go) until ctx ends or, d > 0, d passes.
func drain(ctx context.Context, link *mesh.PacketLink, d time.Duration) {
	if d > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, d)
		defer cancel()
	}
	buf := make([]byte, 65535)
	for {
		if _, err := link.ReadPacket(ctx, buf); err != nil && ctx.Err() != nil {
			return
		}
	}
}

// tunName: hy2m<n>, n the network's position in the configuration.
func (m *meshNode) tunName(id string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	i := m.index(id)
	if i < 0 {
		i = 0
	}
	return "hy2m" + strconv.Itoa(i)
}

// dialExit: members leaving through this node go out like other flows here,
// source kind overlay with the member's address (the policy decides; no
// selection of their own).
func (m *meshNode) dialExit(network string) mesh.OutboundDial {
	return func(ctx context.Context, f mesh.Flow) (net.Conn, error) {
		src := flowSrc{kind: policy.KindOverlay}
		if f.SourceAddress.IsValid() {
			src.addr = f.SourceAddress.String()
		}
		if network == "udp" {
			return m.a.dialRoutedUDP(ctx, exitSel{}, src, f.Destination.String())
		}
		return m.a.dialRoutedTCP(ctx, exitSel{}, src, f.Destination.String())
	}
}
