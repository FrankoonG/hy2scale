package app

import (
	"context"
	"errors"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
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

// nodeMeshRoom joins rooms of this node's own hub in-process.
type nodeMeshRoom struct {
	ctx context.Context
	hub *room.Hub
}

func (r nodeMeshRoom) Join(ctx context.Context, id mesh.RoomID) (mesh.MemberStream, error) {
	local, remote := net.Pipe()
	go r.hub.Serve(r.ctx, local)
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
	go func() { <-ctx.Done(); m.mgr.Close() }()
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
	tun, err := openMeshTUN(m.tunName(v.ID), link.MTU(), v)
	if err != nil {
		log.Printf("[mesh] %s: no TUN (%v): exit and relay only", v.Name, err)
		buf := make([]byte, 65535)
		for { // packets for this host have nowhere to go
			if _, err := link.ReadPacket(ctx, buf); err != nil && ctx.Err() != nil {
				return
			}
		}
	}
	defer tun.Close()
	go func() {
		<-ctx.Done()
		tun.Close()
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
