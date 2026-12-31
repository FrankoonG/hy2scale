package client

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/FrankoonG/hy2scale/clientkit/discovery"
	"github.com/FrankoonG/hy2scale/clientkit/overlay"
	"github.com/FrankoonG/hy2scale/clientkit/platform"
)

type ruleSession struct {
	ctx    context.Context
	cancel context.CancelFunc
}

func (c *Client) enableRulesLocked(name string, mtu int, mode string) (err error) {
	ctx, cancel := context.WithCancel(c.runCtx)
	c.rules.Store(&ruleSession{ctx: ctx, cancel: cancel})
	defer func() {
		if err != nil {
			c.rules.Store(nil)
			cancel()
			// the network often fails for the same reason: told once
			if again := c.refreshOverlayLocked(); again != nil && again.Error() != err.Error() {
				err = errors.Join(err, again)
			}
		}
	}()
	if c.sess == nil {
		return c.connectLocked(name, mtu, mode)
	}
	var guard platform.CaptureGuard
	if mode == OnLossBlock {
		var ok bool
		guard, ok = c.plat.(platform.CaptureGuard)
		if !ok {
			return errors.New("capture guard unavailable on this platform")
		}
	}
	if c.eng.Config().DNSUpstreams == "" {
		if err := c.refreshUplinkDNS(); err != nil {
			return err
		}
	}
	var updates []dohResult
	if blocksDoH(c.eng.Config()) {
		updates = c.resolveDoH(ctx)
	}
	c.mu.Lock()
	c.updateDoHLocked(updates)
	c.onLoss, c.guard = mode, guard
	err = c.applyLocked("capture on", false)
	c.mu.Unlock()
	if err == nil {
		c.plat.FlushDNSCache()
	}
	return err
}

func (c *Client) SetOverlay(manager *overlay.Manager) error {
	c.connMu.Lock()
	defer c.connMu.Unlock()
	c.eng.SetMemberManager(manager)
	if previous := c.overlay.Swap(manager); previous != nil && previous != manager {
		c.bindOverlayDiscovery(previous, nil)
	}
	if manager != nil && c.sess != nil {
		c.bindOverlayDiscovery(manager, c.sess)
	}
	if c.runCtx == nil || c.runCtx.Err() != nil {
		return nil
	}
	return c.refreshOverlayLocked()
}

func (c *Client) refreshOverlayLocked() error {
	if !c.hasOverlay() && c.rules.Load() == nil {
		c.closeTunLocked()
		return nil
	}
	if c.sess == nil {
		if c.rules.Load() != nil {
			return errNotRunning
		}
		return c.connectLocked(c.opts.TunName, c.opts.MTU, OnLossOpen)
	}
	if err := c.apply("network", false); err != nil {
		return err
	}
	c.plat.FlushDNSCache()
	return nil
}

func (c *Client) hasOverlay() bool {
	return len(OverlaySystemState(c.overlay.Load())) != 0
}

// joined reports whether this device takes part in the network: a join
// waiting for its admission is enabled too, but has no role and no address.
func joined(network overlay.NetworkView) bool {
	return network.Enabled && network.Role != ""
}

func (c *Client) overlayPrefixes() []netip.Prefix {
	var prefixes []netip.Prefix
	if manager := c.overlay.Load(); manager != nil {
		for _, network := range manager.List() {
			if joined(network) {
				prefixes = append(prefixes, network.IPv4Prefix, network.IPv6Prefix)
			}
		}
	}
	return prefixes
}

type OverlaySystemNetwork struct {
	Name                   string
	IPv4, IPv6             netip.Addr
	IPv4Prefix, IPv6Prefix netip.Prefix
}

// OverlaySystemState is the comparable DNS, address and route snapshot.
// Rows without a name install capture routes only, never member addresses.
func OverlaySystemState(manager *overlay.Manager) []OverlaySystemNetwork {
	if manager == nil {
		return nil
	}
	byName := make(map[string]OverlaySystemNetwork)
	var active, quarantined []netip.Prefix
	for _, network := range manager.List() {
		if network.Enabled && network.IPv4.IsValid() && network.IPv6.IsValid() && network.IPv4Prefix.IsValid() && network.IPv6Prefix.IsValid() {
			byName[network.Name] = OverlaySystemNetwork{network.Name, network.IPv4, network.IPv6, network.IPv4Prefix, network.IPv6Prefix}
			active = append(active, network.IPv4Prefix, network.IPv6Prefix)
			continue
		}
		if !network.Quarantined {
			continue
		}
		if network.IPv4.IsValid() && network.IPv6.IsValid() && network.IPv4Prefix.IsValid() && network.IPv6Prefix.IsValid() {
			quarantined = append(quarantined, network.IPv4Prefix, network.IPv6Prefix)
		}
		if _, already := byName[network.Name]; !already {
			byName[network.Name] = OverlaySystemNetwork{Name: network.Name}
		}
	}
	state := make([]OverlaySystemNetwork, 0, len(byName))
	for _, network := range byName {
		state = append(state, network)
	}
	slices.SortFunc(state, func(left, right OverlaySystemNetwork) int { return cmp.Compare(left.Name, right.Name) })
	for _, prefix := range splitDefaultRoutes(excludeGuardPrefixes(quarantined, active)) {
		if prefix.Addr().Is4() {
			state = append(state, OverlaySystemNetwork{IPv4Prefix: prefix})
		} else {
			state = append(state, OverlaySystemNetwork{IPv6Prefix: prefix})
		}
	}
	return state
}

func (c *Client) overlaySystem(want *platform.Config) {
	state := OverlaySystemState(c.overlay.Load())
	conflicts := map[string]string{}
	defer func() { c.setHostConflicts(conflicts) }()
	if len(state) == 0 {
		return
	}
	var domains []string
	own := -1
	if c.tun != nil {
		own = c.tun.Index()
	}
	var host []netip.Prefix
	for _, network := range state {
		if network.Name == "" {
			if network.IPv4Prefix.IsValid() {
				want.Routes = append(want.Routes, network.IPv4Prefix)
			} else {
				want.Routes = append(want.Routes, network.IPv6Prefix)
			}
			continue
		}
		// a network whose ranges overlap what the host uses stays off it
		if network.IPv4Prefix.IsValid() || network.IPv6Prefix.IsValid() {
			if host == nil {
				host = c.hostPrefixes(own)
			}
			if why := hostConflict(network, host); why != "" {
				conflicts[network.Name] = why
				continue
			}
		}
		domains = append(domains, network.Name)
		if network.IPv4.IsValid() && network.IPv6.IsValid() {
			want.Routes = append(want.Routes, network.IPv4Prefix, network.IPv6Prefix)
			want.Addrs = append(want.Addrs, netip.PrefixFrom(network.IPv4, 32), netip.PrefixFrom(network.IPv6, 128))
		}
	}
	// a member's bare name is found too; the full one is member.network
	want.DNSSearch = domains
	if c.rules.Load() == nil {
		want.Routes = append(want.Routes, always()...)
		want.DNS = []netip.Addr{DNSAddr4, DNSAddr6}
		want.DNSDomains = domains
	}
	// No routes for the discovery groups (mDNS, SSDP): a program that picks
	// no interface means the LAN, and the ones that do reach the networks
	// through the Tun without a route.
}

func (h *handler) HandleDiscovery(src, dst netip.AddrPort, payload []byte) bool {
	manager := h.client.overlay.Load()
	if manager == nil || h.ctx.Err() != nil {
		return false
	}
	return manager.ForwardDiscovery(overlay.DiscoveryDatagram{Source: src, Destination: dst, Payload: payload},
		true, src.Addr() == TunAddr4 || src.Addr() == TunAddr6)
}

func (c *Client) bindOverlayDiscovery(manager *overlay.Manager, sess *session) {
	if sess == nil || sess.injectDiscovery == nil {
		manager.SetDiscoveryReceiver(nil)
		manager.SetDiscoveryFilter(nil)
		c.browser.Store(nil)
		return
	}
	filter := &discovery.Filter{}
	manager.SetDiscoveryFilter(discoveryFilter(manager, filter))
	native := c.bridgeDiscovery(manager, filter)
	manager.SetDiscoveryReceiver(func(datagram overlay.DiscoveryDatagram) {
		if c.overlay.Load() == manager && manager.MatchesDiscovery(datagram.Destination, true) {
			_ = sess.injectDiscovery(datagram.Source, datagram.Destination, datagram.Payload)
			native(datagram)
		}
	})
}

// networkOf is the joined network a member's address belongs to.
func networkOf(manager *overlay.Manager, member netip.Addr) (discovery.NamedNetwork, bool) {
	for _, network := range discoveryNetworks(manager) {
		if network.IPv4Prefix.Contains(member) || network.IPv6Prefix.Contains(member) {
			return network, true
		}
	}
	return discovery.NamedNetwork{}, false
}

func discoveryNetworks(manager *overlay.Manager) []discovery.NamedNetwork {
	var out []discovery.NamedNetwork
	if manager == nil {
		return nil
	}
	for _, view := range manager.List() {
		if joined(view) && !view.DiscoveryOff {
			out = append(out, discovery.NamedNetwork{ID: view.ID, Name: view.Name, Network: discovery.Network{
				IPv4: view.IPv4, IPv6: view.IPv6, IPv4Prefix: view.IPv4Prefix, IPv6Prefix: view.IPv6Prefix}})
		}
	}
	return out
}

// bridgeDiscovery takes the system's place where its mDNS leaves the Tun out
// (platform.LocalResponder): members' queries are answered with what the
// system has, and the system finds the members' services by DNS (Browser).
func (c *Client) bridgeDiscovery(manager *overlay.Manager, filter *discovery.Filter) func(overlay.DiscoveryDatagram) {
	local, ok := c.plat.(platform.LocalResponder)
	if !ok {
		return func(overlay.DiscoveryDatagram) {}
	}
	send := func(from netip.Addr, payload []byte) {
		if from.IsValid() && c.overlay.Load() == manager {
			manager.ForwardDiscovery(overlay.DiscoveryDatagram{Source: netip.AddrPortFrom(from, mdnsPort),
				Destination: mdnsGroup, Payload: payload}, true, false)
		}
	}
	browser := &discovery.Browser{
		Networks: func() []discovery.NamedNetwork { return discoveryNetworks(manager) },
		Send:     func(to discovery.NamedNetwork, query []byte) { send(to.IPv4, query) },
		Member: func(in discovery.NamedNetwork, addr netip.Addr) string {
			for _, view := range manager.List() {
				if view.ID != in.ID {
					continue
				}
				for _, member := range view.Members {
					if member.IPv4 == addr || member.IPv6 == addr {
						return member.Name
					}
				}
			}
			return ""
		},
	}
	c.browser.Store(browser)
	responder := local.MDNSResponder()
	busy := make(chan struct{}, 8)
	return func(datagram overlay.DiscoveryDatagram) {
		// from another port the asker hears unicast answers only
		if datagram.Source.Port() != mdnsPort || datagram.Destination.Port() != mdnsPort {
			return
		}
		network, ok := networkOf(manager, datagram.Source.Addr())
		if !ok {
			return
		}
		browser.Heard(network.ID, datagram.Source, datagram.Payload)
		select {
		case busy <- struct{}{}:
		default:
			return
		}
		query := bytes.Clone(datagram.Payload)
		go func() {
			defer func() { <-busy }()
			if payload, ok := filter.Answer(context.Background(), responder, network.Network, query); ok {
				send(network.IPv4, payload)
			}
		}()
	}
}

// lookupServices answers the system's DNS queries for members' services.
func (c *Client) lookupServices(ctx context.Context, query []byte) ([]byte, bool) {
	browser := c.browser.Load()
	if browser == nil || c.overlay.Load() == nil {
		return nil, false
	}
	return browser.Exchange(ctx, query)
}

const mdnsPort = 5353

var mdnsGroup = netip.AddrPortFrom(netip.AddrFrom4([4]byte{224, 0, 0, 251}), mdnsPort)

// discoveryFilter puts this device's address in the network where a program
// names another one of the Tun's or of this device.
func discoveryFilter(manager *overlay.Manager, filter *discovery.Filter) overlay.DiscoveryFilter {
	return func(to overlay.DiscoveryNetwork, datagram overlay.DiscoveryDatagram) ([]byte, bool) {
		network := discovery.Network{IPv4: to.IPv4, IPv6: to.IPv6}
		for _, view := range manager.List() {
			if view.ID == to.ID {
				network.IPv4Prefix, network.IPv6Prefix = view.IPv4Prefix, view.IPv6Prefix
			}
		}
		return filter.Payload(network, datagram.Source, datagram.Destination, datagram.Payload)
	}
}

func overlayExitRoutes(manager *overlay.Manager) []netip.Prefix {
	return splitDefaultRoutes(manager.ExitPrefixes())
}

func splitDefaultRoutes(prefixes []netip.Prefix) []netip.Prefix {
	var routes []netip.Prefix
	for _, prefix := range prefixes {
		switch {
		case prefix.Bits() != 0:
			routes = append(routes, prefix)
		case prefix.Addr().Is4():
			routes = append(routes, netip.PrefixFrom(netip.IPv4Unspecified(), 1), netip.PrefixFrom(netip.AddrFrom4([4]byte{128}), 1))
		default:
			routes = append(routes, netip.PrefixFrom(netip.IPv6Unspecified(), 1), netip.PrefixFrom(netip.AddrFrom16([16]byte{128}), 1))
		}
	}
	return routes
}

func (c *Client) lookupLocal(name string) ([]netip.Addr, bool) {
	if manager := c.overlay.Load(); manager != nil {
		addrs, handled := manager.Resolve(name)
		if handled && reservedHost(name) {
			return nil, true
		}
		return addrs, handled
	}
	return nil, false
}

// reservedHost reports names systems look up on their own along the search
// domains and trust the answer of (proxy and tunnel configuration): a
// member called that must not get to answer.
func reservedHost(name string) bool {
	host, _, _ := strings.Cut(strings.ToLower(name), ".")
	return host == "wpad" || host == "isatap"
}

func (c *Client) dialRuleDNS(ctx context.Context, protocol string) (net.Conn, error) {
	if c.rules.Load() == nil {
		return nil, errors.New("rule capture is off")
	}
	return c.eng.DialDNS(ctx, protocol)
}

func (c *Client) closeTunLocked() {
	if c.sess == nil {
		return
	}
	if manager := c.overlay.Load(); manager != nil {
		c.bindOverlayDiscovery(manager, nil)
	}
	sess := c.sess
	c.sess = nil
	sess.cancel()
	<-sess.done
}
