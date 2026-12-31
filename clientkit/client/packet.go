package client

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/FrankoonG/hy2scale/clientkit/engine"
	"github.com/FrankoonG/hy2scale/clientkit/platform"
)

type PacketRouteStatus struct {
	engine.PacketRoute
	Up     bool   `json:"up"`
	Reason string `json:"reason"`
}

type packetKey struct{ gateway, exit string }

type packetRuntime struct {
	cfg   *engine.Config
	rules *ruleSession
	links map[packetKey]*packetLink
}

type packetHealth struct {
	v4, v6 bool
	reason string
}

type packetLink struct {
	health atomic.Pointer[packetHealth]
	queue  chan []byte
}

type packetTun struct {
	platform.Tun
	client    *Client
	write     sync.Mutex
	meshLinks atomic.Pointer[meshTunRoutes]
}

func packetDestination(packet []byte) netip.Addr {
	if len(packet) == 0 {
		return netip.Addr{}
	}
	switch packet[0] >> 4 {
	case 4:
		if len(packet) >= 20 {
			return netip.AddrFrom4([4]byte(packet[16:20]))
		}
	case 6:
		if len(packet) >= 40 {
			return netip.AddrFrom16([16]byte(packet[24:40]))
		}
	}
	return netip.Addr{}
}

func (t *packetTun) Read(buf []byte) (int, error) {
	for {
		n, err := t.Tun.Read(buf)
		if err != nil || (!t.offerMesh(buf[:n]) && !t.offer(buf[:n])) {
			return n, err
		}
	}
}

func (t *packetTun) Write(packet []byte) error {
	t.write.Lock()
	defer t.write.Unlock()
	return t.Tun.Write(packet)
}

func (t *packetTun) offer(packet []byte) bool {
	client := t.client
	rules := client.rules.Load()
	if rules == nil {
		return false
	}
	dst := packetDestination(packet)
	if !dst.IsValid() || dst == DNSAddr4 || dst == DNSAddr6 || dst == TunAddr4 || dst == TunAddr6 {
		return false
	}
	if manager := client.overlay.Load(); manager != nil && (manager.ClaimsDestination(dst) || manager.SelectsExit(dst)) {
		return false
	}
	if client.rejectDoH(netip.AddrPortFrom(dst, 443)) {
		return false
	}
	cfg := client.eng.Config()
	if cfg.Capture.Mode == engine.CaptureGlobal {
		return false
	}
	if hold := client.packetHold.Load(); hold != nil {
		for _, route := range *hold {
			if route.Prefix.Contains(dst) {
				return true
			}
		}
	}
	var selected *engine.PacketRoute
	for index := range cfg.PacketRoutes {
		route := &cfg.PacketRoutes[index]
		if route.Prefix.Contains(dst) && (selected == nil || route.Prefix.Bits() > selected.Prefix.Bits()) {
			selected = route
		}
	}
	if selected == nil {
		return false
	}
	if runtime := client.packet.Load(); runtime != nil && runtime.cfg == cfg && runtime.rules == rules {
		if link := runtime.links[packetKey{selected.Gateway, selected.Exit}]; link != nil && link.healthy(dst.Is4()) {
			if len(link.queue) < cap(link.queue) {
				select {
				case link.queue <- slices.Clone(packet):
				default:
				}
			}
		}
	}
	return true
}

func (link *packetLink) healthy(ipv4 bool) bool {
	state := link.health.Load()
	return state != nil && ((ipv4 && state.v4) || (!ipv4 && state.v6))
}

func (c *Client) PacketRoutes() []PacketRouteStatus {
	cfg, rules, runtime := c.eng.Config(), c.rules.Load(), c.packet.Load()
	status := make([]PacketRouteStatus, 0, len(cfg.PacketRoutes))
	for _, route := range cfg.PacketRoutes {
		entry := PacketRouteStatus{PacketRoute: route, Reason: "connecting"}
		switch {
		case rules == nil:
			entry.Reason = "capture_off"
		case c.packetHold.Load() != nil:
			entry.Reason = "reloading"
		case runtime != nil && runtime.cfg == cfg && runtime.rules == rules:
			if link := runtime.links[packetKey{route.Gateway, route.Exit}]; link != nil {
				if state := link.health.Load(); state != nil {
					entry.Up = (route.Prefix.Addr().Is4() && state.v4) || (route.Prefix.Addr().Is6() && state.v6)
					entry.Reason = state.reason
					if entry.Up {
						entry.Reason = ""
					} else if entry.Reason == "" {
						entry.Reason = "address_family_unavailable"
					}
				}
			}
		}
		status = append(status, entry)
	}
	return status
}

func (t *packetTun) run(ctx context.Context) {
	client := t.client
	var previous *packetRuntime
	var stopLinks func()
	stop := func() {
		client.packet.Store(nil)
		if stopLinks != nil {
			stopLinks()
			stopLinks = nil
		}
	}
	defer stop()
	clock := time.NewTicker(time.Second)
	defer clock.Stop()
	for {
		cfg, rules := client.eng.Config(), client.rules.Load()
		if previous == nil || previous.cfg != cfg || previous.rules != rules {
			stop()
			previous = &packetRuntime{cfg: cfg, rules: rules, links: make(map[packetKey]*packetLink)}
			if rules != nil && len(cfg.PacketRoutes) != 0 {
				for _, route := range cfg.PacketRoutes {
					key := packetKey{route.Gateway, route.Exit}
					if previous.links[key] == nil {
						previous.links[key] = &packetLink{queue: make(chan []byte, 64)}
					}
				}
				client.packet.Store(previous)
				stopLinks = t.startLinks(previous)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-clock.C:
		}
	}
}

func (t *packetTun) startLinks(runtime *packetRuntime) func() {
	ctx, cancel := context.WithCancel(runtime.rules.ctx)
	var workers sync.WaitGroup
	for key, link := range runtime.links {
		workers.Go(func() { t.runLink(ctx, runtime, key, link) })
	}
	return func() {
		cancel()
		workers.Wait()
	}
}

func (t *packetTun) runLink(ctx context.Context, runtime *packetRuntime, key packetKey, link *packetLink) {
	clock := time.NewTicker(time.Second)
	defer clock.Stop()
	node := t.client.eng.Node()
	for ctx.Err() == nil {
		state := t.packetHealth(runtime.cfg, key)
		if state.v4 || state.v6 {
			dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			conn, err := node.DialPacket(dialCtx, key.gateway, key.exit)
			cancel()
			if err == nil {
				link.health.Store(&state)
				t.bridgePackets(ctx, runtime, key, link, conn)
				state = packetHealth{reason: "session_closed"}
			} else {
				state = packetHealth{reason: "dial_failed"}
			}
		}
		link.health.Store(&state)
		for len(link.queue) != 0 {
			<-link.queue
		}
		select {
		case <-ctx.Done():
			return
		case <-clock.C:
		}
	}
}

func (t *packetTun) packetHealth(cfg *engine.Config, key packetKey) packetHealth {
	if slices.Contains(cfg.DisabledPaths, key.gateway) || slices.ContainsFunc(cfg.Gateways, func(g engine.Gateway) bool {
		return g.Name == key.gateway && g.Disabled
	}) {
		return packetHealth{reason: "gateway_disabled"}
	}
	node := t.client.eng.Node()
	if !node.HasPeer(key.gateway) {
		return packetHealth{reason: "gateway_disconnected"}
	}
	exits, known, err := node.PacketExits(key.gateway)
	if err != nil {
		return packetHealth{reason: "attributes_unavailable"}
	}
	if known {
		for _, exit := range exits {
			if exit.Name == key.exit {
				if exit.IPv4 || exit.IPv6 {
					return packetHealth{v4: exit.IPv4, v6: exit.IPv6}
				}
				return packetHealth{reason: "address_family_unavailable"}
			}
		}
	}
	return packetHealth{reason: "exit_unavailable"}
}

func (t *packetTun) bridgePackets(ctx context.Context, runtime *packetRuntime, key packetKey, link *packetLink, conn net.Conn) {
	readerDone := make(chan struct{})
	valid := func() bool {
		return ctx.Err() == nil && t.client.packet.Load() == runtime && t.client.eng.Config() == runtime.cfg &&
			t.client.rules.Load() == runtime.rules && t.client.packetHold.Load() == nil
	}
	go func() {
		defer close(readerDone)
		buf := make([]byte, 65575)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				return
			}
			dst := packetDestination(buf[:n])
			if valid() && ((dst == TunAddr4 && link.healthy(true)) || (dst == TunAddr6 && link.healthy(false))) {
				_ = t.Write(buf[:n])
			}
		}
	}()
	defer func() { conn.Close(); <-readerDone }()
	clock := time.NewTicker(2 * time.Second)
	defer clock.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-readerDone:
			return
		case <-clock.C:
			state := t.packetHealth(runtime.cfg, key)
			link.health.Store(&state)
			if !state.v4 && !state.v6 {
				return
			}
		case packet := <-link.queue:
			if valid() && link.healthy(packetDestination(packet).Is4()) {
				if _, err := conn.Write(packet); err != nil {
					return
				}
			}
		}
	}
}
