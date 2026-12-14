package mesh

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/FrankoonG/hy2scale/core/pathorder"
)

// Every packet the member link carries over a line (a direct path or a node
// room) is an envelope: a QUIC packet, a probe or its answer, or a packet a
// member relays for two others. Relayed packets stay end-to-end encrypted
// by the QUIC connection between the two ends.
const (
	envQUIC      = 0 // [QUIC packet]
	envForward   = 1 // [origin 32][n][n×32 hops, the last is the destination][t][t×32 relays so far][inner envelope]
	envForwarded = 2 // [origin 32][t][t×32 relays traversed][inner envelope]
	envProbe     = 3 // [16 nonce]
	envAck       = 4 // [16 nonce]
	envRefused   = 5 // [16 nonce]: a relay refused to carry this probe (relay off, budget)

	maxRelayHops  = MaxMemberPathHops
	probeFast     = time.Second      // the route in use, the ones before it, the best member relays
	probeSlow     = 30 * time.Second // the other member relays
	probeLostAck  = 3                // probes unanswered: the route is down (after probeLostTime)
	probeLostTime = 3 * time.Second
	probeFresh    = 5 * time.Second // a relayed route is usable while acknowledged this recently
	steerEvery    = 250 * time.Millisecond
	destIdle      = 30 * time.Second // a destination neither written nor watched this long is not steered
	bestRelays    = 3
)

// unnamedRoom stands for a room without a node id (a MemoryRoom) in route
// ids and paths: "room:~", "~/@X".
const unnamedRoom = "~"

func roomKey(id string) string {
	if id == unnamedRoom {
		return ""
	}
	return id
}

func roomRouteName(key string) string {
	if key == "" {
		return unnamedRoom
	}
	return key
}

// Route kinds and ids of the paths to a member.
const (
	RouteDirect = "direct"
	RouteRoom   = "room"
	RouteMember = "member"
	RouteCustom = "custom"
)

type linkRoute struct {
	id   string
	kind string
	room string     // room: the node room; custom: the room of the first hop ("" = any line)
	via  []DeviceID // member: [R]; custom: the relays in order
	path string     // custom: as written
}

type routeState struct {
	sent      time.Time // last probe
	ack       time.Time
	rtt       time.Duration
	missed    int
	refused   bool // a relay answered that it refuses (budget, relay off)
	firstSeen time.Time
	health    healthTrack
}

type destState struct {
	routes   map[string]*routeState
	failover pathorder.Failover
	chosen   string
	tier     []string
	rr       int
	written  time.Time
	watched  time.Time
}

type pendingProbe struct {
	device DeviceID
	route  string
	sent   time.Time
}

// steering is the member link's per-destination route state.
type steering struct {
	mu      sync.Mutex
	heard   map[DeviceID]time.Time // last packet from the member through a relay
	dests   map[DeviceID]*destState
	pending map[[16]byte]pendingProbe
	relay   relayMeter
}

func (s *steering) destLocked(device DeviceID) *destState {
	if s.dests == nil {
		s.dests = make(map[DeviceID]*destState)
		s.pending = make(map[[16]byte]pendingProbe)
	}
	dest := s.dests[device]
	if dest == nil {
		dest = &destState{routes: make(map[string]*routeState)}
		s.dests[device] = dest
	}
	return dest
}

func (dest *destState) state(id string) *routeState {
	st := dest.routes[id]
	if st == nil {
		st = &routeState{firstSeen: time.Now()}
		dest.routes[id] = st
	}
	return st
}

func encodeDevice(device DeviceID) []byte {
	raw, err := hex.DecodeString(string(device))
	if err != nil || len(raw) != 32 {
		return nil
	}
	return raw
}

func decodeDevice(raw []byte) DeviceID { return DeviceID(hex.EncodeToString(raw)) }

// forwardEnvelope wraps inner for the relays: hops are the devices after the
// first relay (the last is the destination), trail the relays passed.
func forwardEnvelope(origin DeviceID, hops, trail []DeviceID, inner []byte) []byte {
	out := append([]byte{envForward}, encodeDevice(origin)...)
	out = append(out, byte(len(hops)))
	for _, hop := range hops {
		out = append(out, encodeDevice(hop)...)
	}
	out = append(out, byte(len(trail)))
	for _, relay := range trail {
		out = append(out, encodeDevice(relay)...)
	}
	return append(out, inner...)
}

func readDevices(data []byte) ([]DeviceID, []byte, bool) {
	if len(data) < 1 {
		return nil, nil, false
	}
	n := int(data[0])
	data = data[1:]
	if n > maxRelayHops || len(data) < 32*n {
		return nil, nil, false
	}
	devices := make([]DeviceID, n)
	for index := range devices {
		devices[index] = decodeDevice(data[32*index : 32*index+32])
	}
	return devices, data[32*n:], true
}

// linkLine is where an envelope arrived: answers to probes go back the same way.
type linkLine struct {
	path  *directPath
	plane *relay
	tag   Tag
	// a terminated relay hop: the member link connection to hop
	link *memberLink
	hop  DeviceID
}

func (line linkLine) send(env []byte) {
	if line.hop != "" {
		line.link.queueHop(line.hop, env)
		return
	}
	if line.path != nil {
		if remote := line.path.remoteAddr(); remote != nil {
			line.path.writeData(remote, directData, env, false)
		}
	} else if line.plane != nil {
		ctx, cancel := context.WithTimeout(line.plane.packets.ctx, 150*time.Millisecond)
		defer cancel()
		_ = line.plane.packets.sendLink(ctx, line.tag, env)
	}
}

func (path *directPath) remoteAddr() net.Addr {
	path.mu.Lock()
	defer path.mu.Unlock()
	return path.remote
}

// receiveEnvelope handles one envelope from the member from over line.
func (link *memberLink) receiveEnvelope(line linkLine, from DeviceID, env []byte) {
	if len(env) == 0 {
		return
	}
	body := env[1:]
	switch env[0] {
	case envQUIC:
		link.enqueue(from, body)
	case envProbe:
		if len(body) == 16 {
			line.send(append([]byte{envAck}, body...))
		}
	case envAck:
		if len(body) == 16 {
			link.ackProbe([16]byte(body))
		}
	case envRefused:
		if len(body) == 16 {
			link.refuseProbe([16]byte(body))
		}
	case envForward:
		link.relayEnvelope(from, body)
	case envForwarded:
		if len(body) < 32 {
			return
		}
		origin := decodeDevice(body[:32])
		trail, inner, ok := readDevices(body[32:])
		if !ok || len(trail) == 0 || trail[len(trail)-1] != from || len(inner) == 0 || !link.peerAllowed(origin) {
			return
		}
		link.steer.mu.Lock()
		if link.steer.heard == nil {
			link.steer.heard = make(map[DeviceID]time.Time)
		}
		link.steer.heard[origin] = time.Now()
		link.steer.mu.Unlock()
		switch inner[0] {
		case envQUIC:
			link.enqueue(origin, inner[1:])
		case envProbe:
			if len(inner) == 17 {
				back := slices.Clone(trail)
				slices.Reverse(back)
				link.sendRelayed(back, origin, append([]byte{envAck}, inner[1:]...))
			}
		case envAck:
			if len(inner) == 17 {
				link.ackProbe([16]byte(inner[1:]))
			}
		}
	}
}

// relayEnvelope forwards a packet from one member to another as a relay.
func (link *memberLink) relayEnvelope(from DeviceID, body []byte) {
	if len(body) < 32 {
		return
	}
	origin := decodeDevice(body[:32])
	hops, rest, ok := readDevices(body[32:])
	if !ok || len(hops) == 0 {
		return
	}
	trail, inner, ok := readDevices(rest)
	if !ok || len(inner) == 0 || len(hops)+len(trail) >= maxRelayHops {
		return
	}
	if (len(trail) == 0 && from != origin) || (len(trail) != 0 && trail[len(trail)-1] != from) {
		return
	}
	self := link.current.device
	next, final := hops[0], hops[len(hops)-1]
	if slices.Contains(trail, self) || slices.Contains(hops, self) || origin == self {
		return
	}
	link.current.mu.Lock()
	allowed := link.current.cfg.AllowRelay && link.peerAllowedLocked(origin) && link.peerAllowedLocked(next) && link.peerAllowedLocked(final)
	link.current.mu.Unlock()
	if !allowed || !link.steer.relay.allow(origin, final, len(inner), link.manager.relayBudget()) {
		if len(trail) == 0 && inner[0] == envProbe && len(inner) == 17 && link.peerAllowed(origin) {
			link.sendLine(origin, "", append([]byte{envRefused}, inner[1:]...))
		}
		return
	}
	trail = append(trail, self)
	var env []byte
	if len(hops) == 1 {
		env = append([]byte{envForwarded}, encodeDevice(origin)...)
		env = append(env, byte(len(trail)))
		for _, relay := range trail {
			env = append(env, encodeDevice(relay)...)
		}
		env = append(env, inner...)
	} else {
		env = forwardEnvelope(origin, hops[1:], trail, inner)
	}
	link.sendHop(next, "", env)
}

// sendRelayed sends inner to destination through relays (in order).
func (link *memberLink) sendRelayed(relays []DeviceID, destination DeviceID, inner []byte) bool {
	if len(relays) == 0 {
		return link.sendLine(destination, "", append([]byte{envQUIC}, inner...))
	}
	hops := append(slices.Clone(relays[1:]), destination)
	return link.sendHop(relays[0], "", forwardEnvelope(link.current.device, hops, nil, inner))
}

// sendLine sends env to the member device over one line: the given room, or
// a healthy direct path, or the node room relaying to it.
func (link *memberLink) sendLine(device DeviceID, room string, env []byte) bool {
	if room == "" {
		if path, remote, healthy := link.healthyDirect(device); path != nil && healthy && path.writeData(remote, directData, env, true) {
			return true
		}
	}
	link.current.mu.Lock()
	var plane *relay
	var tag Tag
	if room != "" {
		if candidate := link.current.rooms[roomKey(room)]; candidate != nil && !candidate.public && !candidate.assisted {
			if live := candidate.presence[device]; candidate.validPeerLocked(device, live.tag) {
				plane, tag = candidate, live.tag
			}
		}
	} else {
		plane, tag = link.relayLineLocked(device)
	}
	link.current.mu.Unlock()
	if plane == nil {
		return false
	}
	ctx, cancel := context.WithTimeout(link.ctx, 150*time.Millisecond)
	defer cancel()
	return plane.packets.sendLink(ctx, tag, env) == nil
}

// sendDirect sends env over the direct path to device: verified (answering
// at the fast cadence) it alone; healthy but not yet re-verified (it was idle
// or standby) both over it and over a relay line until its fast probe is
// answered, one round trip later — QUIC drops the duplicate, and a path that
// died while idle costs nothing.
func (link *memberLink) sendDirect(device DeviceID, env []byte) bool {
	path, remote, verified := link.healthyDirect(device)
	if path == nil {
		return false
	}
	if verified {
		return path.writeData(remote, directData, env, true)
	}
	path.mu.Lock()
	healthy := path.healthyLocked(time.Now())
	path.mu.Unlock()
	if !healthy {
		return false
	}
	direct := path.writeData(remote, directData, env, false)
	relayed := link.sendLine(device, "", env)
	return direct || relayed
}

// sendRoute sends env to device over one of its routes.
func (link *memberLink) sendRoute(device DeviceID, route linkRoute, env []byte) bool {
	switch route.kind {
	case RouteDirect:
		return link.sendDirect(device, env)
	case RouteRoom:
		return link.sendLine(device, route.room, env)
	default:
		if len(route.via) == 0 {
			return false
		}
		hops := append(slices.Clone(route.via[1:]), device)
		return link.sendHop(route.via[0], route.room, forwardEnvelope(link.current.device, hops, nil, env))
	}
}

func (link *memberLink) ackProbe(nonce [16]byte) {
	now := time.Now()
	link.steer.mu.Lock()
	defer link.steer.mu.Unlock()
	probe, ok := link.steer.pending[nonce]
	if !ok {
		return
	}
	delete(link.steer.pending, nonce)
	dest := link.steer.dests[probe.device]
	if dest == nil {
		return
	}
	st := dest.state(probe.route)
	st.ack, st.rtt, st.missed, st.refused = now, now.Sub(probe.sent), 0, false
	st.health.answered(now, st.rtt)
}

// heardRelayed: a packet from device came through a relay within onlineTTL.
func (link *memberLink) heardRelayed(device DeviceID) bool {
	link.steer.mu.Lock()
	defer link.steer.mu.Unlock()
	return time.Since(link.steer.heard[device]) < onlineTTL
}

// warm probes device's routes now and waits (bounded) for one to answer,
// for a first flow to a member reachable only through member relays.
func (link *memberLink) warm(ctx context.Context, device DeviceID) bool {
	// the steering loop probes a watched member's routes every second: a
	// first round lost under load is followed by the next
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	link.steer.mu.Lock()
	link.steer.destLocked(device).watched = time.Now()
	link.steer.mu.Unlock()
	link.steerDevice(device, time.Now())
	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()
	for {
		link.current.mu.Lock()
		reachable := link.reachableLocked(device)
		link.current.mu.Unlock()
		if reachable {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-tick.C:
		}
	}
}

// watch marks device so the steering probes its routes.
func (link *memberLink) watch(device DeviceID) {
	link.steer.mu.Lock()
	defer link.steer.mu.Unlock()
	link.steer.destLocked(device).watched = time.Now()
}

func (link *memberLink) refuseProbe(nonce [16]byte) {
	link.steer.mu.Lock()
	defer link.steer.mu.Unlock()
	probe, ok := link.steer.pending[nonce]
	if !ok {
		return
	}
	delete(link.steer.pending, nonce)
	if dest := link.steer.dests[probe.device]; dest != nil {
		dest.state(probe.route).refused = true
	}
}

// routesLocked lists the routes to device: direct, each node room this device
// is in, each member allowing relay, then the custom paths (current.mu held).
func (link *memberLink) routesLocked(device DeviceID) []linkRoute {
	current := link.current
	routes := []linkRoute{{id: RouteDirect, kind: RouteDirect}}
	var rooms []string
	for id, plane := range current.rooms {
		if !plane.public && !plane.assisted && plane.packets.ctx.Err() == nil {
			rooms = append(rooms, id)
		}
	}
	slices.Sort(rooms)
	for _, id := range rooms {
		name := roomRouteName(id)
		routes = append(routes, linkRoute{id: RouteRoom + ":" + name, kind: RouteRoom, room: name})
	}
	var relays []DeviceID
	for candidate, record := range current.records {
		if candidate != device && candidate != current.device && current.memberLocked(candidate) && record.Relay.Value == "true" {
			relays = append(relays, candidate)
		}
	}
	slices.Sort(relays)
	for _, relay := range relays {
		routes = append(routes, linkRoute{id: RouteMember + ":" + string(relay), kind: RouteMember, via: []DeviceID{relay}})
	}
	cfg := current.cfg.MemberPaths[string(device)]
	for _, path := range cfg.Custom {
		route := linkRoute{id: RouteCustom + ":" + path, kind: RouteCustom, path: path}
		if room, hops, reason := link.manager.parseCustomPath(current, device, path); reason == "" {
			route.room, route.via = room, hops
		}
		routes = append(routes, route)
	}
	return routes
}

// orderLocked is the effective order of device's routes: the configured
// order, then the rest in their default order (direct, rooms, member
// relays, custom), the preferred group moved first; disabled ones dropped.
func orderRoutes(routes []linkRoute, cfg MemberPathConfig) (order []string, all []string) {
	for _, id := range cfg.Order {
		if slices.ContainsFunc(routes, func(route linkRoute) bool { return route.id == id }) && !slices.Contains(all, id) {
			all = append(all, id)
		}
	}
	for _, route := range routes {
		if !slices.Contains(all, route.id) {
			all = append(all, route.id)
		}
	}
	all = pathorder.Order(all, preferredOf(cfg))
	for _, id := range all {
		if !slices.Contains(cfg.Disabled, id) {
			order = append(order, id)
		}
	}
	return order, all
}

func preferredOf(cfg MemberPathConfig) []string {
	if cfg.Preferred == nil {
		return []string{RouteDirect}
	}
	return cfg.Preferred
}

// routeUsable: whether a route carries packets now, and why not.
func (link *memberLink) routeUsableLocked(device DeviceID, route linkRoute, st *routeState, now time.Time) (bool, string) {
	current := link.current
	if !link.peerAllowedLocked(device) {
		return false, ReasonOffline
	}
	switch route.kind {
	case RouteDirect:
		if link.directUsable(device) {
			return true, ""
		}
		return false, ReasonNoDirect
	case RouteRoom:
		plane := current.rooms[roomKey(route.room)]
		if plane == nil || !plane.validPeerLocked(device, plane.presence[device].tag) {
			return false, ReasonNotInRoom
		}
		if st != nil && st.missed >= probeLostAck && now.Sub(st.ack) >= probeLostTime {
			return false, ReasonProbing
		}
		return true, ""
	default:
		if route.kind == RouteCustom && len(route.via) == 0 {
			return false, ReasonInvalid
		}
		if route.kind == RouteMember {
			relay := route.via[0]
			if !current.memberLocked(relay) || current.records[relay].Relay.Value != "true" {
				return false, ReasonRelayOff
			}
			if !link.reachableLocked(relay) {
				return false, ReasonRelayOffline
			}
		}
		if st == nil || st.ack.IsZero() {
			return false, ReasonProbing
		}
		if now.Sub(st.ack) >= probeFresh {
			if st.refused {
				return false, ReasonRelayBudget
			}
			return false, ReasonRelayOffline
		}
		return true, ""
	}
}

// steerLoop probes the routes of the destinations in use and picks each
// one's route (quality) or route set (aggregate).
func (link *memberLink) steerLoop() {
	tick := time.NewTicker(steerEvery)
	defer tick.Stop()
	for {
		select {
		case <-link.ctx.Done():
			return
		case <-tick.C:
		}
		link.steerOnce(time.Now())
	}
}

type steerPlan struct {
	device DeviceID
	routes []linkRoute
	order  []string
	usable map[string]bool
	mode   MemberPathMode
	pref   []string
}

func (link *memberLink) steerOnce(now time.Time) {
	link.steer.mu.Lock()
	var devices []DeviceID
	for device, dest := range link.steer.dests {
		if now.Sub(dest.written) < destIdle || now.Sub(dest.watched) < destIdle {
			devices = append(devices, device)
		}
	}
	for nonce, probe := range link.steer.pending {
		if now.Sub(probe.sent) > probeFresh {
			delete(link.steer.pending, nonce)
		}
	}
	link.steer.mu.Unlock()
	for _, device := range devices {
		link.steerDevice(device, now)
	}
}

func (link *memberLink) planLocked(device DeviceID, now time.Time) steerPlan {
	cfg := link.current.cfg.MemberPaths[string(device)]
	plan := steerPlan{device: device, routes: link.routesLocked(device), mode: cfg.Mode, pref: preferredOf(cfg), usable: map[string]bool{}}
	plan.order, _ = orderRoutes(plan.routes, cfg)
	link.steer.mu.Lock()
	dest := link.steer.destLocked(device)
	answering := map[string]bool{}
	sound := false
	for _, route := range plan.routes {
		ok, _ := link.routeUsableLocked(device, route, dest.routes[route.id], now)
		answering[route.id] = ok
		plan.usable[route.id] = ok && !link.routeDegradedLocked(device, route, dest.routes[route.id])
		sound = sound || plan.usable[route.id] && slices.Contains(plan.order, route.id)
	}
	if !sound {
		plan.usable = answering // every answering route is degraded: the least bad still carries
	}
	link.steer.mu.Unlock()
	return plan
}

func (link *memberLink) steerDevice(device DeviceID, now time.Time) {
	link.current.mu.Lock()
	plan := link.planLocked(device, now)
	link.current.mu.Unlock()
	usable := func(id string) bool { return plan.usable[id] }
	link.steer.mu.Lock()
	dest := link.steer.destLocked(device)
	dest.failover.Preferred = plan.pref
	before := dest.chosen
	dest.chosen = dest.failover.Pick(now, plan.order, usable)
	if dest.chosen != before {
		defer link.refreshCongestion(device) // (after steer.mu is released)
	}
	dest.tier = pathorder.Tier(plan.order, plan.pref, usable)
	// probes: direct paths probe themselves; rooms and the chosen, earlier
	// and best member relays often, the other member relays seldom
	ci := slices.Index(plan.order, dest.chosen)
	var relayed []string
	for _, route := range plan.routes {
		if route.kind == RouteMember {
			relayed = append(relayed, route.id)
		}
	}
	slices.SortFunc(relayed, func(a, b string) int {
		ra, rb := dest.state(a).rtt, dest.state(b).rtt
		if ra == 0 {
			ra = time.Hour
		}
		if rb == 0 {
			rb = time.Hour
		}
		return int(ra - rb)
	})
	var due []linkRoute
	for _, route := range plan.routes {
		if route.kind == RouteDirect || (route.kind == RouteCustom && len(route.via) == 0) {
			continue
		}
		index := slices.Index(plan.order, route.id)
		interval := probeFast
		if route.kind == RouteMember && route.id != dest.chosen && (ci < 0 || index > ci) &&
			!slices.Contains(dest.tier, route.id) && slices.Index(relayed, route.id) >= bestRelays {
			interval = probeSlow
		}
		if index < 0 { // disabled: still measured for the list, seldom
			interval = probeSlow
		}
		st := dest.state(route.id)
		if now.Sub(st.sent) >= interval {
			if !st.sent.IsZero() && st.ack.Before(st.sent) {
				st.missed++
				if !st.refused {
					st.health.lost(now)
				}
			}
			st.sent = now
			due = append(due, route)
		}
	}
	var nonces [][16]byte
	for _, route := range due {
		var nonce [16]byte
		rand.Read(nonce[:])
		if len(link.steer.pending) < 4096 {
			link.steer.pending[nonce] = pendingProbe{device: device, route: route.id, sent: now}
		}
		nonces = append(nonces, nonce)
	}
	link.steer.mu.Unlock()
	for index, route := range due {
		link.sendRoute(device, route, append([]byte{envProbe}, nonces[index][:]...))
	}
}

// pickRoute is the route for the next packet to device ("" = no route
// decided: the link falls back to any line). want is a route id from an
// aggregate connection's address.
func (link *memberLink) pickRoute(device DeviceID, want string) (linkRoute, bool) {
	now := time.Now()
	link.steer.mu.Lock()
	dest := link.steer.destLocked(device)
	fresh := !dest.written.IsZero() && now.Sub(dest.written) < destIdle
	dest.written = now
	id := dest.chosen
	if want != "" && slices.Contains(dest.tier, want) {
		id = want
	}
	link.steer.mu.Unlock()
	if !fresh {
		link.steerDevice(device, now) // first use: decide now
		link.steer.mu.Lock()
		id = link.steer.dests[device].chosen
		if want != "" && slices.Contains(link.steer.dests[device].tier, want) {
			id = want
		}
		link.steer.mu.Unlock()
	}
	if id == "" {
		return linkRoute{}, false
	}
	link.current.mu.Lock()
	defer link.current.mu.Unlock()
	for _, route := range link.routesLocked(device) {
		if route.id == id {
			return route, true
		}
	}
	return linkRoute{}, false
}

// aggregateRoute is the route for a new connection to device in aggregate
// mode, rotating over the usable tier; "" when quality applies or the tier
// has one route.
func (link *memberLink) aggregateRoute(device DeviceID) string {
	link.current.mu.Lock()
	mode := link.current.cfg.MemberPaths[string(device)].Mode
	link.current.mu.Unlock()
	if mode != PathAggregate {
		return ""
	}
	link.steerDevice(device, time.Now())
	link.steer.mu.Lock()
	defer link.steer.mu.Unlock()
	dest := link.steer.destLocked(device)
	dest.written = time.Now()
	if len(dest.tier) < 2 {
		return ""
	}
	dest.rr++
	return dest.tier[dest.rr%len(dest.tier)]
}

// splitMemberAddr: "device" or "device|route".
func splitMemberAddr(addr memberAddr) (DeviceID, string) {
	device, route, _ := strings.Cut(string(addr), "|")
	return DeviceID(device), route
}

// relayMeter enforces this device's relay budget per pair and in total.
type relayMeter struct {
	mu     sync.Mutex
	total  bucket
	pairs  map[[2]DeviceID]*pairMeter
	window time.Time
}

type pairMeter struct {
	bucket  bucket
	bytes   int64 // in the current 5 s window
	last    int64 // the previous window
	limited time.Time
}

type bucket struct {
	tokens float64
	at     time.Time
}

func (b *bucket) take(now time.Time, kbps int, size int) bool {
	if kbps <= 0 {
		return true
	}
	rate := float64(kbps) * 1000 / 8 // bytes per second
	burst := max(rate/4, 64*1024)
	if b.at.IsZero() {
		b.tokens = burst
	} else {
		b.tokens = min(burst, b.tokens+now.Sub(b.at).Seconds()*rate)
	}
	b.at = now
	if b.tokens < float64(size) {
		return false
	}
	b.tokens -= float64(size)
	return true
}

func pairKey(a, b DeviceID) [2]DeviceID {
	if b < a {
		a, b = b, a
	}
	return [2]DeviceID{a, b}
}

func (meter *relayMeter) allow(a, b DeviceID, size int, budget RelayBudget) bool {
	now := time.Now()
	meter.mu.Lock()
	defer meter.mu.Unlock()
	if meter.pairs == nil {
		meter.pairs = make(map[[2]DeviceID]*pairMeter)
		meter.window = now
	}
	if now.Sub(meter.window) >= 5*time.Second {
		for key, pair := range meter.pairs {
			pair.last, pair.bytes = pair.bytes, 0
			if pair.last == 0 && now.Sub(pair.limited) > time.Minute {
				delete(meter.pairs, key)
			}
		}
		meter.window = now
	}
	key := pairKey(a, b)
	pair := meter.pairs[key]
	if pair == nil {
		if len(meter.pairs) >= 4096 {
			return false
		}
		pair = &pairMeter{}
		meter.pairs[key] = pair
	}
	if !pair.bucket.take(now, budget.PairKbps, size) || !meter.total.take(now, budget.TotalKbps, size) {
		pair.limited = now
		return false
	}
	pair.bytes += int64(size)
	return true
}
