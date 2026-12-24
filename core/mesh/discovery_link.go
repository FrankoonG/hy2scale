package mesh

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"
)

// Discovery over the member link: a member this device shares no node room
// with (met over public services) gets discovery datagrams over the pair's
// own connection, not over the public room, whose operator would see them.
// The connection authenticates the sender, so they are not signed.
const (
	// [discoveryKind][id 4][index][count][piece], the pieces joined being
	// [payload length 2][source 16][destination 16][ports 2+2][payload][padding].
	// Older members drop the kind (not an IP packet).
	discoveryKind       = 0x02
	discoveryJoined     = 2 + 16 + 16 + 2 + 2
	discoveryParts      = 2
	discoveryPending    = 8 // datagrams being joined per member
	discoveryPadding    = 64
	discoverySpread     = 100 * time.Millisecond // each member's copy leaves within, not all at once
	discoveryStale      = 3 * time.Second        // queued longer (no connection came up): dropped
	discoveryEcho       = time.Second            // see discoveryState.echoes
	discoveryQueueDepth = 32
	discoveryRetry      = time.Minute // a member no relay led to is tried again after
	discoveryWarming    = 8           // members whose relayed routes are brought up at a time
)

// Limits of one network, on both ways discovery takes (packets, then bytes
// counted per member sent to). More is dropped.
const (
	discoverySendRate, discoverySendBurst       = 10, 60
	discoveryFanRate, discoveryFanBurst         = 16 << 10, 512 << 10
	discoveryRelayedRate, discoveryRelayedBurst = 8 << 10, 128 << 10 // of the above, to members reached over other members
	discoveryMemberRate, discoveryMemberBurst   = 10, 60             // taken from one member
	discoveryTakeRate, discoveryTakeBurst       = 100, 300           // taken in all
)

// discoveryState is a network's discovery limits and what it heard lately.
type discoveryState struct {
	send, fan, relayed, take *rate.Limiter
	mu                       sync.Mutex
	members                  map[DeviceID]*discoveryMember
	heard                    map[[sha256.Size]byte]time.Time
}

type discoveryMember struct {
	pieces, datagrams *rate.Limiter
	last              time.Time
}

func newDiscoveryState() *discoveryState {
	return &discoveryState{
		send:    rate.NewLimiter(discoverySendRate, discoverySendBurst),
		fan:     rate.NewLimiter(discoveryFanRate, discoveryFanBurst),
		relayed: rate.NewLimiter(discoveryRelayedRate, discoveryRelayedBurst),
		take:    rate.NewLimiter(discoveryTakeRate, discoveryTakeBurst),
		members: make(map[DeviceID]*discoveryMember),
		heard:   make(map[[sha256.Size]byte]time.Time),
	}
}

func (state *discoveryState) member(device DeviceID) *discoveryMember {
	now := time.Now()
	state.mu.Lock()
	defer state.mu.Unlock()
	member := state.members[device]
	if member == nil {
		if len(state.members) >= MaxMembers {
			for other, idle := range state.members {
				if now.Sub(idle.last) > time.Minute {
					delete(state.members, other)
				}
			}
		}
		member = &discoveryMember{
			pieces:    rate.NewLimiter(discoveryParts*discoveryMemberRate, discoveryParts*discoveryMemberBurst),
			datagrams: rate.NewLimiter(discoveryMemberRate, discoveryMemberBurst),
		}
		state.members[device] = member
	}
	member.last = now
	return member
}

// echoKey: a multicast mDNS message between the mDNS ports, by its payload.
// Not one asking for unicast answers: another device's equal question would
// not get this one's answers.
func echoKey(datagram DiscoveryDatagram) (key [sha256.Size]byte, ok bool) {
	if datagram.Source.Port() != 5353 || datagram.Destination.Port() != 5353 || !datagram.Destination.Addr().IsMulticast() || asksUnicast(datagram.Payload) {
		return key, false
	}
	return sha256.Sum256(datagram.Payload), true
}

// asksUnicast: message is an mDNS query with a question wanting a unicast
// answer (the top bit of its class).
func asksUnicast(message []byte) bool {
	if len(message) < 12 || message[2]&0x80 != 0 {
		return false
	}
	questions, at := int(binary.BigEndian.Uint16(message[4:])), 12
	for range questions {
		for {
			if at >= len(message) {
				return false
			}
			length := int(message[at])
			if length >= 0xc0 {
				at += 2
				break
			}
			at += 1 + length
			if length == 0 {
				break
			}
		}
		if at+4 > len(message) {
			return false
		}
		if message[at+2]&0x80 != 0 {
			return true
		}
		at += 4
	}
	return false
}

// hear remembers a datagram taken from the network; echoes tells one that
// came from it a moment ago: an mDNS reflector on this host is sending it
// back, and two of them would do so for ever.
func (state *discoveryState) hear(datagram DiscoveryDatagram) {
	key, ok := echoKey(datagram)
	if !ok {
		return
	}
	now := time.Now()
	state.mu.Lock()
	defer state.mu.Unlock()
	if len(state.heard) >= 64 {
		for other, at := range state.heard {
			if now.Sub(at) > discoveryEcho {
				delete(state.heard, other)
			}
		}
	}
	state.heard[key] = now
}

func (state *discoveryState) echoes(datagram DiscoveryDatagram) bool {
	key, ok := echoKey(datagram)
	if !ok {
		return false
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	at, heard := state.heard[key]
	return heard && time.Since(at) <= discoveryEcho
}

// discoveryOnLocked: this device takes part in the network's discovery now.
func (current *network) discoveryOnLocked() bool {
	return current.ctx.Err() == nil && current.cfg.Enabled && !current.cfg.DiscoveryOff && current.memberLocked(current.device)
}

// sendDiscovery sends datagram, from this device's address in the network, to
// every member reached: once each, over a node room both are in, else over
// their member link.
func (current *network) sendDiscovery(datagram DiscoveryDatagram, filter DiscoveryFilter) {
	current.mu.Lock()
	on := current.discoveryOnLocked()
	ipv4, ipv6 := current.ownAddressesLocked()
	current.mu.Unlock()
	state := current.discovery
	if !on || state.echoes(datagram) || !state.send.Allow() {
		return
	}
	if filter != nil {
		payload, send := filter(DiscoveryNetwork{ID: current.id.RoomID.String(), IPv4: ipv4, IPv6: ipv6}, datagram)
		if !send || len(payload) > MaxDiscoveryPayload {
			return
		}
		datagram.Payload = slices.Clone(payload)
		if state.echoes(datagram) {
			return
		}
	}
	size := discoveryJoined + len(datagram.Payload)
	current.mu.Lock()
	defer current.mu.Unlock()
	// again: no lock was held during the filter
	ipv4, ipv6 = current.ownAddressesLocked()
	if source := datagram.Source.Addr(); !current.discoveryOnLocked() || source != ipv4 && source != ipv6 {
		return
	}
	now := time.Now()
	link := current.linkLocked()
	var relayed []DeviceID
	relays := sync.OnceValue(link.relaysLocked)
	rooms := make(map[*discoveryPlane][]Tag)
	for device := range current.records { // in no order: none is always the one left out
		if device == current.device || !current.memberLocked(device) {
			continue
		}
		if plane, live := current.peerLocked(device, ""); plane != nil && plane.discovery != nil {
			if state.fan.AllowN(now, size) {
				rooms[plane.discovery] = append(rooms[plane.discovery], live.tag)
			}
			continue
		}
		if link == nil {
			continue
		}
		if path, _, _ := link.direct(device); path != nil {
			if link.peerAllowedLocked(device) && state.fan.AllowN(now, size) {
				link.queueDiscovery(device, datagram)
			}
		} else if link.reachableLocked(device) || (link.peerOnlineLocked(device) || current.metLatelyLocked(device)) && link.relayableLocked(device, relays()) {
			relayed = append(relayed, device)
		}
	}
	for plane, tags := range rooms {
		select {
		case plane.send <- discoverySend{datagram, tags, now}:
		default:
		}
	}
	for _, device := range relayed { // after the others
		if state.relayed.AllowN(now, size) && state.fan.AllowN(now, size) {
			link.queueDiscovery(device, datagram)
		}
	}
}

// takeDiscovery delivers a datagram device sent, unless it is over the limits
// or not one device may send to this network.
func (current *network) takeDiscovery(device DeviceID, datagram DiscoveryDatagram, validLocked func() bool) {
	state := current.discovery
	if !validDiscovery(datagram) || !state.member(device).datagrams.Allow() || !state.take.Allow() {
		return
	}
	current.mu.Lock()
	var ipv4 map[DeviceID]netip.Addr
	if datagram.Source.Addr().Is4() {
		ipv4 = current.id.AllocateIPv4(current.snapshotLocked())
	}
	valid := current.discoveryOnLocked() && validLocked() && current.discoveryTargetLocked(datagram.Destination, true) && current.ownsLocked(device, datagram.Source.Addr(), ipv4)
	current.mu.Unlock()
	if !valid {
		return
	}
	state.hear(datagram)
	current.manager.deliverDiscovery(datagram)
}

// discoveryQueue holds what waits for one member: a slow one holds back
// neither the others nor the sender.
type discoveryQueue struct {
	queue chan discoveryItem
	noWay time.Time // no route came up for it (runDiscovery only)
}

type discoveryItem struct {
	datagram DiscoveryDatagram
	at       time.Time
}

// metLatelyLocked: device was present in a public room not long ago. (Its
// presences come once a minute there, longer than it counts as online.)
func (current *network) metLatelyLocked(device DeviceID) bool {
	for _, plane := range current.rooms {
		if live, ok := plane.presence[device]; ok && plane.public && plane.packets.ctx.Err() == nil && time.Since(live.seen) < publicPresenceStale {
			return true
		}
	}
	return false
}

// relaysLocked: the members reached now that relay for others.
func (link *memberLink) relaysLocked() (relays []DeviceID) {
	for device, record := range link.current.records {
		if record.Relay.Value == "true" && link.reachableLocked(device) {
			relays = append(relays, device)
		}
	}
	return relays
}

// relayableLocked: a route to device over one of relays, or a custom path,
// may come up once asked for (relayed routes are not probed while unused).
func (link *memberLink) relayableLocked(device DeviceID, relays []DeviceID) bool {
	if slices.ContainsFunc(relays, func(relay DeviceID) bool { return relay != device }) {
		return true
	}
	if len(link.current.cfg.MemberPaths[string(device)].Custom) == 0 {
		return false
	}
	return slices.ContainsFunc(link.routesLocked(device), func(route linkRoute) bool {
		return route.kind == RouteCustom && len(route.via) != 0 && link.reachableLocked(route.via[0])
	})
}

// warmDiscovery brings up a relayed route to device, a few members at a time;
// tried tells whether its turn came before until.
func (link *memberLink) warmDiscovery(device DeviceID, until time.Time) (reachable, tried bool) {
	wait := time.NewTimer(time.Until(until))
	defer wait.Stop()
	select {
	case link.warming <- struct{}{}:
	case <-wait.C:
		return false, false
	case <-link.ctx.Done():
		return false, false
	}
	defer func() { <-link.warming }()
	return link.warm(link.ctx, device), true
}

func (link *memberLink) queueDiscovery(device DeviceID, datagram DiscoveryDatagram) {
	link.mu.Lock()
	defer link.mu.Unlock()
	to := link.discoveries[device]
	if to == nil {
		if link.discoveries == nil {
			link.discoveries = make(map[DeviceID]*discoveryQueue)
		}
		to = &discoveryQueue{queue: make(chan discoveryItem, discoveryQueueDepth)}
		link.discoveries[device] = to
		go link.runDiscovery(device, to)
	}
	select {
	case to.queue <- discoveryItem{datagram, time.Now().Add(durationBetween(0, discoverySpread))}:
	default:
	}
}

func (link *memberLink) runDiscovery(device DeviceID, to *discoveryQueue) {
	idle := time.NewTimer(hopIdle)
	defer idle.Stop()
	allowed := func() (allowed, reachable bool) {
		link.current.mu.Lock()
		defer link.current.mu.Unlock()
		allowed = link.current.discoveryOnLocked() && link.peerAllowedLocked(device)
		return allowed, allowed && link.reachableLocked(device)
	}
	for {
		select {
		case <-link.ctx.Done():
			return
		case <-idle.C:
			link.mu.Lock()
			if len(to.queue) == 0 && time.Since(to.noWay) > discoveryRetry {
				delete(link.discoveries, device)
				link.mu.Unlock()
				return
			}
			link.mu.Unlock()
			idle.Reset(hopIdle)
		case item := <-to.queue:
			idle.Reset(hopIdle)
			if !sleepCtx(link.ctx, time.Until(item.at)) || time.Since(item.at) > discoveryStale {
				continue
			}
			ok, reachable := allowed()
			if !ok || !reachable && time.Since(to.noWay) < discoveryRetry {
				continue
			}
			if !reachable {
				up, tried := link.warmDiscovery(device, item.at.Add(discoveryStale))
				if !up {
					if tried {
						to.noWay = time.Now()
					}
					continue
				}
			}
			ctx, cancel := context.WithTimeout(link.ctx, flowSetupTimeout)
			conn, err := link.connect(ctx, device)
			cancel()
			if err != nil || !conn.conn.ConnectionState().SupportsDatagrams.Remote {
				continue
			}
			if ok, _ := allowed(); !ok { // it may have taken seconds
				continue
			}
			conn.discovered.Store(time.Now().UnixMilli())
			conn.sendParts(discoveryKind, item.datagram.join(), link.discoveryID.Add(1), discoveryParts)
		}
	}
}

func (datagram DiscoveryDatagram) join() []byte {
	padding := randomBelow(discoveryPadding + 1)
	body := make([]byte, 0, discoveryJoined+len(datagram.Payload)+padding)
	body = binary.BigEndian.AppendUint16(body, uint16(len(datagram.Payload)))
	src, dst := datagram.Source.Addr().As16(), datagram.Destination.Addr().As16()
	body = append(append(body, src[:]...), dst[:]...)
	body = binary.BigEndian.AppendUint16(body, datagram.Source.Port())
	body = binary.BigEndian.AppendUint16(body, datagram.Destination.Port())
	body = append(body, datagram.Payload...)
	return append(body, make([]byte, padding)...)
}

func splitDiscovery(body []byte) (datagram DiscoveryDatagram, ok bool) {
	if len(body) < discoveryJoined {
		return datagram, false
	}
	size := int(binary.BigEndian.Uint16(body))
	if size > MaxDiscoveryPayload || discoveryJoined+size > len(body) {
		return datagram, false
	}
	return DiscoveryDatagram{
		Source:      netip.AddrPortFrom(netip.AddrFrom16([16]byte(body[2:18])).Unmap(), binary.BigEndian.Uint16(body[34:])),
		Destination: netip.AddrPortFrom(netip.AddrFrom16([16]byte(body[18:34])).Unmap(), binary.BigEndian.Uint16(body[36:])),
		Payload:     slices.Clone(body[discoveryJoined : discoveryJoined+size]),
	}, true
}

// receiveDiscovery takes one piece from device: the connection's peer, never
// something the piece says.
func (link *memberLink) receiveDiscovery(device DeviceID, piece []byte, validLocked func() bool) {
	if !link.current.discovery.member(device).pieces.Allow() {
		return
	}
	datagram, ok := splitDiscovery(link.discoveryJoins.add(device, piece, time.Now()))
	if ok {
		link.current.takeDiscovery(device, datagram, validLocked)
	}
}

type discoveryLink struct {
	discoveries    map[DeviceID]*discoveryQueue // by member (memberLink.mu)
	discoveryJoins hopAssemblies
	discoveryID    atomic.Uint32
	warming        chan struct{} // discoveryWarming slots
}
