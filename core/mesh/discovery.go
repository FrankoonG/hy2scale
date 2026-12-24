package mesh

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"slices"
	"time"
)

const (
	discoveryFrame = 3
	discoveryDepth = 16
	// MaxDiscoveryPayload keeps relayed discovery within one small datagram.
	MaxDiscoveryPayload = 1400
	discoveryHeader     = ed25519.PublicKeySize + 8 + 16 + 16 + 2 + 2
)

// discoveryGroups: mDNS and SSDP, IPv4 and link-local IPv6 (built from
// bytes).
var discoveryGroups = [...]netip.AddrPort{
	netip.AddrPortFrom(netip.AddrFrom4([4]byte{224, 0, 0, 251}), 5353),
	netip.AddrPortFrom(netip.AddrFrom16([16]byte{0: 0xff, 1: 0x02, 15: 0xfb}), 5353),
	netip.AddrPortFrom(netip.AddrFrom4([4]byte{239, 255, 255, 250}), 1900),
	netip.AddrPortFrom(netip.AddrFrom16([16]byte{0: 0xff, 1: 0x02, 15: 0x0c}), 1900),
}

func DiscoveryRoutes() []netip.Prefix {
	routes := make([]netip.Prefix, 0, len(discoveryGroups))
	for _, group := range discoveryGroups {
		routes = append(routes, netip.PrefixFrom(group.Addr(), group.Addr().BitLen()))
	}
	return routes
}

func discoveryBroadcast(prefix netip.Prefix) netip.Addr {
	base := prefix.Masked().Addr().As4()
	var addr [4]byte
	binary.BigEndian.PutUint32(addr[:], binary.BigEndian.Uint32(base[:])|^uint32(0)>>prefix.Bits())
	return netip.AddrFrom4(addr)
}

func (current *network) discoveryTargetLocked(dst netip.AddrPort, multicast bool) bool {
	if dst.Port() == 0 {
		return false
	}
	if current.id.IPv4.IsValid() && dst.Addr() == discoveryBroadcast(current.id.IPv4) {
		return true
	}
	if multicast {
		for _, group := range discoveryGroups {
			if dst == group {
				return true
			}
		}
	}
	return false
}

func (manager *Manager) MatchesDiscovery(dst netip.AddrPort, multicast bool) bool {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	for _, current := range manager.networks {
		current.mu.Lock()
		matches := current.cfg.Enabled && current.discoveryTargetLocked(dst, multicast)
		current.mu.Unlock()
		if matches {
			return true
		}
	}
	return false
}

type DiscoveryDatagram struct {
	Source, Destination netip.AddrPort
	Payload             []byte
}

// DiscoveryNetwork is a network a discovery datagram is about to go to, with
// this device's addresses in it.
type DiscoveryNetwork struct {
	ID         string
	IPv4, IPv6 netip.Addr
}

// DiscoveryFilter returns the payload to send to network (datagram.Source is
// this device's address there already, datagram.Payload a copy of its own),
// or false to send it nothing. The payload may name addresses that are not
// this device's in that network: in A and AAAA records, reverse (PTR) names
// and the known answers of an mDNS query, and in an SSDP LOCATION. A payload
// the filter cannot read is better not sent. Unicast answers (SSDP's, mDNS
// ones asked for by unicast) are ordinary flows and do not come here.
type DiscoveryFilter func(network DiscoveryNetwork, datagram DiscoveryDatagram) (payload []byte, send bool)

// SetDiscoveryFilter sets the filter called, with no lock held, once per
// network for each datagram ForwardDiscovery sends (nil: sent as they are).
func (manager *Manager) SetDiscoveryFilter(filter DiscoveryFilter) {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if !manager.closed {
		manager.discoveryFilter = filter
	}
}

type discoveryPlane struct {
	ctx    context.Context
	stream MemberStream
	aead   cipher.AEAD
	send   chan discoverySend
	recv   chan Frame
}

type discoverySend struct {
	datagram DiscoveryDatagram
	to       []Tag
	at       time.Time
}

type DiscoveryReceiver func(DiscoveryDatagram)

func (manager *Manager) SetDiscoveryReceiver(receiver DiscoveryReceiver) {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if !manager.closed {
		manager.discoveryReceiver = receiver
	}
}

func (manager *Manager) deliverDiscovery(datagram DiscoveryDatagram) {
	manager.mu.Lock()
	receiver := manager.discoveryReceiver
	if manager.closed {
		receiver = nil
	}
	manager.mu.Unlock()
	if receiver != nil {
		receiver(datagram)
	}
}

// ForwardDiscovery consumes a matching discovery datagram even if its network
// is offline or takes no discovery. One from this device's address in a
// network goes to that network; one from the caller's TUN (tunSource) to
// every network it matches, from this device's address there.
func (manager *Manager) ForwardDiscovery(datagram DiscoveryDatagram, multicast, tunSource bool) bool {
	type target struct {
		network *network
		source  netip.Addr
	}
	var targets []target
	matched := false
	manager.mu.Lock()
	filter := manager.discoveryFilter
	for _, current := range manager.networks {
		current.mu.Lock()
		if !current.cfg.Enabled || !current.discoveryTargetLocked(datagram.Destination, multicast) {
			current.mu.Unlock()
			continue
		}
		matched = true
		if !validDiscovery(datagram) {
			current.mu.Unlock()
			break
		}
		ipv4, ipv6 := current.ownAddressesLocked()
		current.mu.Unlock()
		address := ipv6
		if datagram.Source.Addr().Is4() {
			address = ipv4
		}
		if address.IsValid() && datagram.Source.Addr() == address {
			targets = []target{{current, address}}
			break
		}
		if tunSource && address.IsValid() {
			targets = append(targets, target{current, address})
		}
	}
	manager.mu.Unlock()
	for _, to := range targets {
		copied := DiscoveryDatagram{Source: netip.AddrPortFrom(to.source, datagram.Source.Port()), Destination: datagram.Destination, Payload: bytes.Clone(datagram.Payload)}
		to.network.sendDiscovery(copied, filter)
	}
	return matched
}

// ownAddressesLocked are this device's addresses in the network.
func (current *network) ownAddressesLocked() (ipv4, ipv6 netip.Addr) {
	return current.id.AllocateIPv4(current.snapshotLocked())[current.device], current.id.DeviceIPv6(current.device)
}

// discoveryBlockedPorts: NetBIOS names and datagrams, and LLMNR. A member
// answering for a name nobody has makes a Windows host connect to it and
// offer the user's credentials; subnet broadcasts would carry the first two.
var discoveryBlockedPorts = [...]uint16{137, 138, 5355}

func validDiscovery(datagram DiscoveryDatagram) bool {
	src, dst := datagram.Source, datagram.Destination
	if slices.Contains(discoveryBlockedPorts[:], src.Port()) || slices.Contains(discoveryBlockedPorts[:], dst.Port()) {
		return false
	}
	return src.IsValid() && dst.IsValid() && src.Port() != 0 && dst.Port() != 0 &&
		src.Addr().Zone() == "" && dst.Addr().Zone() == "" && !src.Addr().Is4In6() && !dst.Addr().Is4In6() &&
		src.Addr().Is4() == dst.Addr().Is4() && len(datagram.Payload) <= MaxDiscoveryPayload
}

func discoveryAAD(room RoomID, tag Tag) []byte {
	return append(append([]byte(domain+"discovery/"), room[:]...), tag[:]...)
}

func (manager *Manager) startDiscovery(ctx context.Context, room *relay) *discoveryPlane {
	plane := &discoveryPlane{ctx: ctx, stream: room.packets.stream, aead: memberCipher(room.wireID),
		send: make(chan discoverySend, discoverySendBurst), recv: make(chan Frame, discoveryDepth)}
	go plane.sendLoop(room.current, room.wireID.RoomID)
	go plane.receiveLoop(manager, room)
	return plane
}

func (plane *discoveryPlane) offer(frame Frame) {
	if frame.Sender == (Tag{}) || frame.Sender == plane.stream.Tag() ||
		len(frame.Body) < 1+discoveryHeader+ed25519.SignatureSize+plane.aead.Overhead() ||
		len(frame.Body) > 1+discoveryHeader+MaxDiscoveryPayload+ed25519.SignatureSize+plane.aead.Overhead() {
		return
	}
	select {
	case plane.recv <- frame:
	default:
	}
}

func (plane *discoveryPlane) sendLoop(current *network, roomID RoomID) {
	aad := discoveryAAD(roomID, plane.stream.Tag())
	public := current.key.Public().(ed25519.PublicKey)
	var sequence uint64
	for plane.ctx.Err() == nil {
		select {
		case <-plane.ctx.Done():
			return
		case next := <-plane.send:
			datagram := next.datagram
			sequence++
			body := append(make([]byte, 0, discoveryHeader+len(datagram.Payload)+ed25519.SignatureSize), public...)
			body = binary.BigEndian.AppendUint64(body, sequence)
			src, dst := datagram.Source.Addr().As16(), datagram.Destination.Addr().As16()
			body = append(body, src[:]...)
			body = append(body, dst[:]...)
			body = binary.BigEndian.AppendUint16(body, datagram.Source.Port())
			body = binary.BigEndian.AppendUint16(body, datagram.Destination.Port())
			body = append(body, datagram.Payload...)
			body = append(body, ed25519.Sign(current.key, append(bytes.Clone(aad), body...))...)
			for _, to := range next.to {
				current.mu.Lock()
				on := current.discoveryOnLocked()
				current.mu.Unlock()
				if !on || time.Since(next.at) > discoveryStale { // switched off, left or a slow room while it waited
					break
				}
				ctx, stop := context.WithTimeout(plane.ctx, 150*time.Millisecond)
				_ = plane.stream.Send(ctx, to, plane.aead.Seal([]byte{discoveryFrame}, nil, body, aad))
				stop()
			}
		}
	}
}

func (plane *discoveryPlane) receiveLoop(manager *Manager, room *relay) {
	current := room.current
	type replayState struct {
		tag      Tag
		sequence uint64
	}
	seen := make(map[DeviceID]replayState)
	for plane.ctx.Err() == nil {
		select {
		case <-plane.ctx.Done():
			return
		case frame := <-plane.recv:
			aad := discoveryAAD(room.wireID.RoomID, frame.Sender)
			body, err := plane.aead.Open(nil, nil, frame.Body[1:], aad)
			if err != nil {
				continue
			}
			body, signature := body[:len(body)-ed25519.SignatureSize], body[len(body)-ed25519.SignatureSize:]
			public := ed25519.PublicKey(body[:32])
			device := hex.EncodeToString(public)
			sequence := binary.BigEndian.Uint64(body[32:40])
			if sequence == 0 || (seen[device].tag == frame.Sender && sequence <= seen[device].sequence) || device == current.device {
				continue
			}
			datagram := DiscoveryDatagram{
				Source:      netip.AddrPortFrom(netip.AddrFrom16([16]byte(body[40:56])).Unmap(), binary.BigEndian.Uint16(body[72:74])),
				Destination: netip.AddrPortFrom(netip.AddrFrom16([16]byte(body[56:72])).Unmap(), binary.BigEndian.Uint16(body[74:76])),
				Payload:     body[discoveryHeader:],
			}
			if !validDiscovery(datagram) || !room.validPeer(device, frame.Sender) ||
				!ed25519.Verify(public, append(aad, body...), signature) {
				continue
			}
			seen[device] = replayState{frame.Sender, sequence}
			current.takeDiscovery(device, datagram, func() bool { return plane.ctx.Err() == nil && room.validPeerLocked(device, frame.Sender) })
		}
	}
}
