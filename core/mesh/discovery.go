package mesh

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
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

type discoveryPlane struct {
	ctx    context.Context
	stream MemberStream
	aead   cipher.AEAD
	send   chan discoverySend
	recv   chan Frame
}

type discoverySend struct {
	datagram DiscoveryDatagram
	to       Tag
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

// ForwardDiscovery consumes a matching discovery datagram even if its room
// is offline. Only the caller's TUN source is eligible for source rewriting.
func (manager *Manager) ForwardDiscovery(datagram DiscoveryDatagram, multicast, tunSource bool) bool {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	var selected *network
	var source netip.Addr
	matched := false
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
		address := current.id.DeviceIPv6(current.device)
		if datagram.Source.Addr().Is4() {
			address = current.id.AllocateIPv4(current.snapshotLocked())[current.device]
		}
		current.mu.Unlock()
		if address.IsValid() && datagram.Source.Addr() == address {
			selected, source = current, address
			break
		}
		if tunSource && address.IsValid() && (selected == nil || bytes.Compare(current.id.RoomID[:], selected.id.RoomID[:]) < 0) {
			selected, source = current, address
		}
	}
	if selected != nil {
		selected.mu.Lock()
		datagram.Source = netip.AddrPortFrom(source, datagram.Source.Port())
		datagram.Payload = bytes.Clone(datagram.Payload)
		for device := range selected.records {
			// a public plane (a member met only over public services, reached
			// directly) carries no discovery
			if plane, live := selected.peerLocked(device, ""); plane != nil && plane.discovery != nil {
				select {
				case plane.discovery.send <- discoverySend{datagram, live.tag}:
				default:
				}
			}
		}
		selected.mu.Unlock()
	}
	return matched
}

func validDiscovery(datagram DiscoveryDatagram) bool {
	src, dst := datagram.Source, datagram.Destination
	return src.IsValid() && dst.IsValid() && src.Port() != 0 && dst.Port() != 0 &&
		src.Addr().Zone() == "" && dst.Addr().Zone() == "" && !src.Addr().Is4In6() && !dst.Addr().Is4In6() &&
		src.Addr().Is4() == dst.Addr().Is4() && len(datagram.Payload) <= MaxDiscoveryPayload
}

func discoveryAAD(room RoomID, tag Tag) []byte {
	return append(append([]byte(domain+"discovery/"), room[:]...), tag[:]...)
}

func (manager *Manager) startDiscovery(ctx context.Context, room *relay) *discoveryPlane {
	plane := &discoveryPlane{ctx: ctx, stream: room.packets.stream, aead: memberCipher(room.wireID),
		send: make(chan discoverySend, discoveryDepth), recv: make(chan Frame, discoveryDepth)}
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
			ctx, stop := context.WithTimeout(plane.ctx, 150*time.Millisecond)
			_ = plane.stream.Send(ctx, next.to, plane.aead.Seal([]byte{discoveryFrame}, nil, body, aad))
			stop()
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
			current.mu.Lock()
			var ipv4 map[DeviceID]netip.Addr
			if datagram.Source.Addr().Is4() {
				ipv4 = current.id.AllocateIPv4(current.snapshotLocked())
			}
			valid := current.discoveryTargetLocked(datagram.Destination, true) && room.validPeerLocked(device, frame.Sender) && current.ownsLocked(device, datagram.Source.Addr(), ipv4)
			current.mu.Unlock()
			if !valid || plane.ctx.Err() != nil {
				continue
			}
			seen[device] = replayState{frame.Sender, sequence}
			manager.deliverDiscovery(datagram)
		}
	}
}
