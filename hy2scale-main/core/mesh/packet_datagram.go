package mesh

import (
	"context"
	"net/netip"
	"slices"
	"strconv"

	quic "github.com/apernet/quic-go"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

func rawIPProtocol(protocol uint8) bool {
	switch protocol {
	case 0, 1, 6, 17, 41, 43, 44, 58, 59, 60, 135, 139, 140, 253, 254:
		return false
	default:
		return true
	}
}

func (link *PacketLink) datagramsEnabled() bool {
	link.mu.Lock()
	defer link.mu.Unlock()
	return link.datagrams
}

func (link *PacketLink) sendDatagram(source, target netip.Addr, protocol uint8, packet []byte) error {
	if !rawIPProtocol(protocol) || !link.datagramsEnabled() {
		return errPacket
	}
	current := link.network
	current.mu.Lock()
	addresses := current.id.AllocateIPv4(current.snapshotLocked())
	var peer DeviceID
	var plane *relay
	var live presence
	if current.routesLocked(target) && current.memberLocked(current.device) && current.ownsLocked(current.device, source, addresses) {
		for device := range current.roles {
			if device != current.device && current.ownsLocked(device, target, addresses) {
				peer = device
				plane, live = current.peerLocked(device, "")
				break
			}
		}
	}
	current.mu.Unlock()
	if plane == nil || !link.reserve() {
		return ErrUnreachable
	}
	pkt := slices.Clone(packet)
	go func() {
		defer link.release()
		ctx, cancel := context.WithTimeout(link.ctx, flowSetupTimeout)
		defer cancel()
		conn, err := plane.connect(ctx, peer, live.tag)
		if err == nil {
			_ = conn.SendDatagram(pkt)
		}
	}()
	return nil
}

func (plane *relay) receiveDatagrams(conn *quic.Conn, device DeviceID, tag Tag) {
	for {
		packet, err := conn.ReceiveDatagram(conn.Context())
		if err != nil {
			return
		}
		source, target, family, protocol := packetEndpoints(packet)
		if family == 0 || !rawIPProtocol(protocol) || (family == header.IPv4ProtocolNumber && !header.IPv4(packet).IsChecksumValid()) {
			continue
		}
		current := plane.current
		current.mu.Lock()
		link := current.packetLink
		addresses := current.id.AllocateIPv4(current.snapshotLocked())
		allowed := link != nil && plane.validPeerLocked(device, tag) && current.routesLocked(target) &&
			current.memberLocked(current.device) && current.ownsLocked(device, source, addresses) && current.ownsLocked(current.device, target, addresses)
		var flow Flow
		if allowed {
			flow = Flow{current.id.RoomID, current.packetMemberLocked(device, addresses), source, netip.AddrPortFrom(target, 0), "ip:" + strconv.Itoa(int(protocol))}
		}
		current.mu.Unlock()
		if allowed && link.datagramsEnabled() && link.admit(conn.Context(), flow, false) {
			link.emit(packet)
		}
	}
}
