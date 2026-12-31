package netstack

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

type discoveryHandler interface {
	HandleDiscovery(src, dst netip.AddrPort, payload []byte) bool
}

// ParseDiscovery extracts an unfragmented UDP datagram without copying its payload.
func ParseDiscovery(packet []byte) (src, dst netip.AddrPort, payload []byte, ok bool) {
	if len(packet) < 20 {
		return
	}
	var source, destination netip.Addr
	var offset, length int
	switch packet[0] >> 4 {
	case 4:
		offset = int(packet[0]&15) * 4
		length = int(binary.BigEndian.Uint16(packet[2:4]))
		if offset < 20 || packet[9] != 17 || binary.BigEndian.Uint16(packet[6:8])&0x3fff != 0 {
			return
		}
		source = netip.AddrFrom4([4]byte(packet[12:16]))
		destination = netip.AddrFrom4([4]byte(packet[16:20]))
	case 6:
		if len(packet) < 40 || packet[6] != 17 {
			return
		}
		offset = 40
		length = offset + int(binary.BigEndian.Uint16(packet[4:6]))
		source = netip.AddrFrom16([16]byte(packet[8:24]))
		destination = netip.AddrFrom16([16]byte(packet[24:40]))
		if source.Is4In6() || destination.Is4In6() {
			return
		}
	default:
		return
	}
	if length > len(packet) || length < offset+8 {
		return
	}
	udp := packet[offset:length]
	if int(binary.BigEndian.Uint16(udp[4:6])) != len(udp) {
		return
	}
	sourcePort, destinationPort := binary.BigEndian.Uint16(udp[:2]), binary.BigEndian.Uint16(udp[2:4])
	if sourcePort == 0 || destinationPort == 0 {
		return
	}
	return netip.AddrPortFrom(source, sourcePort), netip.AddrPortFrom(destination, destinationPort), udp[8:], true
}

// InjectDiscovery writes an inbound IP packet to the OS, not to the stack reader.
func (ns *Stack) InjectDiscovery(src, dst netip.AddrPort, payload []byte) error {
	if !src.IsValid() || !dst.IsValid() || src.Port() == 0 || dst.Port() == 0 ||
		src.Addr().Is4() != dst.Addr().Is4() || src.Addr().Is4In6() || dst.Addr().Is4In6() ||
		src.Addr().Zone() != "" || dst.Addr().Zone() != "" {
		return errors.New("invalid discovery endpoints")
	}
	ipLength := 40
	if src.Addr().Is4() {
		ipLength = 20
	}
	if len(payload) > 65535-ipLength-8 || ipLength+8+len(payload) > ns.dev.MTU() {
		return errors.New("discovery packet exceeds TUN MTU")
	}
	packet := make([]byte, ipLength+8+len(payload))
	hopLimit := byte(1)
	if dst.Port() == 5353 && dst.Addr().IsMulticast() {
		hopLimit = 255
	}
	var pseudoHeader []byte
	if ipLength == 20 {
		packet[0], packet[8], packet[9] = 0x45, hopLimit, 17
		binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
		binary.BigEndian.PutUint16(packet[6:8], 0x4000)
		source, destination := src.Addr().As4(), dst.Addr().As4()
		copy(packet[12:16], source[:])
		copy(packet[16:20], destination[:])
		binary.BigEndian.PutUint16(packet[10:12], ^checksum(packet[:20], 0))
		pseudoHeader = packet[12:20]
	} else {
		packet[0], packet[6], packet[7] = 0x60, 17, hopLimit
		binary.BigEndian.PutUint16(packet[4:6], uint16(len(packet)-40))
		source, destination := src.Addr().As16(), dst.Addr().As16()
		copy(packet[8:24], source[:])
		copy(packet[24:40], destination[:])
		pseudoHeader = packet[8:40]
	}
	udp := packet[ipLength:]
	binary.BigEndian.PutUint16(udp[:2], src.Port())
	binary.BigEndian.PutUint16(udp[2:4], dst.Port())
	binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp)))
	copy(udp[8:], payload)
	value := ^checksum(udp, uint32(checksum(pseudoHeader, uint32(len(udp))+17)))
	if value == 0 {
		value = 0xffff
	}
	binary.BigEndian.PutUint16(udp[6:8], value)
	ns.wmu.Lock()
	defer ns.wmu.Unlock()
	return ns.dev.Write(packet)
}
