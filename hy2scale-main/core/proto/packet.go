package proto

import (
	"encoding/json"
	"strings"
)

// Packet sessions: a node reaching this one by node access by user may open
// a datagram flow that carries whole IP packets (IPv4 and IPv6), one per
// datagram, and leaves through one of this node's built-in child interfaces
// (EgressTag) with user-space NAT. The flow's target is PacketTarget tagged with
// PacketTag, then the interface (WithEgress), then restrictions.
//
// Only a node that publishes AttrPacketExit understands the tag; it lists the
// interfaces that take packet sessions and the address families each can
// carry now. A sender opens one only for an exit that lists the interface,
// and fails otherwise; packets of a family the interface cannot carry are
// dropped there.

// PacketTag ends a target that is a packet session.
const PacketTag = "#p=1"

// PacketTarget is the address a packet session names (its packets carry
// their own destinations).
const PacketTarget = "0.0.0.0:0"

// AttrPacketExit: the interfaces of a node that take packet sessions
// ([]PacketExit; present, possibly empty, on every node that understands
// PacketTag).
const AttrPacketExit = "packet_exit"

// PacketExit is one interface that takes packet sessions: the families it
// has an address of now.
type PacketExit struct {
	Name string `json:"name"`
	IPv4 bool   `json:"ipv4"`
	IPv6 bool   `json:"ipv6"`
}

// WithPacket tags addr as a packet session (packet false leaves addr as is).
func WithPacket(addr string, packet bool) string {
	if !packet {
		return addr
	}
	return addr + PacketTag
}

// ParsePacket strips the packet tag from a target (one without restriction
// or exit interface tags: ParseRestrict and ParseEgress first).
func ParsePacket(addr string) (string, bool) {
	if base, ok := strings.CutSuffix(addr, PacketTag); ok {
		return base, true
	}
	return addr, false
}

// PacketExitsOf: the interfaces a node's attributes list for packet
// sessions; ok=false when it does not understand PacketTag.
func PacketExitsOf(a Attrs) ([]PacketExit, bool) {
	raw, ok := a[AttrPacketExit]
	if !ok {
		return nil, false
	}
	var out []PacketExit
	if json.Unmarshal(raw, &out) != nil {
		return nil, false
	}
	return out, true
}
