package node

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"

	"github.com/FrankoonG/hy2scale/core/proto"
)

// ErrNoPacketExit: the peer does not take packet sessions through the named
// interface (too old, or the interface is not offered for them).
var ErrNoPacketExit = errors.New("relay: no packet exit")

// DialPacket opens a packet session through peer's interface exit (one of
// its built-in child interfaces it offers; proto.AttrPacketExit): a Write
// sends one IP packet (IPv4 or IPv6), which leaves through that interface
// with the peer's user-space NAT; a Read returns the next IP packet for
// this side. The peer must be reached by node access by user. A peer that
// does not list exit fails with ErrNoPacketExit. PacketExits tells which
// families the interface carries now.
func (n *Node) DialPacket(ctx context.Context, peer, exit string) (net.Conn, error) {
	a, err := n.AttrsOf(peer)
	if err != nil {
		if a = n.PeerAttrs(peer); a == nil {
			return nil, fmt.Errorf("relay: %s attributes: %w", peer, err)
		}
	}
	exits, ok := proto.PacketExitsOf(a)
	if !ok {
		return nil, fmt.Errorf("%w: %s does not take packet sessions (needs an update)", ErrNoPacketExit, peer)
	}
	if !slices.ContainsFunc(exits, func(e proto.PacketExit) bool { return e.Name == exit }) {
		return nil, fmt.Errorf("%w: %s does not offer %s for packet sessions", ErrNoPacketExit, peer, exit)
	}
	c, err := n.DialUDP(ctx, peer, proto.WithEgress(proto.WithPacket(proto.PacketTarget, true), exit))
	if err != nil {
		return nil, err
	}
	// A one-byte non-packet opens the session at the exit now (hysteria
	// carries no empty datagram): it takes over the connection entries of
	// the instance's previous session there. Without it, a device that
	// reconnects with nothing to send (every segment it got acknowledged)
	// leaves the exit sending into the session it closed, and neither side
	// sends again. Exits ignore it (older ones count it as dropped).
	c.Write([]byte{0})
	return c, nil
}

// PacketExits: the interfaces peer offers for packet sessions, with the
// families each carries now (ok=false: it does not take packet sessions).
func (n *Node) PacketExits(peer string) ([]proto.PacketExit, bool, error) {
	a, err := n.AttrsOf(peer)
	if err != nil {
		if a = n.PeerAttrs(peer); a == nil {
			return nil, false, err
		}
	}
	exits, ok := proto.PacketExitsOf(a)
	return exits, ok, nil
}
