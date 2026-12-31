package node

import (
	"bufio"
	"errors"
	"io"
	"log"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/FrankoonG/hy2scale/core/proto"
	"github.com/FrankoonG/hy2scale/core/punch"
)

// A punch request this node relays (a via stream whose target is
// StreamPunch) is stamped on its way (core/punch RelayHop): as the node next
// to the requester, with the requester's address as this node sees it, for a
// target that is this node's next hop and publishes
// proto.AttrPunchObserved; further along, a stamp naming this node is
// cleared. This node publishes the attribute (NewNode).

// PunchFirstHop is implemented by the stream of a node-access user's punch
// request this node admitted (the user is the requester; its address is the
// stream's).
type PunchFirstHop interface{ PunchFirstHop() bool }

var errPunchRequest = errors.New("relay: punch request unreadable")

// PeerHasAttr reports whether a direct peer publishes the attribute key
// (fetched once now when none are recorded yet).
func (n *Node) PeerHasAttr(peer, key string) bool {
	a := n.PeerAttrs(peer)
	if a == nil {
		if f, err := n.AttrsOf(peer); err == nil && f != nil {
			n.SetPeerAttrs(peer, f)
			a = f
		}
	}
	_, ok := a[key]
	return ok
}

// stampPunchVia reads the request of a punch stream relayed toward chain,
// stamps it and returns the stream with the request in front (nil: the
// stream is closed).
func (n *Node) stampPunchVia(stream net.Conn, chain string) net.Conn {
	hops := strings.Split(chain, "/")
	next, _ := SplitConnHint(hops[0])
	h := punch.RelayHop{Self: n.Name(), Deliver: len(hops) == 1}
	if c, ok := stream.(PunchFirstHop); ok && c.PunchFirstHop() {
		h.User = true
	} else {
		h.Prev = n.StreamPeer(stream)
	}
	if ra := stream.RemoteAddr(); ra != nil {
		if ap, err := netip.ParseAddrPort(ra.String()); err == nil {
			h.Src = ap.Addr()
		}
	}
	stream.SetReadDeadline(time.Now().Add(30 * time.Second))
	r := bufio.NewReader(io.LimitReader(stream, 64<<10))
	line, err := r.ReadBytes('\n')
	if err != nil {
		stream.Close()
		return nil
	}
	stream.SetReadDeadline(time.Time{})
	rest, _ := r.Peek(r.Buffered())
	h.Takes = h.Deliver && n.PeerHasAttr(next, proto.AttrPunchObserved)
	var m punch.Msg
	extra, err := punch.DecodeKnown(line, &m)
	if err != nil && h.Takes {
		// it might take a stamp the requester wrote
		stream.Close()
		return nil
	}
	// what this node cannot read goes on as it is (an older target reads no
	// stamp). Fields of a later version pass beside the stamps, except to a
	// target that takes them: it gets what this node read
	if err == nil {
		if changed := h.Stamp(&m); changed || h.Takes && extra != nil {
			if h.Takes {
				extra = nil
			}
			out, _ := punch.EncodeWith(m, extra)
			line = append(out, '\n')
		}
		if m.Op == "punch" && m.Birthday {
			log.Printf("[punch] relaying %q's request to %s (from %q %v, first-hop user=%v, takes=%v): observed %q by %q",
				m.From, chain, h.Prev, h.Src, h.User, h.Takes, m.Observed, m.ObservedBy)
		}
	}
	return &prefixedConn{Conn: stream, head: append(line, rest...)}
}
