package node

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	hyclient "github.com/apernet/hysteria/core/v2/client"
)

// Address slots: a peer configured with several addresses is reached over
// one connection per address. Quality and aggregate sessions pin each of
// their carriers to one address — its slot, the address's index in the
// peer's configuration — so a carrier keeps its identity: it never moves
// to another connection, and while its address has no live connection it
// fails instead. (An index into the healthy connections would silently
// change meaning whenever one goes down or the primary connection moves to
// another address.)

// AddrBook tells the relay which address serves which connection; the app
// that dials the peers provides it.
type AddrBook interface {
	// PeerAddrs: the configured addresses of an outbound peer, in order.
	PeerAddrs(peer string) []string
	// PrimaryAddr: the address the peer's primary connection dials now.
	PrimaryAddr(peer string) string
}

type addrBookHolder struct{ b AddrBook }

// SetAddrBook installs the address book (before peers connect).
func (n *Node) SetAddrBook(b AddrBook) { n.addrBook.Store(&addrBookHolder{b}) }

func (n *Node) book() AddrBook {
	if h := n.addrBook.Load(); h != nil {
		return h.b
	}
	return nil
}

// PeerSlots: the carriers a pinned session spreads over the peer — one per
// configured address of an outbound peer (else one per connection), then
// one per address slot of an inbound one (inslots.go).
func (n *Node) PeerSlots(name string) int {
	slots, _ := n.PeerConns(name)
	return slots
}

// errInboundPeer: an inbound peer has no connections of ours to pick.
var errInboundPeer = fmt.Errorf("relay: inbound peer")

// slotClient: the connection serving the peer's address slot. A peer with
// one address (or no book) keeps the connection index semantics.
func (n *Node) slotClient(name string, slot int) (*peer, hyclient.Client, error) {
	var addrs []string
	primary := ""
	if b := n.book(); b != nil {
		addrs = b.PeerAddrs(name)
		primary = b.PrimaryAddr(name)
	}
	n.mu.RLock()
	defer n.mu.RUnlock()
	p, ok := n.peers[name]
	if op := n.outPeerLocked(name); op != nil {
		p, ok = op, true // a mutual dial: our own connections are the outbound entry's
	}
	if !ok {
		return nil, nil, fmt.Errorf("relay: peer %q not connected", name)
	}
	if n.isPeerBlocked(p) {
		return nil, nil, fmt.Errorf("relay: peer %q is blocked (incompatible or conflict)", name)
	}
	if p.client == nil {
		return p, nil, errInboundPeer
	}
	if len(addrs) <= 1 || slot < 0 {
		if slot < 0 {
			return p, p.pickClient(), nil
		}
		return p, p.pickClientIdx(slot), nil
	}
	a := addrs[slot%len(addrs)]
	if a == primary && !p.primaryDown.Load() {
		return p, p.client, nil
	}
	for i, ca := range p.connAddrs {
		if ca == a && i < len(p.extraConns) && p.extraConns[i] != nil &&
			(i >= len(p.connStatuses) || p.connStatuses[i] == "online") {
			return p, p.extraConns[i], nil
		}
	}
	return nil, nil, fmt.Errorf("relay: %s has no live connection to %s", name, a)
}

// openPinned opens addr on cl, not moving to another connection: no answer
// within relayOpenTimeout is a failure of this carrier.
func (n *Node) openPinned(ctx context.Context, name string, cl hyclient.Client, addr string) (net.Conn, error) {
	ch := make(chan tcpResult, 1)
	go func() {
		c, err := cl.TCP(addr)
		ch <- tcpResult{c, err}
	}()
	drop := func() {
		go func() {
			if r := <-ch; r.conn != nil {
				r.conn.Close()
			}
		}()
	}
	select {
	case r := <-ch:
		return r.conn, r.err
	case <-time.After(relayOpenTimeout):
		drop()
		return nil, fmt.Errorf("relay: no answer from %s within %s", name, relayOpenTimeout)
	case <-ctx.Done():
		drop()
		return nil, ctx.Err()
	}
}

// DialTCPSlot opens addr on the peer's connection of address slot (see
// above); slot -1 = any connection.
func (n *Node) DialTCPSlot(ctx context.Context, name, addr string, slot int) (net.Conn, error) {
	if in := n.inSlotOf(name, slot); in >= 0 {
		c, err := n.dialInSlot(ctx, name, in, addr)
		if err != nil {
			return nil, err
		}
		return n.wrapConn(name, c), nil
	}
	_, cl, err := n.slotClient(name, slot)
	if err == errInboundPeer {
		return n.DialTCP(ctx, name, addr)
	}
	if err != nil {
		return nil, err
	}
	c, err := n.openPinned(ctx, name, cl, addr)
	if err != nil {
		return nil, err
	}
	return n.wrapConn(name, c), nil
}

// DialViaSlot is DialVia with the first hop pinned to an address slot;
// later hops may carry a ConnHint, an address slot of the node dialing them.
func (n *Node) DialViaSlot(ctx context.Context, path []string, addr string, slot int) (net.Conn, error) {
	if len(path) == 0 {
		return nil, fmt.Errorf("relay: empty path")
	}
	if len(path) == 1 {
		return n.DialTCPSlot(ctx, path[0], addr, slot)
	}
	if in := n.inSlotOf(path[0], slot); in >= 0 {
		c, err := n.dialInSlot(ctx, path[0], in, viaAddrOf(path, addr))
		if err != nil {
			return nil, err
		}
		return n.wrapConnPath(path[0], StripConnHints(strings.Join(path, "/")), c), nil
	}
	_, cl, err := n.slotClient(path[0], slot)
	if err == errInboundPeer {
		return n.DialVia(ctx, path, addr)
	}
	if err != nil {
		return nil, err
	}
	viaAddr := streamViaPrefix + strings.Join(path[1:], "/") + "_" + addr + ":0"
	c, err := n.openPinned(ctx, path[0], cl, viaAddr)
	if err != nil {
		return nil, err
	}
	return n.wrapConnPath(path[0], StripConnHints(strings.Join(path, "/")), c), nil
}
