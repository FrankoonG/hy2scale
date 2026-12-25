package node

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"

	hyclient "github.com/apernet/hysteria/core/v2/client"

	"github.com/FrankoonG/hy2scale/core/proto"
)

// Inbound connection slots (1.4.7). A peer that dials this node keeps, on
// every one of its connections here (each of its addresses for this node),
// a slot control stream naming the address slot it serves and how many it
// has. This node then reaches that peer over a chosen connection — the dial
// request goes on the slot's stream and the peer answers on the same
// connection — so its several connections are separate routes here too,
// like an outbound peer's addresses (slots.go). A node's slots to a peer are
// its outbound address slots first, then the peer's inbound ones; both
// count as the peer's connections (PeerInfo.Conns) for other nodes.
//
// Both ends must take it: the dialing side opens slot streams only to a node
// whose register metadata says so (peerMeta.Is); an older node keeps one
// control stream per peer and counts only its outbound connections.

// inSlots: the slot control streams of inbound peers.
type inSlots struct {
	mu    sync.Mutex
	ctrl  map[string]map[int]net.Conn // peer → slot → control stream
	total map[string]int              // peer → its address slots here
	wmu   map[net.Conn]*sync.Mutex    // one request at a time per stream
}

func (s *inSlots) set(name string, slot, total int, c net.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctrl == nil {
		s.ctrl, s.total, s.wmu = map[string]map[int]net.Conn{}, map[string]int{}, map[net.Conn]*sync.Mutex{}
	}
	if s.ctrl[name] == nil {
		s.ctrl[name] = map[int]net.Conn{}
	}
	s.ctrl[name][slot] = c
	s.total[name] = total
	s.wmu[c] = &sync.Mutex{}
}

func (s *inSlots) del(name string, slot int, c net.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.wmu, c)
	if m := s.ctrl[name]; m != nil && m[slot] == c {
		delete(m, slot)
		if len(m) == 0 {
			delete(s.ctrl, name)
			delete(s.total, name)
		}
	}
}

// get: the control stream of the peer's slot (nil: none live).
func (s *inSlots) get(name string, slot int) (net.Conn, *sync.Mutex) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.ctrl[name][slot]
	if c == nil {
		return nil, nil
	}
	return c, s.wmu[c]
}

// count: the peer's inbound slots here (0: none known) and how many have a
// live connection.
func (s *inSlots) count(name string) (total, live int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.total[name], len(s.ctrl[name])
}

// serveInSlot: a peer's slot control stream (HandleStream).
func (n *Node) serveInSlot(ctx context.Context, stream net.Conn) {
	name, err := readString(stream)
	if err != nil {
		stream.Close()
		return
	}
	var b [2]byte
	if _, err := io.ReadFull(stream, b[:]); err != nil || b[1] == 0 || b[0] >= b[1] {
		stream.Close()
		return
	}
	slot, total := int(b[0]), int(b[1])
	n.inSlots.set(name, slot, total, stream)
	dead := make(chan struct{})
	go func() {
		var x [64]byte
		for {
			if _, err := stream.Read(x[:]); err != nil {
				close(dead)
				return
			}
		}
	}()
	select {
	case <-dead:
	case <-ctx.Done():
	}
	stream.Close()
	n.inSlots.del(name, slot, stream)
}

// openInSlots: on a connection to peer name (whose register metadata takes
// slot streams), the slot control stream for its address addr, served until
// the connection or ctx ends. Once per connection.
func (n *Node) openInSlots(ctx context.Context, name string, client hyclient.Client, addr string) {
	slot, total := 0, 1
	if b := n.book(); b != nil {
		if a := b.PeerAddrs(name); len(a) > 1 {
			slot, total = -1, len(a)
			for i, x := range a {
				if x == addr {
					slot = i
				}
			}
		}
	}
	if slot < 0 || total > 255 {
		return
	}
	n.slotCtrlMu.Lock()
	if n.slotCtrls == nil {
		n.slotCtrls = map[hyclient.Client]bool{}
	}
	if n.slotCtrls[client] {
		n.slotCtrlMu.Unlock()
		return
	}
	n.slotCtrls[client] = true
	n.slotCtrlMu.Unlock()
	go func() {
		defer func() {
			n.slotCtrlMu.Lock()
			delete(n.slotCtrls, client)
			n.slotCtrlMu.Unlock()
		}()
		s, err := client.TCP(proto.StreamCtrlSlot)
		if err != nil {
			return
		}
		defer s.Close()
		if writeString(s, n.name) != nil {
			return
		}
		if _, err := s.Write([]byte{byte(slot), byte(total)}); err != nil {
			return
		}
		stop := context.AfterFunc(ctx, func() { s.Close() })
		defer stop()
		for {
			id, target, err := readRequest(s)
			if err != nil {
				return
			}
			go n.dialAndStream(ctx, name, client, id, target)
		}
	}()
}

// outSlots: this node's outbound address slots to name (0: not an
// outbound peer here).
func (n *Node) outSlots(name string) int {
	if b := n.book(); b != nil {
		if a := b.PeerAddrs(name); len(a) > 0 {
			return len(a)
		}
	}
	if p := n.outPeer(name); p != nil {
		return p.ConnCount()
	}
	return 0
}

// outPeer: the outbound entry of name (the primary or, after a mutual
// dial, the alternate one); nil: none.
func (n *Node) outPeer(name string) *peer {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.outPeerLocked(name)
}

func (n *Node) outPeerLocked(name string) *peer {
	if p := n.peers[name]; p != nil && p.client != nil {
		return p
	}
	if p := n.peersAlt[name]; p != nil && p.client != nil {
		return p
	}
	return nil
}

// PeerConns: the connections between this node and peer name, both ways —
// slots (its outbound address slots and its inbound slots, what a pinned
// session spreads over) and how many of them are up now.
func (n *Node) PeerConns(name string) (slots, up int) {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.peerConnsLocked(name)
}

// peerConnsLocked: PeerConns with n.mu held.
func (n *Node) peerConnsLocked(name string) (slots, up int) {
	out := 0
	if b := n.book(); b != nil {
		out = len(b.PeerAddrs(name))
	}
	op := n.outPeerLocked(name)
	if out == 0 && op != nil {
		out = op.ConnCount()
	}
	inTotal, inLive := n.inSlots.count(name)
	up = inLive
	if op != nil {
		up += op.liveConns()
	}
	return out + inTotal, up
}

// liveConns: the peer's outbound connections that answer now.
func (p *peer) liveConns() int {
	if p.client == nil {
		return 0
	}
	n := 0
	if !p.primaryDown.Load() {
		n++
	}
	for i, c := range p.extraConns {
		if c != nil && (i >= len(p.connStatuses) || p.connStatuses[i] == "online") {
			n++
		}
	}
	return n
}

// dialInSlot opens addr (a target or a via address) on the inbound peer's
// connection of slot: the request goes on that slot's control stream.
func (n *Node) dialInSlot(ctx context.Context, name string, slot int, addr string) (net.Conn, error) {
	ctrl, wmu := n.inSlots.get(name, slot)
	if ctrl == nil {
		return nil, fmt.Errorf("relay: %s has no live inbound connection of slot %d", name, slot)
	}
	n.mu.RLock()
	p := n.peers[name] // its waiters (tryDeliver looks there)
	n.mu.RUnlock()
	if p == nil {
		return nil, fmt.Errorf("relay: peer %q not connected", name)
	}
	if n.isPeerBlocked(p) {
		return nil, fmt.Errorf("relay: peer %q is blocked (incompatible or conflict)", name)
	}
	id := fmt.Sprintf("%d", n.seq.Add(1))
	ch := make(chan net.Conn, 1)
	p.writeMu.Lock()
	p.waiting[id] = ch
	p.writeMu.Unlock()
	wmu.Lock()
	err := writeRequest(ctrl, id, addr)
	wmu.Unlock()
	if err != nil {
		p.writeMu.Lock()
		delete(p.waiting, id)
		p.writeMu.Unlock()
		return nil, err
	}
	return n.awaitDial(ctx, p, id, ch, fmt.Sprintf("dial %s slot %d", name, slot))
}

// inSlotOf: slot (an index over this node's slots to name) as an inbound
// slot (-1: an outbound one, or no slot).
func (n *Node) inSlotOf(name string, slot int) int {
	if slot < 0 {
		return -1
	}
	out := n.outSlots(name)
	if slot < out {
		return -1
	}
	if total, _ := n.inSlots.count(name); slot-out < total {
		return slot - out
	}
	return -1
}

// viaAddrOf: the via address of path[1:] to addr.
func viaAddrOf(path []string, addr string) string {
	return streamViaPrefix + strings.Join(path[1:], "/") + "_" + addr + ":0"
}
