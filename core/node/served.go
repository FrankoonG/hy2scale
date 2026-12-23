package node

import (
	"net"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/FrankoonG/hy2scale/core/proto"
)

// Traffic a node serves for its peers: the streams and UDP flows they open
// here to use it as an exit or to pass through it. The streams this node
// opens itself are counted where they are dialled (countedConn); without
// these, an exit or a relay looked idle while it filled its uplink.

// servedBytes: per peer, by name, so a reconnect does not reset them.
type servedBytes struct {
	mu   sync.RWMutex
	peer map[string]*pathCounters
}

func (s *servedBytes) of(peer string) *pathCounters {
	s.mu.RLock()
	c := s.peer[peer]
	s.mu.RUnlock()
	if c != nil {
		return c
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if c = s.peer[peer]; c == nil {
		if s.peer == nil {
			s.peer = make(map[string]*pathCounters)
		}
		c = &pathCounters{}
		s.peer[peer] = c
	}
	return c
}

func (s *servedBytes) each(f func(peer string, tx, rx uint64)) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for name, c := range s.peer {
		f(name, c.tx.Load(), c.rx.Load())
	}
}

// ServesTraffic: a peer's stream to addr carries traffic this node serves:
// a target dialled here, a relayed stream or one of the relay streams with
// a payload. Control streams don't; a data stream answers a dial of this
// node, which counts it.
func ServesTraffic(addr string) bool {
	switch addr {
	case StreamAPI, proto.StreamSpeed, proto.StreamRoom:
		return true
	}
	return !IsRelayStream(addr) || IsMsessAddr(addr) || strings.HasPrefix(addr, proto.ViaPrefix)
}

// CountServed counts c as traffic served for peer ("" = unknown: only in
// the node's totals). fromPeer: reading c gives what the peer sent;
// otherwise reading it gives what goes to the peer.
func (n *Node) CountServed(peer string, c net.Conn, fromPeer bool) net.Conn {
	if c == nil {
		return nil
	}
	s := &servedConn{Conn: c}
	in, out := []*atomic.Uint64{&n.rxBytes}, []*atomic.Uint64{&n.txBytes}
	if peer != "" {
		p := n.served.of(peer)
		in, out = append(in, &p.rx), append(out, &p.tx)
	}
	s.read, s.written = out, in
	if fromPeer {
		s.read, s.written = in, out
	}
	return s
}

type servedConn struct {
	net.Conn
	read, written []*atomic.Uint64
}

func (c *servedConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		for _, t := range c.read {
			t.Add(uint64(n))
		}
	}
	return n, err
}

func (c *servedConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if n > 0 {
		for _, t := range c.written {
			t.Add(uint64(n))
		}
	}
	return n, err
}

// Unwrap: the stream (audit source lookup).
func (c *servedConn) Unwrap() net.Conn { return c.Conn }

// NoHalfClose passes the wrapped connection's half-close capability on.
func (c *servedConn) NoHalfClose() bool {
	nh, ok := c.Conn.(interface{ NoHalfClose() bool })
	return ok && nh.NoHalfClose()
}

// since: the increase from prev to cur; a peer's counters start again with
// its connection.
func since(cur, prev uint64) uint64 {
	if cur < prev {
		return cur
	}
	return cur - prev
}
