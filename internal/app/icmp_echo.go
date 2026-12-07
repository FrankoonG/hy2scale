package app

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/FrankoonG/hy2scale/core/audit"
	"github.com/FrankoonG/hy2scale/core/proto"
)

// ICMP echo for the L3 VPNs (IKEv2, L2TP, OpenVPN, WireGuard). A client's
// ping is taken out of the packets it sends, before the netstack, and goes
// where its flows go: the routing rules decide (matched as proto "icmp"),
// and the node that finally sends it — this one through an interface, or
// an exit through the relay — sends a real echo request and returns the
// reply. The client so sees the real round trip; a ping that gets no answer
// (target down, a denying rule, an exit too old to send pings) gets none.
//
// Each (client, target, echo ID) is one datagram flow (proto.EchoFrom) to
// "target:0"; each datagram is one echo's sequence number and data. Pings to
// the stack's own addresses (the gateway) are left to the stack.

const (
	echoIdle     = 30 * time.Second // a flow without pings or replies ends
	echoDial     = 15 * time.Second
	echoRate     = 20 // pings per second per client, after a burst of echoBurst
	echoBurst    = 40
	echoPerQueue = 16   // pings waiting while a flow dials
	echoPerFlows = 32   // flows per client
	echoMaxFlows = 1024 // flows per stack
	echoMaxData  = 1472 // the data of one ping
	echoTTL      = 64   // of a reply
)

// echoClient: where one client's pings go, and how they are recorded.
type echoClient struct {
	sel   exitSel
	src   flowSrc
	ident string // the identity flows are recorded under
	user  string // the account whose restrictions apply ("" = none)
	peer  string // where the client connects from
}

type echoKey struct {
	src, dst netip.Addr
	id       uint16
}

type echoReq struct {
	seq  uint16
	data []byte
}

type echoFlow struct {
	q    chan echoReq
	last atomic.Int64 // unix nanoseconds of the last ping or reply
}

func (f *echoFlow) touch() { f.last.Store(time.Now().UnixNano()) }

// echoBucket: a client's ping budget (token bucket).
type echoBucket struct {
	tokens float64
	at     time.Time
	flows  int
}

// echoer answers the pings of one VPN stack.
type echoer struct {
	a     *App
	ctx   context.Context
	kind  string                            // inbound of the audit records
	out   func(pkt []byte)                  // a packet towards the clients
	who   func(src netip.Addr) (echoClient, bool) // ok=false: no authenticated client
	local func(dst netip.Addr) bool         // an address the stack answers itself

	mu      sync.Mutex
	flows   map[echoKey]*echoFlow
	clients map[netip.Addr]*echoBucket
}

func newEchoer(a *App, ctx context.Context, kind string, out func([]byte),
	who func(netip.Addr) (echoClient, bool), local func(netip.Addr) bool) *echoer {
	return &echoer{a: a, ctx: ctx, kind: kind, out: out, who: who, local: local,
		flows: map[echoKey]*echoFlow{}, clients: map[netip.Addr]*echoBucket{}}
}

// handle takes p when it is an echo request to an address the stack does
// not own; false leaves p to the stack.
func (e *echoer) handle(p []byte) bool {
	src, dst, id, seq, data, ok := parseEchoRequest(p)
	if !ok || e.local(dst) || !dst.IsGlobalUnicast() {
		return false
	}
	if len(data) > echoMaxData {
		return true
	}
	k := echoKey{src, dst, id}
	e.mu.Lock()
	if !e.allow(src) {
		e.mu.Unlock()
		return true
	}
	f := e.flows[k]
	if f == nil {
		b := e.clients[src]
		if b.flows >= echoPerFlows || len(e.flows) >= echoMaxFlows {
			e.mu.Unlock()
			return true
		}
		b.flows++
		f = &echoFlow{q: make(chan echoReq, echoPerQueue)}
		f.touch()
		e.flows[k] = f
		go e.run(k, f)
	}
	e.mu.Unlock()
	select {
	case f.q <- echoReq{seq, append([]byte(nil), data...)}:
	default: // the flow is still dialling, or the client floods
	}
	return true
}

// allow spends one ping of src's budget (e.mu held).
func (e *echoer) allow(src netip.Addr) bool {
	now := time.Now()
	b := e.clients[src]
	if b == nil {
		b = &echoBucket{tokens: echoBurst, at: now}
		e.clients[src] = b
	}
	b.tokens += now.Sub(b.at).Seconds() * echoRate
	if b.tokens > echoBurst {
		b.tokens = echoBurst
	}
	b.at = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// done removes flow f of k.
func (e *echoer) done(k echoKey, f *echoFlow) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.flows[k] != f {
		return
	}
	delete(e.flows, k)
	if b := e.clients[k.src]; b != nil {
		if b.flows--; b.flows <= 0 {
			delete(e.clients, k.src)
		}
	}
}

// run dials flow k and carries its pings until it idles out.
func (e *echoer) run(k echoKey, f *echoFlow) {
	defer e.done(k, f)
	c, ok := e.who(k.src)
	if !ok {
		return
	}
	af := beginUserFlowStr(e.kind, "icmp", c.ident, k.src.String(), k.dst.String())
	af.SetSrcPeer(c.peer)
	ctx := proto.ContextEcho(audit.NewContext(withRestrict(e.ctx, e.a.userRestrict(c.user)), af), true)
	dctx, cancel := context.WithTimeout(ctx, echoDial)
	rt := e.a.route(c.sel, c.src, "icmp", net.JoinHostPort(k.dst.String(), "0"))
	rt.network = "udp" // matched as icmp, carried as a datagram flow
	conn, err := rt.dial(dctx)
	cancel()
	if err != nil {
		af.End(err)
		debugLog("[%s] ping %s → %s: %v", e.kind, k.src, k.dst, err)
		return
	}
	conn = audit.Track(af, conn, false)
	defer conn.Close()

	go func() {
		defer conn.Close()
		buf := make([]byte, 2+echoMaxData+64)
		for {
			conn.SetReadDeadline(time.Now().Add(echoIdle))
			n, err := conn.Read(buf)
			if err != nil {
				return
			}
			if n < 2 {
				continue
			}
			f.touch()
			e.out(echoReply(k, binary.BigEndian.Uint16(buf), buf[2:n]))
		}
	}()

	idle := time.NewTicker(echoIdle / 3)
	defer idle.Stop()
	dg := make([]byte, 0, 2+echoMaxData)
	for {
		select {
		case r := <-f.q:
			f.touch()
			dg = binary.BigEndian.AppendUint16(dg[:0], r.seq)
			dg = append(dg, r.data...)
			if _, err := conn.Write(dg); err != nil {
				af.End(err)
				return
			}
		case <-idle.C:
			if time.Since(time.Unix(0, f.last.Load())) > echoIdle {
				af.End(nil)
				return
			}
		case <-e.ctx.Done():
			af.End(nil)
			return
		}
	}
}

// parseEchoRequest: p as an ICMP / ICMPv6 echo request (not a fragment,
// no IPv6 extension headers).
func parseEchoRequest(p []byte) (src, dst netip.Addr, id, seq uint16, data []byte, ok bool) {
	if len(p) < 1 {
		return
	}
	var m []byte
	switch p[0] >> 4 {
	case 4:
		if len(p) < 20 {
			return
		}
		hl := int(p[0]&0x0f) * 4
		total := int(binary.BigEndian.Uint16(p[2:]))
		if hl < 20 || total < hl+8 || total > len(p) || p[9] != 1 ||
			binary.BigEndian.Uint16(p[6:])&0x3fff != 0 { // MF or an offset: a fragment
			return
		}
		src, dst = netip.AddrFrom4([4]byte(p[12:16])), netip.AddrFrom4([4]byte(p[16:20]))
		m = p[hl:total]
		if m[0] != 8 || m[1] != 0 {
			return
		}
	case 6:
		if len(p) < 48 || p[6] != 58 {
			return
		}
		total := 40 + int(binary.BigEndian.Uint16(p[4:]))
		if total < 48 || total > len(p) {
			return
		}
		src, dst = netip.AddrFrom16([16]byte(p[8:24])), netip.AddrFrom16([16]byte(p[24:40]))
		m = p[40:total]
		if m[0] != 128 || m[1] != 0 {
			return
		}
	default:
		return
	}
	return src, dst, binary.BigEndian.Uint16(m[4:]), binary.BigEndian.Uint16(m[6:]), m[8:], true
}

// echoReply builds the reply of flow k's ping seq: from the target to the
// client, with the client's echo ID.
func echoReply(k echoKey, seq uint16, data []byte) []byte {
	if k.dst.Is4() {
		p := make([]byte, 20+8+len(data))
		p[0] = 0x45
		binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
		p[8], p[9] = echoTTL, 1
		s, d := k.dst.As4(), k.src.As4()
		copy(p[12:], s[:])
		copy(p[16:], d[:])
		binary.BigEndian.PutUint16(p[10:], ^csum(p[:20], 0))
		m := p[20:]
		m[0] = 0 // echo reply
		binary.BigEndian.PutUint16(m[4:], k.id)
		binary.BigEndian.PutUint16(m[6:], seq)
		copy(m[8:], data)
		binary.BigEndian.PutUint16(m[2:], ^csum(m, 0))
		return p
	}
	p := make([]byte, 40+8+len(data))
	p[0] = 0x60
	binary.BigEndian.PutUint16(p[4:], uint16(8+len(data)))
	p[6], p[7] = 58, echoTTL
	s, d := k.dst.As16(), k.src.As16()
	copy(p[8:], s[:])
	copy(p[24:], d[:])
	m := p[40:]
	m[0] = 129 // echo reply
	binary.BigEndian.PutUint16(m[4:], k.id)
	binary.BigEndian.PutUint16(m[6:], seq)
	copy(m[8:], data)
	// the pseudo-header: addresses, length, next header
	var ph uint32
	ph = csumAdd(ph, p[8:40])
	ph += uint32(len(m)) + 58
	binary.BigEndian.PutUint16(m[2:], ^csum(m, ph))
	return p
}

// csum: the folded ones'-complement sum of b, starting from sum.
func csum(b []byte, sum uint32) uint16 {
	sum = csumAdd(sum, b)
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return uint16(sum)
}

func csumAdd(sum uint32, b []byte) uint32 {
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	return sum
}
