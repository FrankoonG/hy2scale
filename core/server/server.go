// Package server is the node's hy2 server ("本机"): other nodes connect to
// it with the node credentials, and the streams they open are relay
// streams (handed to core/node), bonded or session subflows and plain
// targets (served by core/exit). Credentials that are not a node's — users —
// are the business of an add-on (Users); without one they are refused.
//
// The server is optional: a node without one only dials out.
package server

import (
	"context"
	"crypto/tls"
	"fmt"
	"github.com/FrankoonG/hy2scale/core/policy"
	"log"
	"net"
	"strings"
	"time"

	"github.com/FrankoonG/hy2scale/core/audit"
	"github.com/FrankoonG/hy2scale/core/exit"
	relay "github.com/FrankoonG/hy2scale/core/node"
	"github.com/FrankoonG/hy2scale/core/proto"
	hyserver "github.com/apernet/hysteria/core/v2/server"
)

// NodeID is the auth ID of the node credentials. Users authenticate as
// UserPrefix + name.
const (
	NodeID     = "system"
	UserPrefix = "user:"
)

// Users serves the streams of user credentials (auth ID UserPrefix+name).
type Users interface {
	TCP(ctx context.Context, authID, peerAddr, addr string, bridged bool) (net.Conn, error)
	UDP(ctx context.Context, authID, peerAddr, addr string) (hyserver.UDPConn, error)
}

// ConnEvents is told about client connections (optional).
type ConnEvents interface {
	Connect(addr net.Addr, id string, tx uint64)
	Disconnect(addr net.Addr, id string, err error)
}

// Config of one server.
type Config struct {
	Conn net.PacketConn
	Cert tls.Certificate
	// Auth decides the auth ID of a client: NodeID for a node,
	// UserPrefix+name for a user.
	Auth hyserver.Authenticator
	// Events, Users: optional.
	Events ConnEvents
	Users  Users
	// WrapAPI wraps the stream of a remote-management request
	// (proto.StreamAPI) with its auth ID (optional).
	WrapAPI func(c net.Conn, authID string) net.Conn
	// LocalTCP dials a plain target of a node's stream from this node
	// (nil: through the exit engine with host-name recovery).
	LocalTCP func(ctx context.Context, addr string, bridged bool) (net.Conn, error)
	// LocalUDP is LocalTCP for a datagram flow to a public IP.
	LocalUDP func(ctx context.Context, addr string) (net.Conn, error)
	// Access grants node access by user (access.go); nil: none.
	Access Access
	// MaxChain bounds the via chains of node access (nil: 5).
	MaxChain func() int
	// BBRProfile: the BBR profile the server sends with to a client that
	// asked for no Brutal rate ("" = standard).
	BBRProfile string
	// MaxStreams: concurrent streams each client connection may open
	// (0 = DefaultMaxStreams). Clients read it in the handshake.
	MaxStreams int
}

// DefaultMaxStreams is stock hysteria's limit; other values are visible to
// any client that completes a handshake.
const DefaultMaxStreams = 1024

// ValidMaxStreams: a stream limit a server may be given (0 = default).
func ValidMaxStreams(n int) bool {
	switch n {
	case 0, 1024, 2048, 4096:
		return true
	}
	return false
}

// New builds the server; ctx bounds the streams it serves.
func New(ctx context.Context, n *relay.Node, ex *exit.Engine, cfg Config) (hyserver.Server, error) {
	ob := &outbound{n: n, ex: ex, cfg: cfg, ctx: ctx}
	streams := int64(cfg.MaxStreams)
	if !ValidMaxStreams(cfg.MaxStreams) || streams == 0 {
		streams = DefaultMaxStreams
	}
	return hyserver.NewServer(&hyserver.Config{
		Conn:        cfg.Conn,
		TLSConfig:   hyserver.TLSConfig{Certificates: []tls.Certificate{cfg.Cert}},
		EventLogger: &events{cfg.Events},
		QUICConfig: hyserver.QUICConfig{
			// 8 MB stream / 20 MB connection, stock hysteria's (the client's
			// transport parameters are readable in its Initial; these match the
			// client's), not larger: every hop of a relay chain holds its own
			// window, so large windows pre-acknowledge far more than the slowest
			// link carries before it pushes back.
			InitialStreamReceiveWindow:     8388608,
			MaxStreamReceiveWindow:         8388608,
			InitialConnectionReceiveWindow: 20971520,
			MaxConnectionReceiveWindow:     20971520,
			MaxIncomingStreams:             streams, // stock hysteria's by default (countable by any client); clients wait for a slot
		},
		Authenticator:    cfg.Auth,
		Outbound:         ob,
		CongestionConfig: hyserver.CongestionConfig{BBRProfile: cfg.BBRProfile},
	})
}

// events passes connections on to ConnEvents (requests reach the Outbound
// with their auth ID and client address: hyserver.RequestInfo).
type events struct{ ev ConnEvents }

func (e *events) Connect(addr net.Addr, id string, tx uint64) {
	if e.ev != nil {
		e.ev.Connect(addr, id, tx)
	}
}

func (e *events) Disconnect(addr net.Addr, id string, err error) {
	if e.ev != nil {
		e.ev.Disconnect(addr, id, err)
	}
}

func (e *events) TCPRequest(addr net.Addr, id, reqAddr string) {}

func (e *events) TCPError(addr net.Addr, id, reqAddr string, err error) {}

func (e *events) UDPRequest(addr net.Addr, id string, sessionID uint32, reqAddr string) {}

func (e *events) UDPError(addr net.Addr, id string, sessionID uint32, err error) {}

type outbound struct {
	n   *relay.Node
	ex  *exit.Engine
	cfg Config
	ctx context.Context
}

// CheckUDP: hysteria's per-destination check of a UDP session's later
// packets. Every packet already goes through the session's WriteTo, which
// applies our own policy, so nothing is refused here.
func (o *outbound) CheckUDP(*hyserver.RequestInfo, string) error { return nil }

// requester: the auth ID and client address of a request.
func requester(info *hyserver.RequestInfo) (authID, peerAddr string) {
	if info == nil {
		return "", ""
	}
	if info.ClientAddr != nil {
		peerAddr = info.ClientAddr.String()
	}
	return info.AuthID, peerAddr
}

func (o *outbound) TCP(info *hyserver.RequestInfo, reqAddr string) (net.Conn, error) {
	// An old relay's "#bridge=<id>" tag comes off before anything else.
	addr, _, bridged := relay.ParseBridgeAddr(reqAddr)
	authID, peerAddr := requester(info)
	if strings.HasPrefix(authID, UserPrefix) {
		// A user credential never reaches mesh-internal streams (a via
		// would take it past its own exit, register would make it a
		// peer) unless node access grants the few access.go lists.
		if relay.IsRelayStream(addr) || exit.IsBondStream(addr) {
			g, err := o.grant(authID)
			if err != nil {
				return nil, err
			}
			return o.accessTCP(authID, peerAddr, addr, g)
		}
		if o.cfg.Users == nil {
			return nil, fmt.Errorf("%s: user streams are not served here", authID)
		}
		return o.cfg.Users.TCP(o.ctx, authID, peerAddr, addr, bridged)
	}
	c, err := o.nodeTCP(authID, peerAddr, addr, bridged)
	if err != nil || !relay.ServesTraffic(addr) {
		return c, err
	}
	return o.n.CountServed(o.n.PeerNameAt(peerAddr), c, false), nil
}

// nodeTCP serves a node's stream.
func (o *outbound) nodeTCP(authID, peerAddr, addr string, bridged bool) (net.Conn, error) {
	// the flow's source, for the policy of a target dialled here
	pctx := policy.WithSource(o.ctx, policy.Source{Kind: policy.KindRelay, Node: authID, Addr: peerAddr})
	// A target that arrived with restrictions (tagged by the node that
	// admitted the flow) or with the sender's choice of exit interface.
	if !relay.IsRelayStream(addr) {
		base, r := proto.ParseRestrict(addr)
		base, sel := proto.ParseEgress(base)
		if r != 0 || sel != "" {
			if exit.IsBondStream(base) {
				return o.bond(addr, peerAddr, ""), nil
			}
			return o.relayLocal(proto.ContextEgress(exit.WithRestrict(pctx, r), sel), base, bridged, peerAddr)
		}
	}
	if relay.IsRelayStream(addr) {
		c1, c2 := net.Pipe()
		var local net.Conn = c1
		if peerAddr != "" {
			local = &PeerAddrConn{Conn: c1, Peer: peerAddr}
		}
		if addr == proto.StreamAPI && o.cfg.WrapAPI != nil {
			local = o.cfg.WrapAPI(local, authID)
		}
		go o.n.HandleStream(o.ctx, addr, local)
		return c2, nil
	}
	if exit.IsBondStream(addr) {
		return o.bond(addr, peerAddr, ""), nil
	}
	return o.relayLocal(pctx, addr, bridged, peerAddr)
}

// relayLocal dials a node's plain target from here, recorded as the relay
// flow of the peer at peerAddr.
func (o *outbound) relayLocal(ctx context.Context, addr string, bridged bool, peerAddr string) (net.Conn, error) {
	af := o.n.BeginRelay(&PeerAddrConn{Peer: peerAddr}, "tcp", addr)
	c, err := o.local(audit.NewContext(ctx, af), addr, bridged)
	if err != nil {
		af.End(err)
		return nil, err
	}
	return audit.Track(af, c, false), nil
}

// grant: the node access of a user's stream, or why it is refused.
func (o *outbound) grant(authID string) (Grant, error) {
	if o.cfg.Access == nil {
		return Grant{}, fmt.Errorf("relay stream not permitted for %s", authID)
	}
	g, ok, err := o.cfg.Access.Grant(authID)
	switch {
	case err != nil:
		return Grant{}, err
	case !ok:
		return Grant{}, fmt.Errorf("relay stream not permitted for %s", authID)
	}
	return g, nil
}

func (o *outbound) bond(addr, peerAddr, user string) net.Conn {
	c1, c2 := net.Pipe()
	var c net.Conn = c1
	if peerAddr != "" {
		pc := &PeerAddrConn{Conn: c1, Peer: peerAddr}
		if user != "" {
			pc.Inbound, pc.User = audit.InAccess, user
		}
		c = pc
	}
	go func() {
		if err := o.ex.HandleBondStream(addr, c); err != nil {
			log.Printf("[bond-rx] handle error: %v", err)
			c1.Close()
		}
	}()
	return c2
}

// local dials a node's plain target from here. A stream to an IP waits for
// the client's first bytes: the client behind the node resolved elsewhere.
func (o *outbound) local(ctx context.Context, addr string, bridged bool) (net.Conn, error) {
	if o.cfg.LocalTCP != nil {
		return o.cfg.LocalTCP(ctx, addr, bridged)
	}
	return LocalTCP(ctx, o.ex, addr, bridged)
}

// LocalTCP is the default plain-target dial of a node's stream.
func LocalTCP(ctx context.Context, ex *exit.Engine, addr string, bridged bool) (net.Conn, error) {
	here := func(ctx context.Context, a string) (net.Conn, error) {
		return ex.DialLocalTCP(ctx, exit.RewriteLocalAddr(a))
	}
	if !bridged && exit.WantSniff(addr) {
		none := func(string) (exit.Route, error) { return exit.Route{}, nil }
		return exit.NewDeferredDial(func(peeked []byte, waited bool) (net.Conn, error) {
			return ex.DialSniffed(ctx, none, here, addr, peeked, waited, false)
		}), nil
	}
	return here(ctx, addr)
}

// LocalUDP is the default dial of a node's datagram flow to a public IP: the
// host a QUIC client names is resolved here.
func LocalUDP(ctx context.Context, ex *exit.Engine, addr string) (net.Conn, error) {
	return exit.NewDeferredUDP(ctx, func(ctx context.Context, name string) (net.Conn, error) {
		none := func(string) (exit.Route, error) { return exit.Route{}, nil }
		return ex.DialSniffedUDP(ctx, none, ex.DialLocalUDP, addr, name, false)
	}), nil
}

func (o *outbound) UDP(info *hyserver.RequestInfo, reqAddr string) (hyserver.UDPConn, error) {
	authID, peerAddr := requester(info)
	if strings.HasPrefix(authID, UserPrefix) {
		if chain, target, ok := relay.ParseVia(reqAddr); ok {
			g, err := o.grant(authID)
			if err != nil {
				return nil, err
			}
			return o.accessUDP(authID, peerAddr, chain, target, g)
		}
		if o.cfg.Users == nil {
			return nil, fmt.Errorf("%s: user streams are not served here", authID)
		}
		return o.cfg.Users.UDP(o.ctx, authID, peerAddr, reqAddr)
	}
	src := &PeerAddrConn{Peer: peerAddr}
	// Multi-hop UDP: the chain loses one hop here.
	if chain, target, ok := relay.ParseVia(reqAddr); ok {
		var af *audit.Flow
		if t := relay.AuditTarget(target); t != "" {
			af = o.n.BeginRelay(src, "udp", t)
			af.SetExitNode(relay.ChainPath(chain), "")
		}
		c, err := o.n.DialUDPVia(o.ctx, strings.Split(chain, "/"), target)
		if err != nil {
			af.End(err)
			return nil, err
		}
		c = o.n.CountServed(o.n.PeerNameAt(peerAddr), audit.Track(af, c, false), false)
		return &UDPAdapter{Conn: c, Addr: target}, nil
	}
	base, r := proto.ParseRestrict(reqAddr)
	base, sel := proto.ParseEgress(base) // the sender's choice of exit interface
	base, echo := proto.ParseEcho(base)  // an ICMP echo flow: answered by real pings
	if _, packet := proto.ParsePacket(base); packet {
		return nil, fmt.Errorf("packet sessions are for node access by user")
	}
	nw := "udp"
	if echo {
		nw = "icmp"
	}
	af := o.n.BeginRelay(src, nw, base)
	pctx := policy.WithSource(o.ctx, policy.Source{Kind: policy.KindRelay, Node: authID, Addr: peerAddr})
	pctx = proto.ContextEcho(pctx, echo)
	pctx = proto.ContextEgress(audit.NewContext(exit.WithRestrict(pctx, r), af), sel)
	var conn net.Conn
	var err error
	switch {
	case echo || sel != "" || !exit.WantSniffUDP(base):
		conn, err = o.ex.DialLocalUDP(pctx, exit.RewriteLocalAddr(base))
	case o.cfg.LocalUDP != nil:
		conn, err = o.cfg.LocalUDP(pctx, base)
	default:
		conn, err = LocalUDP(pctx, o.ex, base)
	}
	if err != nil {
		af.End(err)
		return nil, err
	}
	conn = o.n.CountServed(o.n.PeerNameAt(peerAddr), audit.Track(af, conn, false), false)
	return &realUDP{conn: conn, addr: reqAddr}, nil
}

// UDPAdapter serves a connected datagram flow (to Addr) as an hy2 UDP
// conn.
type UDPAdapter struct {
	Conn net.Conn
	Addr string
}

func (a *UDPAdapter) ReadFrom(b []byte) (int, string, error) {
	n, err := a.Conn.Read(b)
	return n, a.Addr, err
}

func (a *UDPAdapter) WriteTo(b []byte, _ string) (int, error) { return a.Conn.Write(b) }

func (a *UDPAdapter) Close() error { return a.Conn.Close() }

type realUDP struct {
	conn net.Conn
	addr string
}

func (u *realUDP) ReadFrom(b []byte) (int, string, error) {
	u.conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	n, err := u.conn.Read(b)
	return n, u.addr, err
}

func (u *realUDP) WriteTo(b []byte, addr string) (int, error) { return u.conn.Write(b) }

func (u *realUDP) Close() error { return u.conn.Close() }

// PeerAddrConn is a relay stream whose RemoteAddr is the client's address
// (the stream itself is a pipe). Inbound/User: the node-access client the
// stream belongs to (audit identity; "" = a node's stream).
type PeerAddrConn struct {
	net.Conn
	Peer          string
	Inbound, User string
	// Punch: a node-access user's punch request relayed on: the user is
	// the requester (core/node PunchFirstHop)
	Punch bool
}

// AuditIdentity: the client identity the stream carries (audit.Carrier).
func (c *PeerAddrConn) AuditIdentity() (string, string) { return c.Inbound, c.User }

// PunchFirstHop: the stream is a node-access user's punch request.
func (c *PeerAddrConn) PunchFirstHop() bool { return c.Punch }

// Unwrap: the pipe.
func (c *PeerAddrConn) Unwrap() net.Conn { return c.Conn }

type strAddr string

func (s strAddr) Network() string { return "tcp" }
func (s strAddr) String() string  { return string(s) }

func (c *PeerAddrConn) RemoteAddr() net.Addr {
	if c.Peer == "" {
		return c.Conn.RemoteAddr()
	}
	return strAddr(c.Peer)
}

// PeerAddr: the client's address ("" = unknown).
func (c *PeerAddrConn) PeerAddr() string { return c.Peer }
