package server

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/FrankoonG/hy2scale/core/audit"
	"github.com/FrankoonG/hy2scale/core/exit"
	relay "github.com/FrankoonG/hy2scale/core/node"
	"github.com/FrankoonG/hy2scale/core/proto"
	"github.com/FrankoonG/hy2scale/core/punch"
	"github.com/FrankoonG/hy2scale/core/room"
	hyserver "github.com/apernet/hysteria/core/v2/server"
)

// Node access by user, gateway side (core/proto/access.go). A user the
// Access add-on grants node access may, besides proxying, open the streams
// listed there. Every via chain is validated here before it is forwarded:
// nodes further away only see this node's identity. The user's
// restrictions travel to 1.4.0+ exits as a tag on the target.

// Grant is what a user may do by node access.
type Grant struct {
	Mode     string         // proto.ModeRestricted / proto.ModeFull
	Restrict proto.Restrict // applied to its flows
	// ClientChannel: the user may open rooms (proto.StreamRoom) here and
	// through chains to DERP nodes, and reach their reflectors
	// (proto.StreamReflect); the traffic counts as the user's.
	ClientChannel bool
}

// Access decides node access of user credentials (the users add-on).
type Access interface {
	// Grant: the node access of authID (ok=false: none). err refuses a user
	// that may not be served now (expired, over its limit).
	Grant(authID string) (g Grant, ok bool, err error)
	// Seen records a client's stream (h: its hello, when it says one).
	Seen(authID, peerAddr string, h *proto.Hello)
	// Hello: the hello the client at peerAddr said (nil = none yet).
	Hello(peerAddr string) *proto.Hello
	// Meter accounts a user's traffic stream.
	Meter(authID, peerAddr string, c net.Conn) net.Conn
}

// ContactGiver is an Access that gives users a contact for hole punches over
// public services (nil: none now).
type ContactGiver interface {
	PunchContact(authID string) *proto.PunchContact
}

// ErrAccessRefused: a stream node access does not permit.
var ErrAccessRefused = errors.New("not permitted for node access")

// AccessAuthID is the auth ID of a full-mode user's management stream:
// trusted like a full peer, recorded as that user.
func AccessAuthID(user string) string { return "access:" + user }

// accessTCP serves a reserved stream (or a bond stream) of a user with
// node access.
func (o *outbound) accessTCP(authID, peerAddr, addr string, g Grant) (net.Conn, error) {
	acc := o.cfg.Access
	acc.Seen(authID, peerAddr, nil)
	user := strings.TrimPrefix(authID, UserPrefix)
	full := g.Mode == proto.ModeFull
	r := g.Restrict
	switch {
	case full && addr == proto.StreamAPI:
		// management of this node (the relay-trust setting applies)
		return o.whileFull(authID, o.relayPipe(addr, peerAddr, AccessAuthID(user))), nil
	case full && addr == proto.StreamSpeed:
		return o.relayPipe(addr, peerAddr, ""), nil
	case addr == proto.StreamPunch:
		// any mode; the request names its user (the target's limits key on
		// it) and the punch keeps to the user's own credentials: with a
		// one-time token it would be signed in as a node, which the end of
		// its access does not reach
		return o.stampPunch(o.relayPipeAs(addr, peerAddr, "", user), user, true, r), nil
	case addr == proto.StreamHello:
		c1, c2 := net.Pipe()
		go o.serveHello(authID, peerAddr, g, c1)
		return c2, nil
	case addr == proto.StreamRoom || addr == proto.StreamReflect:
		return o.accessRoom(authID, peerAddr, addr, g), nil
	case addr == proto.StreamListPeer || addr == proto.StreamPing ||
		addr == proto.StreamEgress || addr == proto.StreamWhoami || addr == proto.StreamAttrs:
		return o.relayPipe(addr, peerAddr, ""), nil
	case exit.IsBondStream(addr):
		base, cr := proto.ParseRestrict(addr)
		return acc.Meter(authID, peerAddr, o.bond(proto.WithRestrict(base, cr|r), peerAddr, user)), nil
	case proto.IsMsessAddr(addr):
		base, cr := proto.ParseRestrict(addr)
		return acc.Meter(authID, peerAddr, o.relayPipeAs(proto.WithRestrict(base, cr|r), peerAddr, "", user)), nil
	}
	chain, target, ok := proto.ParseVia(addr)
	if !ok {
		return nil, fmt.Errorf("%s: %w", addr, ErrAccessRefused)
	}
	if (target == proto.StreamRoom || target == proto.StreamReflect) && !g.ClientChannel {
		return refuseChannel(target), nil
	}
	fwd, err := o.accessVia(peerAddr, chain, target, g)
	if err != nil {
		log.Printf("[access] %s: refused %q: %v", user, addr, err)
		return nil, err
	}
	if _, t, _ := proto.ParseVia(fwd); proto.IsRelayStream(t) && !proto.IsMsessAddr(t) &&
		t != proto.StreamRoom && t != proto.StreamReflect {
		if t == proto.StreamPunch {
			// the user is the requester: the relay stamps its address
			// (core/node punchstamp.go)
			c1, c2 := net.Pipe()
			go o.n.HandleStream(o.ctx, fwd, &PeerAddrConn{Conn: c1, Peer: peerAddr, Punch: peerAddr != ""})
			return o.stampPunch(c2, user, true, r), nil
		}
		c := o.relayPipe(fwd, peerAddr, "") // control stream: not metered
		if t == proto.StreamAPI {
			return o.whileFull(authID, c), nil
		}
		return c, nil
	}
	if _, t, _ := proto.ParseVia(fwd); t == proto.StreamReflect {
		// the reflector further away rates this user's requests, not the
		// gateway's in all
		return acc.Meter(authID, peerAddr, o.stampPunch(o.relayPipeAs(fwd, peerAddr, "", user), user, false, r)), nil
	}
	if _, t, _ := proto.ParseVia(fwd); t == proto.StreamRoom {
		// the hub further away counts the room against this user
		return acc.Meter(authID, peerAddr, o.stampRoom(o.relayPipeAs(fwd, peerAddr, "", user), user)), nil
	}
	return acc.Meter(authID, peerAddr, o.relayPipeAs(fwd, peerAddr, "", user)), nil
}

// whileFull ends a management stream of authID, of this node or of one
// further away (which knows this node only), within grantCheck of the user
// losing full node access: disabled, removed, expired, over its limit, or
// restricted now.
func (o *outbound) whileFull(authID string, c net.Conn) net.Conn {
	h := &heldConn{Conn: c, closed: make(chan struct{})}
	go func() {
		ticker := time.NewTicker(grantCheck)
		defer ticker.Stop()
		for {
			select {
			case <-h.closed:
				return
			case <-ticker.C:
				if g, ok, err := o.cfg.Access.Grant(authID); !ok || err != nil || g.Mode != proto.ModeFull {
					h.Close()
					return
				}
			}
		}
	}()
	return h
}

const grantCheck = 3 * time.Second

type heldConn struct {
	net.Conn
	once   sync.Once
	closed chan struct{}
}

func (h *heldConn) Close() error {
	h.once.Do(func() { close(h.closed) })
	return h.Conn.Close()
}

// accessUDP serves a via-encoded UDP request of a user with node access.
func (o *outbound) accessUDP(authID, peerAddr, chain, target string, g Grant) (hyserver.UDPConn, error) {
	o.cfg.Access.Seen(authID, peerAddr, nil)
	if target == proto.StreamRoom || target == proto.StreamReflect {
		return nil, fmt.Errorf("%s over UDP: %w", target, ErrAccessRefused)
	}
	fwd, err := o.accessVia(peerAddr, chain, target, g)
	if err != nil {
		log.Printf("[access] %s: refused UDP via %s: %v", strings.TrimPrefix(authID, UserPrefix), chain, err)
		return nil, err
	}
	nchain, ntarget, _ := proto.ParseVia(fwd)
	af := audit.Begin(audit.InAccess, "udp")
	af.SetUser(strings.TrimPrefix(authID, UserPrefix))
	af.SetSrc(peerAddr, "")
	af.SetDst(relay.AuditTarget(target))
	af.SetExitNode(relay.ChainPath(nchain), "")
	c, err := o.n.DialUDPVia(o.ctx, strings.Split(nchain, "/"), ntarget)
	if err != nil {
		af.End(err)
		return nil, err
	}
	return &UDPAdapter{Conn: o.cfg.Access.Meter(authID, peerAddr, audit.Track(af, c, false)), Addr: target}, nil
}

// relayPipe hands a stream to the relay dispatcher as if it had arrived
// from a peer (the local end reports the client's address); a management
// stream carries authID.
func (o *outbound) relayPipe(addr, peerAddr, authID string) net.Conn {
	return o.relayPipeAs(addr, peerAddr, authID, "")
}

// relayPipeAs is relayPipe for the traffic of a node-access user (its flows
// are recorded as that user's).
func (o *outbound) relayPipeAs(addr, peerAddr, authID, user string) net.Conn {
	c1, c2 := net.Pipe()
	var local net.Conn = c1
	if peerAddr != "" {
		pc := &PeerAddrConn{Conn: c1, Peer: peerAddr}
		if user != "" {
			pc.Inbound, pc.User = audit.InAccess, user
		}
		local = pc
	}
	if authID != "" && o.cfg.WrapAPI != nil {
		local = o.cfg.WrapAPI(local, authID)
	}
	go o.n.HandleStream(o.ctx, addr, local)
	return c2
}

// serveHello answers an access client's hello.
func (o *outbound) serveHello(authID, peerAddr string, g Grant, c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	var h proto.Hello
	if err := proto.ReadJSON(c, &h); err != nil {
		return
	}
	o.cfg.Access.Seen(authID, peerAddr, &h)
	rep := proto.HelloReply{Name: o.n.Name(), NodeID: o.n.NodeID(),
		Version: relay.NodeVersion, PV: relay.ProtocolVersion, ExitNode: o.n.IsExit(), Mode: g.Mode}
	if giver, ok := o.cfg.Access.(ContactGiver); ok && h.Contact {
		rep.Contact = giver.PunchContact(authID)
	}
	proto.WriteJSON(c, rep)
}

// accessVia validates a via request and returns the address to forward:
// the chain must be one this node shows (a direct peer, then the
// nested-authorised children it caches, no node twice, neither this node
// nor the client), the target a real address, a msess subflow or a bond
// stream (full mode: also management and nested lists further away), or a
// punch that keeps to the user's own credentials. The user's restrictions
// are added as a tag when every node on the chain understands it.
func (o *outbound) accessVia(peerAddr, chain, target string, g Grant) (string, error) {
	full := g.Mode == proto.ModeFull
	if strings.Contains(chain, proto.BridgeTag) || strings.Contains(target, proto.BridgeTag) {
		// (taken off before this; nodes further away would take it off too,
		// and serve another address than the one checked here)
		return "", fmt.Errorf("a bridge tag: %w", ErrAccessRefused)
	}
	hops := strings.Split(chain, "/")
	parts := make([]string, len(hops))
	for i, h := range hops {
		parts[i], _ = proto.SplitConnHint(h)
	}
	maxDepth := 5
	if o.cfg.MaxChain != nil {
		maxDepth = o.cfg.MaxChain()
	}
	if len(parts) == 0 || len(parts) > maxDepth+1 {
		return "", fmt.Errorf("chain length %d", len(parts))
	}
	seen := map[string]bool{o.n.Name(): true, o.n.NodeID(): true}
	if h := o.cfg.Access.Hello(peerAddr); h != nil {
		if h.Name != "" {
			seen[h.Name] = true
		}
		if h.NodeID != "" {
			seen[h.NodeID] = true
		}
	}
	for i, p := range parts {
		if p == "" || seen[p] {
			return "", fmt.Errorf("hop %q repeats or is not allowed", p)
		}
		seen[p] = true
		if i == 0 {
			if !o.n.HasPeer(p) {
				return "", fmt.Errorf("%s is not a peer", p)
			}
			continue
		}
		// (NodeInfoAt also finds what a node reached over several paths has
		// under its own name)
		if _, found := o.ex.NodeInfoAt(parts[:i+1]); !found || !o.ex.Authorised(parts[:i+1]) {
			return "", fmt.Errorf("%s is not shown here", strings.Join(parts[:i+1], "/"))
		}
	}
	if o.ex.PathDisabled(strings.Join(parts, "/")) {
		return "", fmt.Errorf("%s is disabled", strings.Join(parts, "/"))
	}
	// a native (plain hysteria) node can only be the last hop
	for i := 0; i < len(parts)-1; i++ {
		if p, _ := o.ex.NodeInfoAt(parts[:i+1]); p.Native {
			return "", fmt.Errorf("%s cannot relay", parts[i])
		}
	}
	base, cr := proto.ParseRestrict(target)
	base, sel := proto.ParseEgress(base) // the client's choice of exit interface rides on
	base, echo := proto.ParseEcho(base)  // and an ICMP echo flow's mark
	if _, packet := proto.ParsePacket(base); packet {
		return "", fmt.Errorf("packet sessions leave through the gateway itself: %w", ErrAccessRefused)
	}
	switch {
	case proto.IsMsessAddr(base), exit.IsBondStream(base):
	case (base == proto.StreamRoom || base == proto.StreamReflect) && g.ClientChannel:
		// the client channel, at a DERP node further away (which decides)
		return proto.BuildViaAddr(chain, base), nil
	case base == proto.StreamPunch:
		// only to a target that keeps the punch to the user's own
		// credentials (no token, which would log in as a full node)
		if p, _ := o.ex.NodeInfoAt(parts); p.Attrs == nil || p.Attrs[proto.AttrPunchCreds] == nil {
			return "", fmt.Errorf("%s does not keep a punch to credentials: %w", strings.Join(parts, "/"), ErrAccessRefused)
		}
		return proto.BuildViaAddr(chain, base), nil
	case full && (base == proto.StreamAPI || base == proto.StreamListPeer ||
		base == proto.StreamSpeed):
		return proto.BuildViaAddr(chain, base), nil
	case proto.IsRelayStream(base):
		return "", fmt.Errorf("target %s: %w", base, ErrAccessRefused)
	default:
		if _, _, err := net.SplitHostPort(base); err != nil {
			return "", fmt.Errorf("target %q: %v", base, err)
		}
	}
	tagged := proto.WithEgress(proto.WithEcho(base, echo), sel)
	if r := g.Restrict | cr; r != 0 && o.ex.ChainTags(parts) {
		tagged = proto.WithRestrict(tagged, r)
	}
	return proto.BuildViaAddr(chain, tagged), nil
}

// accessRoom serves a room or reflect stream opened directly at this node
// by an access client: rooms need the client channel, the reflector also
// DERP with reflection on (core/node room.go). Metered as the user's.
func (o *outbound) accessRoom(authID, peerAddr, addr string, g Grant) net.Conn {
	if !g.ClientChannel {
		return refuseChannel(addr)
	}
	c1, c2 := net.Pipe()
	pc := &PeerAddrConn{Conn: c1, Peer: peerAddr, Inbound: audit.InAccess, User: strings.TrimPrefix(authID, UserPrefix)}
	if addr == proto.StreamRoom {
		go o.n.ServeRoom(o.ctx, pc)
	} else {
		go o.n.ServeReflect(pc)
	}
	return o.cfg.Access.Meter(authID, peerAddr, c2)
}

// refuseChannel answers a room or reflect stream of a user without the
// client channel.
func refuseChannel(addr string) net.Conn {
	c1, c2 := net.Pipe()
	if addr == proto.StreamRoom {
		go room.Refuse(c1, room.ReasonChannelOff)
	} else {
		go relay.RefuseReflect(c1, room.ReasonChannelOff)
	}
	return c2
}

// stampPunch hands a user's punch stream on (up: the stream to the target)
// with its request (core/punch.Msg) naming the user (Requester:
// user:<name>@<this node>, whatever the user wrote replaced) and, with
// credsOnly, CredsOnly set. The request is decoded strictly into the
// struct and the struct re-encoded, so no key the user wrote can stand
// beside the stamped fields. A user that may not reach internal destinations
// (r) names no private candidates: it could have a node send to its LAN by
// claiming to be behind the same router. Then it copies both ways.
func (o *outbound) stampPunch(up net.Conn, user string, credsOnly bool, r proto.Restrict) net.Conn {
	requester := "user:" + user + "@" + o.n.Name()
	c1, c2 := net.Pipe()
	go func() {
		defer c1.Close()
		defer up.Close()
		line, err := bufio.NewReader(io.LimitReader(c1, 64<<10)).ReadBytes('\n')
		if err != nil {
			return
		}
		var m punch.Msg
		if punch.DecodeStrict(line, &m) != nil {
			return
		}
		if r&proto.DenyInternal != 0 {
			m.Cands = punch.DropPrivate(m.Cands)
		}
		m.Requester = requester
		m.Observed, m.ObservedBy = "", "" // never the user's (the relay stamps)
		if credsOnly {
			m.CredsOnly = true
		}
		out, _ := json.Marshal(m)
		if _, err := up.Write(append(out, '\n')); err != nil {
			return
		}
		go func() { io.Copy(up, c1); up.Close() }()
		io.Copy(c1, up)
	}()
	return c2
}

// stampRoom hands a user's room stream on (up: the stream through the mesh)
// with its join request naming the user as the room's owner
// (room.JoinRequest.Owner: user:<name>@<this node>, whatever the user wrote
// replaced), then copies both ways.
func (o *outbound) stampRoom(up net.Conn, user string) net.Conn {
	c1, c2 := net.Pipe()
	go func() {
		defer c1.Close()
		defer up.Close()
		c1.SetReadDeadline(time.Now().Add(15 * time.Second))
		var req room.JoinRequest
		if proto.ReadJSON(c1, &req) != nil {
			return
		}
		c1.SetReadDeadline(time.Time{})
		req.Owner = "user:" + user + "@" + o.n.Name()
		if proto.WriteJSON(up, req) != nil {
			return
		}
		go func() { io.Copy(up, c1); up.Close() }()
		io.Copy(c1, up)
	}()
	return c2
}
