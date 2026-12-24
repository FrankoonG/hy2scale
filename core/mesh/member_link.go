package mesh

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/FrankoonG/hy2scale/core/congestion"
	quic "github.com/apernet/quic-go"
)

// The member link is one long-lived QUIC connection per pair of members of a
// network, owned by the network rather than by any room. Its lines are the
// direct paths to the member and every non-public room in which both are
// online; a room closing or rotating only removes a line. Flows to a member
// without a pinned node path use it.
const (
	linkFrame = 6
	linkALPN  = "hy2scale-member-link/1"
)

type memberAddr DeviceID

func (addr memberAddr) Network() string { return "member" }
func (addr memberAddr) String() string  { return string(addr) }

type linkDatagram struct {
	device DeviceID
	body   []byte
}

type linkConn struct {
	route    string // aggregate: the route its packets take ("" = the device's chosen route)
	conn     *quic.Conn
	dialer   DeviceID
	since    time.Time
	streams  atomic.Int32
	spareAt  atomic.Int64 // when it stopped being the preferred connection (unix ms; 0 = preferred)
	device   DeviceID
	accepted bool
	cc       atomic.Pointer[string] // how this device sends on it (congestion.go)
	hopLimit atomic.Int64           // largest hop datagram it takes (0 = not learned)
	loss     congestion.LossCounter // packets its controller saw sent and lost (member_stall.go)
	// when it last carried a flow or a packet, and a discovery datagram
	// (unix ms; 0 = never): only the first is use (inUse)
	used, discovered atomic.Int64
}

// linkRelayedIdle: a connection over member relays that carried nothing for
// this long is closed. While it is open its routes are probed every
// probeIdleMin-probeIdleMax, by both ends and over the relay: about this long
// of that costs what setting it up again does. (Over a direct path keepalives
// alone cost less than the set-up.)
const linkRelayedIdle = 75 * time.Second

func (conn *linkConn) use() { conn.used.Store(time.Now().UnixMilli()) }

func (conn *linkConn) quiet(now time.Time) bool {
	last := max(conn.since.UnixMilli(), conn.used.Load(), conn.discovered.Load())
	return conn.streams.Load() <= 0 && now.UnixMilli()-last >= linkRelayedIdle.Milliseconds()
}

// carriesLocked: conn still vouches for its member: the member proved its key
// when conn was set up. (Being heard lately is no condition: an idle relayed
// route is probed seldom.)
func (link *memberLink) carriesLocked(conn *linkConn) bool {
	return conn.conn.Context().Err() == nil && link.peerAllowedLocked(conn.device)
}

// inUse: a connection to device is being set up, has a flow open or carried a
// packet within probeCarrying. Keepalives and discovery are no use: they must
// not hold a relayed route on the fast probes. Without a connection the
// packets written are a handshake's, on the answering side too: its answer
// needs a route within the handshake's few seconds.
func (link *memberLink) inUse(device DeviceID, now time.Time) bool {
	link.mu.Lock()
	defer link.mu.Unlock()
	if link.dialing[device] != nil {
		return true
	}
	open := false
	for _, conn := range link.conns[device] {
		if conn.conn.Context().Err() != nil {
			continue
		}
		open = true
		if conn.streams.Load() > 0 || now.UnixMilli()-conn.used.Load() < probeCarrying.Milliseconds() {
			return true
		}
	}
	return !open
}

type memberLink struct {
	current     *network
	manager     *Manager
	ctx         context.Context
	cancel      context.CancelFunc
	inbox       chan linkDatagram
	mu          sync.Mutex
	read, write time.Time
	changed     chan struct{}
	paths       map[DeviceID][]*directPath
	backoff     map[DeviceID]directBackoff // a degraded path's recovery back-off, kept past the path (direct_packet.go)
	pathWorkers sync.WaitGroup
	transport   *quic.Transport
	listener    *quic.Listener
	cert        tls.Certificate
	conns       map[DeviceID][]*linkConn
	dialing     map[DeviceID]chan struct{}
	active      chan struct{}
	waiting     chan struct{}
	steer       steering
	hops        map[DeviceID]*hopSender // terminated hops by next member (member_relay_terminate.go; mu)
	assembly    hopAssemblies           // terminated hops being joined, by sending member
	discoveryLink
}

// linkLocked returns the network's member link, starting it on first use.
func (current *network) linkLocked() *memberLink {
	if current.link != nil || current.ctx.Err() != nil || current.manager == nil {
		return current.link
	}
	link, err := newMemberLink(current)
	if err != nil {
		return nil
	}
	current.link = link
	return link
}

func newMemberLink(current *network) (*memberLink, error) {
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.AddDate(1, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, current.key.Public(), current.key)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(current.ctx)
	link := &memberLink{current: current, manager: current.manager, ctx: ctx, cancel: cancel, inbox: make(chan linkDatagram, 2048),
		changed: make(chan struct{}), paths: make(map[DeviceID][]*directPath), conns: make(map[DeviceID][]*linkConn),
		dialing: make(map[DeviceID]chan struct{}), active: make(chan struct{}, memberFlowLimit), waiting: make(chan struct{}, 16),
		cert: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: current.key}}
	link.assembly.parts, link.assembly.pending = hopMaxParts, hopPending
	link.discoveryJoins.parts, link.discoveryJoins.pending = discoveryParts, discoveryPending
	link.warming = make(chan struct{}, discoveryWarming)
	link.transport = &quic.Transport{Conn: link, StatelessResetKey: statelessResetKey(current.key, "member-link/"+current.id.RoomID.String())}
	link.listener, err = link.transport.Listen(&tls.Config{Certificates: []tls.Certificate{link.cert}, NextProtos: []string{linkALPN}, ClientAuth: tls.RequireAnyClientCert}, quicListenConfig())
	if err != nil {
		cancel()
		link.transport.Close()
		return nil, err
	}
	go link.serve()
	go link.tend()
	go link.steerLoop()
	context.AfterFunc(ctx, func() {
		link.transport.Close()
	})
	return link, nil
}

// statelessResetKey is stable for this device and scope across restarts: a
// peer whose connection this end no longer knows (it closed while no line
// carried the close, or this process restarted) gets a stateless reset on
// its next packet and redials at once instead of waiting out the idle
// timeout on a dead connection.
func statelessResetKey(key ed25519.PrivateKey, scope string) *quic.StatelessResetKey {
	derived, err := hkdf.Key(sha256.New, key.Seed(), nil, domain+"stateless-reset/"+scope, 32)
	if err != nil {
		return nil
	}
	var reset quic.StatelessResetKey
	copy(reset[:], derived)
	return &reset
}

// peerAllowedLocked: device is another member of this enabled network.
func (link *memberLink) peerAllowedLocked(device DeviceID) bool {
	current := link.current
	return link.ctx.Err() == nil && device != "" && device != current.device && current.cfg.Enabled && current.memberLocked(current.device) && current.memberLocked(device)
}

func (link *memberLink) peerAllowed(device DeviceID) bool {
	link.current.mu.Lock()
	defer link.current.mu.Unlock()
	return link.peerAllowedLocked(device)
}

// peerOnlineLocked: allowed, and seen live in some room or over a direct path.
func (link *memberLink) peerOnlineLocked(device DeviceID) bool {
	if !link.peerAllowedLocked(device) {
		return false
	}
	for _, plane := range link.current.rooms {
		if plane.validPeerLocked(device, plane.presence[device].tag) {
			return true
		}
	}
	return link.directSeen(device) || link.heardRelayed(device)
}

func (link *memberLink) peerOnline(device DeviceID) bool {
	link.current.mu.Lock()
	defer link.current.mu.Unlock()
	return link.peerOnlineLocked(device)
}

// reachableLocked: the link has a line to device that carries data now
// (current.mu held, steer.mu not held).
func (link *memberLink) reachableLocked(device DeviceID) bool {
	if decided, reachable := link.reachableLineLocked(device); decided {
		return reachable
	}
	link.steer.mu.Lock()
	defer link.steer.mu.Unlock()
	return link.reachableRouteSteerLocked(device)
}

// reachableSteerLocked is reachableLocked for a caller already holding
// steer.mu (which is not reentrant).
func (link *memberLink) reachableSteerLocked(device DeviceID) bool {
	if decided, reachable := link.reachableLineLocked(device); decided {
		return reachable
	}
	return link.reachableRouteSteerLocked(device)
}

// reachableLineLocked decides reachability without the steering state: not
// allowed, or a direct path or relay line exists.
func (link *memberLink) reachableLineLocked(device DeviceID) (decided, reachable bool) {
	if !link.peerAllowedLocked(device) {
		return true, false
	}
	if path, _, _ := link.direct(device); path != nil {
		return true, true
	}
	if plane, _ := link.relayLineLocked(device); plane != nil {
		return true, true
	}
	return false, false
}

// reachableRouteSteerLocked: a member relay or custom path acknowledged
// recently (steer.mu held).
func (link *memberLink) reachableRouteSteerLocked(device DeviceID) bool {
	now := time.Now()
	if dest := link.steer.dests[device]; dest != nil {
		for id, st := range dest.routes {
			if (strings.HasPrefix(id, RouteMember+":") || strings.HasPrefix(id, RouteCustom+":")) && !st.ack.IsZero() && now.Sub(st.ack) < st.freshFor() {
				return true
			}
		}
	}
	return false
}

// relayLineLocked picks the room that relays link packets to device: node
// rooms only (public rooms and member-help streams carry control frames).
func (link *memberLink) relayLineLocked(device DeviceID) (*relay, Tag) {
	var best *relay
	var tag Tag
	for id, plane := range link.current.rooms {
		live := plane.presence[device]
		if plane.public || plane.assisted || !plane.validPeerLocked(device, live.tag) {
			continue
		}
		if best == nil || id < best.roomID {
			best, tag = plane, live.tag
		}
	}
	return best, tag
}

// deliver hands a link packet received in plane from sender to the link.
func (plane *relay) receiveLink(frame Frame) {
	if frame.Sender == (Tag{}) || len(frame.Body) < 2 || len(frame.Body) > linkFrameMax {
		return
	}
	body, err := plane.packets.aead.Open(nil, nil, frame.Body[1:], linkAAD(frame.Sender, plane.packets.stream.Tag()))
	if err != nil {
		return
	}
	current := plane.current
	current.mu.Lock()
	var device DeviceID
	for candidate, live := range plane.presence {
		if live.tag == frame.Sender && plane.validPeerLocked(candidate, live.tag) {
			device = candidate
			break
		}
	}
	var link *memberLink
	if device != "" {
		link = current.linkLocked()
	}
	current.mu.Unlock()
	if link != nil && link.maskRelayed(device, body) {
		link.receiveEnvelope(linkLine{plane: plane, tag: frame.Sender, peer: device, link: link}, device, body)
	}
}

func linkAAD(sender, recipient Tag) []byte {
	return append(append([]byte(domain+"link/"), sender[:]...), recipient[:]...)
}

func (link *memberLink) enqueue(device DeviceID, body []byte) {
	select {
	case link.inbox <- linkDatagram{device: device, body: body}:
	default:
	}
}

// net.PacketConn for the QUIC transport: addresses are member devices.

func (link *memberLink) ReadFrom(buffer []byte) (int, net.Addr, error) {
	for {
		link.mu.Lock()
		deadline, changed := link.read, link.changed
		link.mu.Unlock()
		ctx, cancel := relayDeadline(link.ctx, deadline)
		select {
		case packet := <-link.inbox:
			cancel()
			return copy(buffer, packet.body), memberAddr(packet.device), nil
		case <-changed:
			cancel()
		case <-ctx.Done():
			cancel()
			if link.ctx.Err() != nil {
				return 0, nil, net.ErrClosed
			}
			return 0, nil, os.ErrDeadlineExceeded
		}
	}
}

func (link *memberLink) WriteTo(buffer []byte, addr net.Addr) (int, error) {
	target, ok := addr.(memberAddr)
	if !ok || target == "" {
		return 0, net.InvalidAddrError("invalid member address")
	}
	if link.ctx.Err() != nil {
		return 0, net.ErrClosed
	}
	device, want := splitMemberAddr(target)
	env := quicEnvelope(buffer)
	if route, ok := link.pickRoute(device, want); ok && link.sendRoute(device, route, env) {
		if route.kind != RouteDirect {
			link.steer.mu.Lock()
			link.steer.destLocked(device).state(route.id).health.load(time.Now(), len(env))
			link.steer.mu.Unlock()
		}
		return len(buffer), nil
	}
	// no route decided or it failed just now: any line
	if link.sendDirect(device, env) {
		return len(buffer), nil
	}
	path, remote, healthy := link.healthyDirect(device)
	link.current.mu.Lock()
	plane, tag := link.relayLineLocked(device)
	link.current.mu.Unlock()
	if plane == nil {
		// no relay: an unhealthy direct path is still the best chance
		if path != nil && !healthy {
			link.writeDirect(path, remote, device, env, false)
		}
		return len(buffer), nil // no line now: QUIC retransmits once one is back
	}
	if path != nil && !healthy {
		path.keepChecking()
	}
	link.mu.Lock()
	deadline := link.write
	link.mu.Unlock()
	ctx, cancel := relayDeadline(link.ctx, deadline)
	defer cancel()
	if ctx.Err() != nil {
		return 0, os.ErrDeadlineExceeded
	}
	if masked := link.lineMasked(device, env); masked != nil {
		_ = plane.packets.sendLink(ctx, tag, masked)
	}
	return len(buffer), nil
}

func (link *memberLink) Close() error {
	link.cancel()
	link.pathWorkers.Wait()
	return nil
}

func (link *memberLink) LocalAddr() net.Addr { return memberAddr(link.current.device) }

func (link *memberLink) SetDeadline(deadline time.Time) error {
	return link.deadlines(deadline, true, true)
}

func (link *memberLink) SetReadDeadline(deadline time.Time) error {
	return link.deadlines(deadline, true, false)
}

func (link *memberLink) SetWriteDeadline(deadline time.Time) error {
	return link.deadlines(deadline, false, true)
}

func (link *memberLink) deadlines(deadline time.Time, read, write bool) error {
	link.mu.Lock()
	defer link.mu.Unlock()
	if read {
		link.read = deadline
		close(link.changed)
		link.changed = make(chan struct{})
	}
	if write {
		link.write = deadline
	}
	return nil
}

// Connections.

func linkDialer(local, peer DeviceID) DeviceID { return min(local, peer) }

// preferredLocked is the connection both ends use for new streams: the one
// dialed by the smaller device, the oldest among equals. Others serve their
// streams until those end.
func (link *memberLink) preferredLocked(device DeviceID) *linkConn {
	var best *linkConn
	want := linkDialer(link.current.device, device)
	for _, conn := range link.conns[device] {
		if conn.conn.Context().Err() != nil || conn.route != "" {
			continue
		}
		if best == nil || (conn.dialer == want) != (best.dialer == want) && conn.dialer == want ||
			(conn.dialer == want) == (best.dialer == want) && conn.since.Before(best.since) {
			best = conn
		}
	}
	return best
}

func (link *memberLink) adopt(device DeviceID, connection *quic.Conn, dialer DeviceID, accepted bool, route string) *linkConn {
	conn := &linkConn{route: route, conn: connection, dialer: dialer, since: time.Now(), device: device, accepted: accepted}
	link.mu.Lock()
	link.conns[device] = append(slices.DeleteFunc(link.conns[device], func(item *linkConn) bool { return item.conn.Context().Err() != nil }), conn)
	link.mu.Unlock()
	go link.serveConnection(conn)
	link.refreshCongestion(device)
	go link.sendPairOn(link.ctx, connection, device)
	return conn
}

func (link *memberLink) connect(ctx context.Context, device DeviceID) (*linkConn, error) {
	if route := link.aggregateRoute(device); route != "" {
		return link.connectRoute(ctx, device, route)
	}
	for {
		link.mu.Lock()
		if conn := link.preferredLocked(device); conn != nil {
			link.mu.Unlock()
			return conn, nil
		}
		wait := link.dialing[device]
		if wait == nil {
			wait = make(chan struct{})
			link.dialing[device] = wait
			link.mu.Unlock()
			conn, err := link.dial(ctx, device)
			link.mu.Lock()
			delete(link.dialing, device)
			close(wait)
			if err == nil {
				conn = link.preferredLocked(device)
			}
			link.mu.Unlock()
			if conn == nil && err == nil {
				err = ErrUnreachable
			}
			return conn, err
		}
		link.mu.Unlock()
		select {
		case <-wait:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// connectRoute is the aggregate connection to device whose packets take route.
func (link *memberLink) connectRoute(ctx context.Context, device DeviceID, route string) (*linkConn, error) {
	link.mu.Lock()
	for _, conn := range link.conns[device] {
		if conn.route == route && conn.conn.Context().Err() == nil {
			link.mu.Unlock()
			return conn, nil
		}
	}
	link.mu.Unlock()
	return link.dialRoute(ctx, device, route)
}

func (link *memberLink) dial(ctx context.Context, device DeviceID) (*linkConn, error) {
	return link.dialRoute(ctx, device, "")
}

func (link *memberLink) dialRoute(ctx context.Context, device DeviceID, route string) (*linkConn, error) {
	public, ok := parseDevice(device)
	if !ok {
		return nil, ErrUnreachable
	}
	addr := memberAddr(device)
	if route != "" {
		addr = memberAddr(string(device) + "|" + route)
	}
	connection, err := link.transport.Dial(ctx, addr, &tls.Config{
		Certificates: []tls.Certificate{link.cert}, NextProtos: []string{linkALPN}, InsecureSkipVerify: true,
		VerifyConnection: func(state tls.ConnectionState) error {
			if !bytes.Equal(public, peerPublic(state)) {
				return ErrUnreachable
			}
			return nil
		},
	}, quicRelayConfig())
	if err != nil {
		return nil, err
	}
	return link.adopt(device, connection, link.current.device, false, route), nil
}

func (link *memberLink) serve() {
	for link.ctx.Err() == nil {
		connection, err := link.listener.Accept(link.ctx)
		if err != nil {
			return
		}
		remote, ok := connection.RemoteAddr().(memberAddr)
		public := peerPublic(connection.ConnectionState().TLS)
		device := DeviceID(hex.EncodeToString(public))
		if !ok || len(public) == 0 || DeviceID(remote) != device || !link.peerAllowed(device) {
			connection.CloseWithError(1, "unknown member")
			continue
		}
		if link.peerOnline(device) {
			link.adopt(device, connection, device, true, "")
			continue
		}
		select {
		case link.waiting <- struct{}{}:
			go func() {
				defer func() { <-link.waiting }()
				if !link.awaitOnline(device) {
					connection.CloseWithError(1, "unknown member")
					return
				}
				link.adopt(device, connection, device, true, "")
			}()
		default:
			connection.CloseWithError(1, "unknown member")
		}
	}
}

func (link *memberLink) awaitOnline(device DeviceID) bool {
	ctx, cancel := context.WithTimeout(link.ctx, presenceWait)
	defer cancel()
	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()
	for {
		if link.peerOnline(device) {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-tick.C:
		}
	}
}

func (conn *linkConn) track(stream *quic.Stream) {
	conn.streams.Add(1)
	context.AfterFunc(stream.Context(), func() { conn.streams.Add(-1) })
}

func (link *memberLink) serveConnection(conn *linkConn) {
	connection := conn.conn
	defer connection.CloseWithError(0, "")
	if connection.ConnectionState().SupportsDatagrams.Remote {
		go link.receiveDatagrams(conn)
	}
	ctx := link.ctx
	for ctx.Err() == nil {
		stream, err := connection.AcceptStream(ctx)
		if err != nil {
			return
		}
		conn.track(stream)
		select {
		case link.active <- struct{}{}:
			go func() {
				defer func() { <-link.active }()
				link.serveFlow(ctx, stream, conn)
			}()
		default:
			stream.CancelRead(1)
			stream.CancelWrite(1)
		}
	}
}

func (link *memberLink) serveFlow(ctx context.Context, stream *quic.Stream, conn *linkConn) {
	device := conn.device
	defer stream.CancelRead(0)
	defer stream.Close()
	stream.SetDeadline(time.Now().Add(flowSetupTimeout))
	var request [37]byte
	if _, err := io.ReadFull(stream, request[:]); err != nil {
		return
	}
	if request[0] == protocolMemberRelay {
		stream.Write([]byte{0})
		return
	}
	if request[0] == protocolPairCongestion {
		link.servePair(stream, device)
		return
	}
	conn.use()
	defer conn.use()
	link.current.serveFlowRequest(ctx, link.manager, &relayFlow{Stream: stream}, device, func() bool { return link.carriesLocked(conn) }, request)
}

// tend closes connections to devices that left the network, spare
// connections whose streams have all ended and quiet relayed ones.
func (link *memberLink) tend() {
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-link.ctx.Done():
			return
		case <-tick.C:
		}
		link.current.mu.Lock()
		link.mu.Lock()
		var closing, quiet []*linkConn
		now := time.Now()
		for device, conns := range link.conns {
			allowed := link.peerAllowedLocked(device)
			preferred := link.preferredLocked(device)
			kept := conns[:0]
			for _, conn := range conns {
				if conn.conn.Context().Err() != nil {
					continue
				}
				if !allowed {
					closing = append(closing, conn)
					continue
				}
				if conn != preferred {
					conn.spareAt.CompareAndSwap(0, now.UnixMilli())
					if conn.streams.Load() <= 0 && now.UnixMilli()-conn.spareAt.Load() >= 10_000 {
						closing = append(closing, conn)
						continue
					}
				} else {
					conn.spareAt.Store(0)
				}
				if conn.quiet(now) {
					quiet = append(quiet, conn)
				}
				kept = append(kept, conn)
			}
			if len(kept) == 0 {
				delete(link.conns, device)
			} else {
				link.conns[device] = kept
			}
		}
		link.mu.Unlock()
		link.current.mu.Unlock()
		for _, conn := range quiet {
			if path, _, _ := link.direct(conn.device); path == nil {
				closing = append(closing, conn)
			}
		}
		for _, conn := range closing {
			conn.conn.CloseWithError(0, "")
		}
	}
}

// open starts one flow to device over the link.
func (link *memberLink) open(ctx context.Context, device DeviceID, kind byte, source, target netip.AddrPort) (*relayFlow, error) {
	ctx, cancel := context.WithTimeout(ctx, flowSetupTimeout)
	defer cancel()
	for attempt := 0; ; attempt++ {
		conn, err := link.connect(ctx, device)
		if err != nil {
			return nil, err
		}
		var flow *relayFlow
		stream, err := conn.conn.OpenStreamSync(ctx)
		if err == nil {
			conn.track(stream)
			conn.use()
			context.AfterFunc(stream.Context(), conn.use)
			flow, err = openFlowStream(ctx, stream, kind, source, target)
		}
		// The connection itself died under the request (the peer no longer
		// knew it and answered with a stateless reset): again on another, a
		// few times (both ends may have left a dead one: dialed and accepted).
		if err != nil && attempt < 3 && ctx.Err() == nil && conn.conn.Context().Err() != nil {
			continue
		}
		return flow, err
	}
}

// sendDatagram sends one raw IP packet to device over the link.
func (link *memberLink) sendDatagram(ctx context.Context, device DeviceID, packet []byte) error {
	conn, err := link.connect(ctx, device)
	if err != nil {
		return err
	}
	conn.use()
	return conn.conn.SendDatagram(packet)
}

// receiveDatagrams: raw IP packets for the packet link, terminated relay hops
// (member_relay_terminate.go) and discovery (discovery_link.go).
func (link *memberLink) receiveDatagrams(conn *linkConn) {
	connection, device := conn.conn, conn.device
	valid := func() bool { return link.carriesLocked(conn) }
	for {
		packet, err := connection.ReceiveDatagram(connection.Context())
		if err != nil {
			return
		}
		if len(packet) != 0 && packet[0] == hopDatagram {
			conn.use()
			if env := link.assembly.add(device, packet, time.Now()); len(env) != 0 && (env[0] == envForward || env[0] == envForwarded) {
				link.receiveEnvelope(linkLine{link: link, hop: device}, device, env)
			}
			continue
		}
		if len(packet) != 0 && packet[0] == discoveryKind {
			conn.discovered.Store(time.Now().UnixMilli())
			link.receiveDiscovery(device, packet, valid)
			continue
		}
		conn.use()
		link.current.receiveDatagram(connection, device, valid, packet)
	}
}
