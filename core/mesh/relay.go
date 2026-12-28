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
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/FrankoonG/hy2scale/core/congestion"
	quic "github.com/apernet/quic-go"
)

const (
	relayALPN           = "hy2scale-overlay/1"
	protocolTCP         = 1
	protocolUDP         = 2
	protocolEcho        = 3
	protocolExitTCP     = 4
	protocolExitUDP     = 5
	protocolMemberRelay = 6
	flowSetupTimeout    = 8 * time.Second
)

var ErrUnreachable = errors.New("overlay peer is unavailable")

type InboundDial func(context.Context, string, netip.AddrPort, netip.AddrPort) (net.Conn, error)

type relay struct {
	roomID    string
	public    bool
	assisted  bool
	help      memberHelpState
	wireID    Identity
	epochRoom RoomID
	presence  map[DeviceID]presence
	discovery *discoveryPlane
	current   *network
	manager   *Manager
	packets   *relayPacketConn
	transport *quic.Transport
	listener  *quic.Listener
	cert      tls.Certificate
	active    chan struct{}
	// waiting bounds connections held while their sender's presence arrives.
	waiting chan struct{}
	// announce asks the presence loop to send now (a peer was first seen).
	announce chan struct{}
	mu       sync.Mutex
	clients  map[clientKey]*quic.Conn
	accepted map[*quic.Conn]DeviceID // connections being served, by member
	punch    punchState

	reflection memberReflectState
	// flows: flows this device opened over the plane and still open (with
	// active, the ones it serves: idle)
	flows atomic.Int32
}

// clientKey names a dialed room connection: the member, and whether it keeps
// to the room (a path written through its node).
type clientKey struct {
	tag      Tag
	roomOnly bool
}

// rides counts a stream this device opened over plane until it ends (idle).
func (plane *relay) rides(stream *quic.Stream) {
	plane.flows.Add(1)
	context.AfterFunc(stream.Context(), func() { plane.flows.Add(-1) })
}

// idle: no flow rides the plane.
func (plane *relay) idle() bool { return plane.flows.Load() == 0 && len(plane.active) == 0 }

func newRelay(ctx context.Context, manager *Manager, current *network, wireID Identity, stream MemberStream) (*relay, error) {
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.AddDate(1, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, current.key.Public(), current.key)
	if err != nil {
		return nil, err
	}
	key, err := hkdf.Key(sha256.New, wireID.frame[:], nil, domain+"relay", 32)
	if err != nil {
		return nil, err
	}
	packets := newRelayPacketConn(ctx, stream, [32]byte(key))
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: current.key}
	transport := &quic.Transport{Conn: packets, StatelessResetKey: statelessResetKey(current.key, "room/"+wireID.RoomID.String())}
	listener, err := transport.Listen(&tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{relayALPN}, ClientAuth: tls.RequireAnyClientCert}, quicListenConfig())
	if err != nil {
		packets.Close()
		transport.Close()
		return nil, err
	}
	plane := &relay{current: current, wireID: wireID, manager: manager, packets: packets, transport: transport, listener: listener, cert: cert, active: make(chan struct{}, memberFlowLimit), waiting: make(chan struct{}, 16), announce: make(chan struct{}, 1), clients: make(map[clientKey]*quic.Conn), accepted: make(map[*quic.Conn]DeviceID)}
	packets.plane = plane
	return plane, nil
}

// Members of a network trust each other (one person's devices, a family):
// limits between them are sized for using a member as an exit, not tight
// caps. Protection against outsiders sits at admission instead.
const (
	memberStreamLimit = 4096 // concurrent QUIC streams per member connection
	memberFlowLimit   = 4096 // concurrent flows served per carrier
)

func quicRelayConfig() *quic.Config {
	return &quic.Config{InitialPacketSize: 1200, DisablePathMTUDiscovery: true, MaxIncomingStreams: memberStreamLimit, MaxIncomingUniStreams: -1, MaxIdleTimeout: 45 * time.Second, KeepAlivePeriod: 15 * time.Second, EnableDatagrams: true}
}

// quicListenConfig: the accepting side sends no keepalives of its own; the
// dialling side's (every 15 s, acknowledged) keep the connection and its
// NAT mappings up, as with a QUIC client and server, at half the idle
// packets of both sides sending them.
func quicListenConfig() *quic.Config {
	config := quicRelayConfig()
	config.KeepAlivePeriod = 0
	return config
}

func (plane *relay) close() {
	plane.packets.Close()
	plane.transport.Close()
}

// memberRecheck: how often established connections and relayed flows are
// checked against the membership (a removed member's are closed).
const memberRecheck = time.Second

func (plane *relay) serve() {
	ctx := plane.packets.ctx
	go plane.closeRemoved(ctx)
	for ctx.Err() == nil {
		connection, err := plane.listener.Accept(ctx)
		if err != nil {
			return
		}
		congestion.UseBBR(connection, plane.manager.bbrProfile())
		tag, ok := addrTag(connection.RemoteAddr())
		public := peerPublic(connection.ConnectionState().TLS)
		if !ok || len(public) == 0 {
			connection.CloseWithError(1, "unknown member")
			continue
		}
		device := hex.EncodeToString(public)
		if plane.validPeer(device, tag) {
			go plane.serveConnection(ctx, connection, device, tag)
			continue
		}
		// A member can dial as soon as it hears this device, a moment before
		// this device hears it: hold the connection until its presence arrives.
		if !plane.memberPeer(device, tag) {
			connection.CloseWithError(1, "unknown member")
			continue
		}
		select {
		case plane.waiting <- struct{}{}:
			go func() {
				defer func() { <-plane.waiting }()
				if !plane.awaitPeer(ctx, device, tag) {
					connection.CloseWithError(1, "unknown member")
					return
				}
				plane.serveConnection(ctx, connection, device, tag)
			}()
		default:
			connection.CloseWithError(1, "unknown member")
		}
	}
}

// presenceWait is how long a member's connection is held for its presence; a
// presence is sent every second, and at once to a newly seen member.
const presenceWait = 3 * time.Second

func (plane *relay) memberPeer(device DeviceID, tag Tag) bool {
	plane.current.mu.Lock()
	defer plane.current.mu.Unlock()
	return tag != (Tag{}) && plane.packets.ctx.Err() == nil && plane.current.memberLocked(device)
}

func (plane *relay) awaitPeer(ctx context.Context, device DeviceID, tag Tag) bool {
	ctx, cancel := context.WithTimeout(ctx, presenceWait)
	defer cancel()
	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()
	for {
		if plane.validPeer(device, tag) {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-tick.C:
		}
	}
}

func peerPublic(state tls.ConnectionState) ed25519.PublicKey {
	if len(state.PeerCertificates) != 1 {
		return nil
	}
	public, _ := state.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
	return public
}

func (plane *relay) validPeer(device DeviceID, tag Tag) bool {
	plane.current.mu.Lock()
	defer plane.current.mu.Unlock()
	return plane.validPeerLocked(device, tag)
}

func (plane *relay) validPeerLocked(device DeviceID, tag Tag) bool {
	live := plane.presence[device]
	return tag != (Tag{}) && plane.packets.ctx.Err() == nil && plane.current.memberLocked(device) && live.tag == tag && time.Since(live.seen) < plane.presenceTTL()
}

// closeRemoved closes, until ctx ends, the room connections (served and
// dialed) of devices that are no longer members: they were admitted when
// set up and would otherwise outlive a removal.
func (plane *relay) closeRemoved(ctx context.Context) {
	tick := time.NewTicker(memberRecheck)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		type peerConn struct {
			conn   *quic.Conn
			device DeviceID
		}
		var conns []peerConn
		plane.mu.Lock()
		for conn, device := range plane.accepted {
			conns = append(conns, peerConn{conn, device})
		}
		for _, conn := range plane.clients {
			if public := peerPublic(conn.ConnectionState().TLS); len(public) != 0 {
				conns = append(conns, peerConn{conn, hex.EncodeToString(public)})
			}
		}
		plane.mu.Unlock()
		plane.current.mu.Lock()
		var closing []*quic.Conn
		for _, peer := range conns {
			if !plane.current.staysLocked(peer.device) {
				closing = append(closing, peer.conn)
			}
		}
		plane.current.mu.Unlock()
		for _, conn := range closing {
			conn.CloseWithError(1, "not a member")
		}
	}
}

// whileMembers calls stop once one of devices is no longer a member of
// current, checking until ctx ends.
func (current *network) whileMembers(ctx context.Context, stop func(), devices ...DeviceID) {
	go func() {
		tick := time.NewTicker(memberRecheck)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
			current.mu.Lock()
			members := true
			for _, device := range devices {
				members = members && current.staysLocked(device)
			}
			current.mu.Unlock()
			if !members {
				stop()
				return
			}
		}
	}()
}

func (plane *relay) serveConnection(ctx context.Context, connection *quic.Conn, device DeviceID, tag Tag) {
	defer connection.CloseWithError(0, "")
	plane.mu.Lock()
	plane.accepted[connection] = device
	plane.mu.Unlock()
	defer func() {
		plane.mu.Lock()
		delete(plane.accepted, connection)
		plane.mu.Unlock()
	}()
	if connection.ConnectionState().SupportsDatagrams.Remote {
		go plane.receiveDatagrams(connection, device, tag)
	}
	for ctx.Err() == nil {
		stream, err := connection.AcceptStream(ctx)
		if err != nil {
			return
		}
		select {
		case plane.active <- struct{}{}:
			go func() {
				defer func() { <-plane.active }()
				plane.serveFlow(ctx, stream, device, tag)
			}()
		default:
			stream.CancelRead(1)
			stream.CancelWrite(1)
		}
	}
}

func (current *network) ownsLocked(device DeviceID, address netip.Addr, ipv4 map[DeviceID]netip.Addr) bool {
	if !address.IsValid() {
		return false
	}
	if address.Is4() {
		return address == ipv4[device]
	}
	return address == current.id.DeviceIPv6(device)
}

func (plane *relay) serveFlow(ctx context.Context, stream *quic.Stream, device DeviceID, tag Tag) {
	defer stream.CancelRead(0)
	defer stream.Close()
	stream.SetDeadline(time.Now().Add(flowSetupTimeout))
	var request [37]byte
	if _, err := io.ReadFull(stream, request[:]); err != nil {
		return
	}
	if request[0] == protocolMemberRelay {
		if request == ([37]byte{protocolMemberRelay}) {
			plane.serveMemberRelay(ctx, plane.memberRelayStream(stream, tag), device, tag)
		}
		return
	}
	plane.serveFlowRequest(ctx, &relayFlow{Stream: stream}, device, tag, request)
}

func (plane *relay) serveFlowRequest(ctx context.Context, wire net.Conn, device DeviceID, tag Tag, request [37]byte) {
	plane.current.serveFlowRequest(ctx, plane.manager, wire, device, func() bool { return plane.validPeerLocked(device, tag) }, request)
}

// serveFlowRequest answers one flow request from device; validLocked (called
// with current.mu held) says the carrier still vouches for device.
func (current *network) serveFlowRequest(ctx context.Context, manager *Manager, wire net.Conn, device DeviceID, validLocked func() bool, request [37]byte) {
	source, target := readEndpoint(request[1:19]), readEndpoint(request[19:37])
	isExit := request[0] == protocolExitTCP || request[0] == protocolExitUDP
	var protocol string
	switch request[0] {
	case protocolTCP, protocolExitTCP:
		protocol = "tcp"
	case protocolUDP, protocolExitUDP:
		protocol = "udp"
	case protocolEcho:
		protocol = "icmp"
	default:
		wire.Write([]byte{0})
		return
	}
	if (protocol == "icmp" && (source.Port() != 0 || target.Port() != 0)) ||
		(protocol != "icmp" && (source.Port() == 0 || target.Port() == 0)) {
		wire.Write([]byte{0})
		return
	}
	current.mu.Lock()
	ipv4 := current.id.AllocateIPv4(current.snapshotLocked())
	targetAllowed := current.ownsLocked(current.device, target.Addr(), ipv4)
	sourceAllowed := current.ownsLocked(device, source.Addr(), ipv4) && source.Addr().BitLen() == target.Addr().BitLen()
	exitCtx := current.exitCtx
	// DNS to this exit's own address is answered here (exit_dns.go)
	dnsHere := !isExit && protocol != "icmp" && current.exitDNSTargetLocked(targetAllowed, target)
	if isExit {
		targetAllowed = exitCtx != nil && usableExitTarget(target.Addr())
		sourceAllowed = source.Addr() == current.id.DeviceIPv6(device)
	}
	allowed := current.cfg.Enabled && current.memberLocked(current.device) && validLocked() && sourceAllowed && targetAllowed
	link := current.packetLink
	exitLAN := current.cfg.AllowExitLAN
	var flow Flow
	if allowed && (link != nil || isExit || dnsHere) {
		flow = Flow{current.id.RoomID, current.packetMemberLocked(device, ipv4), source.Addr(), target, protocol}
	}
	current.mu.Unlock()
	// an exit reaches neither its host nor the host's networks unless
	// allowed (exit.go ExitTargetAllowed)
	if !allowed || (isExit && (manager.Covers(target.Addr()) || !manager.exitTargetAllowed(target.Addr(), exitLAN))) {
		wire.Write([]byte{0})
		return
	}
	dialCtx, cancel := context.WithTimeout(ctx, flowSetupTimeout)
	defer cancel()
	if link != nil && !link.admit(dialCtx, flow, isExit || dnsHere) {
		wire.Write([]byte{0})
		return
	}
	if protocol == "icmp" {
		wire.Write([]byte{1})
		return
	}
	manager.inboundMu.RLock()
	dial := manager.inbound
	manager.inboundMu.RUnlock()
	if isExit {
		exitDial := systemExitDial
		if link != nil {
			exitDial = link.dialExit
		}
		dial = func(ctx context.Context, _ string, _, _ netip.AddrPort) (net.Conn, error) { return exitDial(ctx, flow) }
		flowCtx, cancelFlow := context.WithCancel(ctx)
		stop := context.AfterFunc(exitCtx, cancelFlow)
		defer stop()
		defer cancelFlow()
		ctx = flowCtx
		if exitCtx.Err() != nil {
			return
		}
	} else if dnsHere {
		dial = func(context.Context, string, netip.AddrPort, netip.AddrPort) (net.Conn, error) {
			return manager.exitDNSConn(protocol)
		}
	} else if link != nil {
		dial = link.stack.dial
	}
	if dial == nil {
		wire.Write([]byte{0})
		return
	}
	setupCtx, stopSetup := context.WithCancel(dialCtx)
	stopFlow := context.AfterFunc(ctx, stopSetup)
	local, err := dial(setupCtx, protocol, source, target)
	stopFlow()
	stopSetup()
	cancel()
	if err != nil || local == nil {
		wire.Write([]byte{0})
		return
	}
	defer local.Close()
	if _, err := wire.Write([]byte{1}); err != nil {
		return
	}
	wire.SetDeadline(time.Time{})
	remote := wire
	switch flow := wire.(type) {
	case *relayFlow:
		flow.source, flow.target, flow.udp = source, target, protocol == "udp"
	case *memberRelayWire:
		remote = newMemberRelayFlow(flow, source, target, protocol == "udp")
	}
	Bridge(ctx, local, remote, protocol == "udp")
}

func readEndpoint(data []byte) netip.AddrPort {
	return netip.AddrPortFrom(netip.AddrFrom16([16]byte(data[:16])).Unmap(), binary.BigEndian.Uint16(data[16:]))
}

func writeEndpoint(data []byte, address netip.AddrPort) {
	value := address.Addr().As16()
	copy(data, value[:])
	binary.BigEndian.PutUint16(data[16:], address.Port())
}

// connect is this device's room connection to device, dialed when there is
// none. roomOnly: both ways through the room's node, never over a direct path.
func (plane *relay) connect(ctx context.Context, device DeviceID, tag Tag, roomOnly bool) (*quic.Conn, error) {
	key := clientKey{tag, roomOnly}
	plane.mu.Lock()
	connection := plane.clients[key]
	plane.mu.Unlock()
	if connection != nil && connection.Context().Err() == nil {
		return connection, nil
	}
	public, ok := parseDevice(device)
	if !ok {
		return nil, ErrUnreachable
	}
	var addr net.Addr = relayAddr(tag)
	if roomOnly {
		plane.current.mu.Lock()
		addr = roomOnlyAddr{tag: tag, plain: !plane.current.capableLocked(device, capRoomOnly)}
		plane.current.mu.Unlock()
	}
	connection, err := plane.transport.Dial(ctx, addr, &tls.Config{
		Certificates: []tls.Certificate{plane.cert}, NextProtos: []string{relayALPN}, InsecureSkipVerify: true,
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
	congestion.UseBBR(connection, plane.manager.bbrProfile())
	plane.mu.Lock()
	for previousKey, previous := range plane.clients {
		if previous.Context().Err() != nil {
			delete(plane.clients, previousKey)
		}
	}
	if previous := plane.clients[key]; previous != nil && previous.Context().Err() == nil {
		plane.mu.Unlock()
		connection.CloseWithError(0, "")
		return previous, nil
	}
	plane.clients[key] = connection
	plane.mu.Unlock()
	return connection, nil
}

// open starts one flow to device over a connection that keeps to this room.
func (plane *relay) open(ctx context.Context, device DeviceID, tag Tag, kind byte, source, target netip.AddrPort) (*relayFlow, error) {
	ctx, cancel := context.WithTimeout(ctx, flowSetupTimeout)
	defer cancel()
	connection, err := plane.connect(ctx, device, tag, true)
	if err != nil {
		return nil, err
	}
	stream, err := connection.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	plane.rides(stream)
	return openFlowStream(ctx, stream, kind, source, target)
}

// openFlowStream sends a flow request on a fresh stream and waits for the
// acceptance byte; ctx bounds the setup.
func openFlowStream(ctx context.Context, stream *quic.Stream, kind byte, source, target netip.AddrPort) (*relayFlow, error) {
	flow := &relayFlow{Stream: stream, source: source, target: target, udp: kind == protocolUDP || kind == protocolExitUDP}
	abort := func() {
		stream.CancelRead(0)
		stream.CancelWrite(0)
	}
	stop := context.AfterFunc(ctx, abort)
	defer stop()
	fail := func(err error) (*relayFlow, error) {
		abort()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, err
	}
	deadline, _ := ctx.Deadline()
	stream.SetDeadline(deadline)
	var request [37]byte
	request[0] = kind
	writeEndpoint(request[1:19], source)
	writeEndpoint(request[19:37], target)
	if _, err := stream.Write(request[:]); err != nil {
		return fail(err)
	}
	var reply [1]byte
	if _, err := io.ReadFull(stream, reply[:]); err != nil || reply[0] != 1 {
		return fail(ErrUnreachable)
	}
	if !stop() || ctx.Err() != nil {
		return fail(ErrUnreachable)
	}
	stream.SetDeadline(time.Time{})
	return flow, nil
}

// presenceTTL: how old a member's last presence on this plane may be for it
// to count as present: a node room's presences are sparse (sync.go); a
// public plane keeps the shorter onlineTTL (its own presence pacing).
func (plane *relay) presenceTTL() time.Duration {
	if plane.public {
		return onlineTTL
	}
	return presenceTTL
}
