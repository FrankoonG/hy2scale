package mesh

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"io"
	"net"
	"net/netip"
	"slices"
	"time"

	quic "github.com/apernet/quic-go"
)

const memberRelayALPN = "hy2scale-overlay-member-relay/1"
const maxMemberRelayRoute = 8

// openMemberExit opens an exit flow over route's members. roomOnly: the path
// names this room's node, so the first hop goes through it.
func (plane *relay) openMemberExit(ctx context.Context, route []DeviceID, roomOnly bool, protocol string, sourcePort uint16, target netip.AddrPort) (net.Conn, error) {
	var kind byte
	switch protocol {
	case "tcp":
		kind = protocolExitTCP
	case "udp":
		kind = protocolExitUDP
	default:
		return nil, net.UnknownNetworkError(protocol)
	}
	current := plane.current
	if !usableExitTarget(target.Addr()) || target.Port() == 0 || sourcePort == 0 || plane.manager.Covers(target.Addr()) {
		return nil, ErrUnreachable
	}
	path, err := encodeMemberRelayRoute(current.device, route)
	if err != nil {
		return nil, err
	}
	current.mu.Lock()
	first := plane.presence[route[0]].tag
	sourceAddr := current.id.DeviceIPv6(current.device)
	valid := current.cfg.Enabled && current.rooms[plane.roomID] == plane && sourceAddr.IsValid()
	for index, device := range route {
		record := current.records[device]
		permitted := record.Relay.Value == "true"
		if index == len(route)-1 {
			permitted = record.Exit.Value == "true"
		}
		valid = valid && permitted && plane.validPeerLocked(device, plane.presence[device].tag)
	}
	current.mu.Unlock()
	if !valid {
		return nil, ErrUnreachable
	}

	ctx, cancel := context.WithTimeout(ctx, flowSetupTimeout)
	defer cancel()
	root, err := plane.beginMemberRelay(ctx, route[0], first, roomOnly)
	if err != nil {
		return nil, err
	}
	opened := false
	defer func() {
		if !opened {
			root.abort()
		}
	}()
	stop := context.AfterFunc(ctx, root.abort)
	defer stop()
	var wire net.Conn = root
	var layer *memberRelayWire
	for _, device := range route {
		public, _ := parseDevice(device)
		layer = &memberRelayWire{Conn: tls.Client(wire, &tls.Config{
			Certificates: []tls.Certificate{plane.cert}, NextProtos: []string{memberRelayALPN}, MinVersion: tls.VersionTLS13, InsecureSkipVerify: true,
			VerifyConnection: func(state tls.ConnectionState) error {
				if state.NegotiatedProtocol != memberRelayALPN || !bytes.Equal(public, peerPublic(state)) {
					return ErrUnreachable
				}
				return nil
			},
		}), root: root}
		if _, err := layer.Write(path); err != nil {
			return nil, err
		}
		wire = layer
		if device != route[len(route)-1] && !memberRelayAccepted(layer) {
			return nil, ErrUnreachable
		}
	}
	source := netip.AddrPortFrom(sourceAddr, sourcePort)
	var request [37]byte
	request[0] = kind
	writeEndpoint(request[1:19], source)
	writeEndpoint(request[19:37], target)
	if _, err := layer.Write(request[:]); err != nil {
		return nil, err
	}
	if !memberRelayAccepted(layer) || !stop() || ctx.Err() != nil {
		return nil, ErrUnreachable
	}
	root.SetDeadline(time.Time{})
	opened = true
	return newMemberRelayFlow(layer, source, target, kind == protocolExitUDP), nil
}

func memberRelayAccepted(wire net.Conn) bool {
	var reply [1]byte
	_, err := io.ReadFull(wire, reply[:])
	return err == nil && reply[0] == 1
}

func encodeMemberRelayRoute(origin DeviceID, route []DeviceID) ([]byte, error) {
	if len(route) < 2 || len(route) > maxMemberRelayRoute {
		return nil, ErrUnreachable
	}
	seen := map[DeviceID]bool{origin: true}
	encoded := make([]byte, 1, 1+len(route)*ed25519.PublicKeySize)
	encoded[0] = byte(len(route))
	for _, device := range route {
		public, ok := parseDevice(device)
		if !ok || seen[device] {
			return nil, ErrUnreachable
		}
		seen[device] = true
		encoded = append(encoded, public...)
	}
	return encoded, nil
}

func readMemberRelayRoute(wire net.Conn, origin DeviceID) ([]DeviceID, error) {
	var count [1]byte
	if _, err := io.ReadFull(wire, count[:]); err != nil || count[0] < 2 || count[0] > maxMemberRelayRoute {
		return nil, ErrUnreachable
	}
	var public [ed25519.PublicKeySize]byte
	seen := map[DeviceID]bool{origin: true}
	route := make([]DeviceID, count[0])
	for index := range route {
		if _, err := io.ReadFull(wire, public[:]); err != nil {
			return nil, err
		}
		device := hex.EncodeToString(public[:])
		if seen[device] {
			return nil, ErrUnreachable
		}
		seen[device] = true
		route[index] = device
	}
	return route, nil
}

func (plane *relay) serveMemberRelay(ctx context.Context, root *memberRelayStream, sender DeviceID, senderTag Tag) {
	current := plane.current
	var origin DeviceID
	secure := tls.Server(root, &tls.Config{
		Certificates: []tls.Certificate{plane.cert}, NextProtos: []string{memberRelayALPN}, MinVersion: tls.VersionTLS13,
		ClientAuth: tls.RequireAnyClientCert, SessionTicketsDisabled: true,
		VerifyConnection: func(state tls.ConnectionState) error {
			public := peerPublic(state)
			if len(public) == 0 || state.NegotiatedProtocol != memberRelayALPN {
				return ErrUnreachable
			}
			origin = hex.EncodeToString(public)
			current.mu.Lock()
			defer current.mu.Unlock()
			if origin == current.device || !plane.validPeerLocked(origin, plane.presence[origin].tag) {
				return ErrUnreachable
			}
			return nil
		},
	})
	if err := secure.HandshakeContext(ctx); err != nil {
		return
	}
	wire := &memberRelayWire{Conn: secure, root: root}
	route, err := readMemberRelayRoute(wire, origin)
	if err != nil {
		return
	}
	index := slices.Index(route, current.device)
	if index < 0 || (index == 0 && sender != origin) || (index > 0 && sender != route[index-1]) {
		return
	}
	current.mu.Lock()
	originTag := plane.presence[origin].tag
	valid := plane.validPeerLocked(sender, senderTag) && plane.validPeerLocked(origin, originTag)
	if index == len(route)-1 {
		current.mu.Unlock()
		if !valid {
			return
		}
		var request [37]byte
		if _, err := io.ReadFull(wire, request[:]); err == nil && (request[0] == protocolExitTCP || request[0] == protocolExitUDP) {
			// the flow ends when the origin or the relay before it leaves
			flowCtx, cancelFlow := context.WithCancel(ctx)
			defer cancelFlow()
			current.whileMembers(flowCtx, func() { cancelFlow(); root.abort() }, origin, sender)
			plane.serveFlowRequest(flowCtx, wire, origin, originTag, request)
		}
		return
	}
	next := route[index+1]
	nextTag := plane.presence[next].tag
	permission := current.relayCtx
	nextAllowed := current.records[next].Relay.Value == "true"
	if index+1 == len(route)-1 {
		nextAllowed = current.records[next].Exit.Value == "true"
	}
	valid = valid && plane.validPeerLocked(next, nextTag) && nextAllowed && permission != nil && permission.Err() == nil
	current.mu.Unlock()
	if !valid {
		return
	}
	flowCtx, cancelFlow := context.WithCancel(ctx)
	defer cancelFlow()
	stopPermission := context.AfterFunc(permission, func() { cancelFlow(); root.abort() })
	defer stopPermission()
	// the relayed stream ends when the origin, the previous or the next member leaves
	current.whileMembers(flowCtx, func() { cancelFlow(); root.abort() }, origin, sender, next)
	setup, cancelSetup := context.WithTimeout(flowCtx, flowSetupTimeout)
	downstream, err := plane.beginMemberRelay(setup, next, nextTag, false)
	cancelSetup()
	if err != nil {
		return
	}
	defer downstream.Close()
	stopDownstream := context.AfterFunc(flowCtx, downstream.abort)
	defer stopDownstream()
	if flowCtx.Err() != nil || permission.Err() != nil {
		return
	}
	if _, err := wire.Write([]byte{1}); err != nil {
		return
	}
	root.SetDeadline(time.Time{})
	downstream.SetDeadline(time.Time{})
	Bridge(flowCtx, wire, downstream, false)
}

func (plane *relay) beginMemberRelay(ctx context.Context, device DeviceID, tag Tag, roomOnly bool) (*memberRelayStream, error) {
	if !plane.validPeer(device, tag) {
		return nil, ErrUnreachable
	}
	connection, err := plane.connect(ctx, device, tag, roomOnly)
	if err != nil {
		return nil, err
	}
	public, _ := parseDevice(device)
	if !bytes.Equal(public, peerPublic(connection.ConnectionState().TLS)) {
		return nil, ErrUnreachable
	}
	stream, err := connection.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	plane.rides(stream)
	root := plane.memberRelayStream(stream, tag)
	deadline, _ := ctx.Deadline()
	root.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, root.abort)
	defer stop()
	request := [37]byte{protocolMemberRelay}
	if _, err := root.Write(request[:]); err != nil || !stop() || ctx.Err() != nil {
		root.abort()
		return nil, ErrUnreachable
	}
	return root, nil
}

func (plane *relay) memberRelayStream(stream *quic.Stream, tag Tag) *memberRelayStream {
	return &memberRelayStream{Stream: stream, local: relayAddr(plane.packets.stream.Tag()), remote: relayAddr(tag)}
}
