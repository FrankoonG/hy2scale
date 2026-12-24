package mesh

import (
	"encoding/binary"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	quic "github.com/apernet/quic-go"
)

// Member relays carry the member link's packets in one of two ways
// (Config.MemberRelay):
//
//   - forward (the default): the relay passes each envelope on over a line
//     (a direct path or a room) as it is; only the two ends' connection
//     controls congestion.
//   - terminate: each hop rides the member link connection of that hop's
//     two members, as QUIC datagrams. Every hop is then paced by its own
//     connection's controller, so a pair's congestion setting applies to the
//     hop between them (congestion.go). The two ends' connection still
//     carries the content end to end; a relay sees envelopes, not content.
//
// The sender of each hop decides: it terminates the hop when its own mode is
// terminate, the next member announced it can receive such hops, and the
// connection to it runs over a direct path or a room (never over a member
// relay itself). Otherwise the hop is forwarded. A member therefore relays
// in its own mode whatever the previous hop used, and members without the
// capability (older versions) only ever see forwarded hops.

const (
	MemberRelayForward   = "forward"
	MemberRelayTerminate = "terminate"

	capRelayTerminate = "relay-terminate" // announced: receives terminated hops

	// A hop datagram: [hopDatagram][id 4][index][count][fragment]. Raw IP
	// packets on the link start with 0x4_ or 0x6_; older members drop it.
	hopDatagram   = 0x01
	hopHeader     = 7
	hopQueueLen   = 256 // envelopes waiting per next member; more are dropped
	hopIdle       = 30 * time.Second
	hopReassembly = 2 * time.Second
	hopPending    = 64 // envelopes being reassembled per member
	// an envelope is a link packet with a relay header (a few KB at most):
	// bounds on its fragments and on the bytes held for reassembly
	hopMaxParts     = 16
	hopPendingBytes = 256 << 10
)

func validMemberRelay(mode string) bool {
	return mode == "" || mode == MemberRelayForward || mode == MemberRelayTerminate
}

func (manager *Manager) memberRelayMode() string {
	if mode := manager.relayMode.Load(); mode != nil && *mode != "" {
		return *mode
	}
	return MemberRelayForward
}

// noteCapsLocked records the capabilities device announced at millis (a
// newer announcement only; current.mu held).
func (current *network) noteCapsLocked(device DeviceID, caps []string, millis int64) {
	if previous, ok := current.caps[device]; ok && previous.time >= millis {
		return
	}
	if current.caps == nil {
		current.caps = make(map[DeviceID]memberCaps)
	}
	if len(caps) > 16 {
		caps = caps[:16]
	}
	current.caps[device] = memberCaps{list: slices.Clone(caps), time: millis}
}

type memberCaps struct {
	list []string
	time int64
}

func (current *network) capableLocked(device DeviceID, capability string) bool {
	return slices.Contains(current.caps[device].list, capability)
}

// terminateHop: the hop to next is terminated (see above); dial: start a
// connection to next when there is none (the hop is forwarded meanwhile).
func (link *memberLink) terminateHop(next DeviceID, room string, dial bool) bool {
	if room != "" || link.manager.memberRelayMode() != MemberRelayTerminate {
		return false
	}
	link.current.mu.Lock()
	ok := link.peerAllowedLocked(next) && link.current.capableLocked(next, capRelayTerminate)
	link.current.mu.Unlock()
	if !ok {
		return false
	}
	link.steer.mu.Lock()
	chosen := ""
	if dest := link.steer.dests[next]; dest != nil {
		chosen = dest.chosen
	}
	link.steer.mu.Unlock()
	if kind := routeKind(chosen); kind == RouteMember || kind == RouteCustom {
		return false
	}
	link.mu.Lock()
	conn := link.preferredLocked(next)
	link.mu.Unlock()
	if conn == nil {
		if dial {
			go link.connect(link.ctx, next)
		}
		return false
	}
	return conn.conn.ConnectionState().SupportsDatagrams.Remote
}

// sendHop sends env to the next member of a relayed route: a relay
// envelope over that hop's connection when terminated, else over a line.
func (link *memberLink) sendHop(next DeviceID, room string, env []byte) bool {
	if len(env) != 0 && (env[0] == envForward || env[0] == envForwarded) && link.terminateHop(next, room, true) {
		link.queueHop(next, env)
		return true // queued or dropped like a full router queue: no other line
	}
	if link.sendLine(next, room, env) {
		return true
	}
	if room != "" {
		return false
	}
	// no other line, and the direct path is not verified (it was idle until
	// now): over it all the same while it is not known to be bad. The packet
	// may be the only one (a discovery datagram, a probe).
	path, remote, _ := link.direct(next)
	if path == nil {
		return false
	}
	path.mu.Lock()
	healthy := path.healthyLocked(time.Now())
	path.mu.Unlock()
	return healthy && link.writeDirect(path, remote, next, env, false)
}

type hopSender struct {
	queue chan []byte
	id    atomic.Uint32
}

func (link *memberLink) queueHop(next DeviceID, env []byte) {
	link.mu.Lock()
	sender := link.hops[next]
	if sender == nil {
		if link.hops == nil {
			link.hops = make(map[DeviceID]*hopSender)
		}
		sender = &hopSender{queue: make(chan []byte, hopQueueLen)}
		link.hops[next] = sender
		go link.runHop(next, sender)
	}
	link.mu.Unlock()
	select {
	case sender.queue <- slices.Clone(env):
	default:
	}
}

// runHop sends the envelopes queued for next over its connection.
func (link *memberLink) runHop(next DeviceID, sender *hopSender) {
	idle := time.NewTimer(hopIdle)
	defer idle.Stop()
	for {
		select {
		case <-link.ctx.Done():
			return
		case <-idle.C:
			link.mu.Lock()
			if len(sender.queue) == 0 {
				delete(link.hops, next)
				link.mu.Unlock()
				return
			}
			link.mu.Unlock()
			idle.Reset(hopIdle)
		case env := <-sender.queue:
			idle.Reset(hopIdle)
			link.mu.Lock()
			conn := link.preferredLocked(next)
			link.mu.Unlock()
			if conn != nil {
				conn.sendHopDatagram(env, sender.id.Add(1))
			}
		}
	}
}

// sendHopDatagram sends env as one or more hop datagrams (blocking while the
// connection's datagram queue is full: its controller paces the hop).
func (conn *linkConn) sendHopDatagram(env []byte, id uint32) {
	conn.use()
	conn.sendParts(hopDatagram, env, id, hopMaxParts)
}

// sendParts sends env in as few datagrams of kind as carry it, at most most.
func (conn *linkConn) sendParts(kind byte, env []byte, id uint32, most int) {
	limit := int(conn.hopLimit.Load())
	if limit == 0 || len(env)+hopHeader <= limit {
		err := conn.conn.SendDatagram(hopFrame(kind, id, 0, 1, env))
		var tooLarge *quic.DatagramTooLargeError
		if !errors.As(err, &tooLarge) {
			return
		}
		limit = int(tooLarge.MaxDatagramPayloadSize)
		conn.hopLimit.Store(int64(limit))
	}
	size := limit - hopHeader
	if size <= 0 {
		return
	}
	count := (len(env) + size - 1) / size
	if count > most {
		return
	}
	for index := range count {
		piece := env[index*size : min(len(env), (index+1)*size)]
		if conn.conn.SendDatagram(hopFrame(kind, id, index, count, piece)) != nil {
			return
		}
	}
}

func hopFrame(kind byte, id uint32, index, count int, piece []byte) []byte {
	frame := make([]byte, hopHeader, hopHeader+len(piece))
	frame[0] = kind
	binary.BigEndian.PutUint32(frame[1:], id)
	frame[5], frame[6] = byte(index), byte(count)
	return append(frame, piece...)
}

// hopAssemblies holds one hopAssembler per sending member: its bounds hold
// for a member whatever the number of its connections (a sender numbers its
// hop envelopes per next member, not per connection).
type hopAssemblies struct {
	parts, pending int // the most pieces of one, and the most being joined
	mu             sync.Mutex
	member         map[DeviceID]*hopAssembler
}

// add takes one hop datagram from device; returns the envelope once complete.
func (all *hopAssemblies) add(device DeviceID, frame []byte, now time.Time) []byte {
	if len(frame) > hopHeader && frame[5] == 0 && frame[6] == 1 {
		return frame[hopHeader:] // whole: nothing held
	}
	all.mu.Lock()
	defer all.mu.Unlock()
	asm := all.member[device]
	if asm == nil {
		if all.member == nil {
			all.member = make(map[DeviceID]*hopAssembler)
		}
		for other, idle := range all.member {
			if len(idle.pending) == 0 {
				delete(all.member, other)
			}
		}
		asm = &hopAssembler{most: all.parts, room: all.pending}
		all.member[device] = asm
	}
	return asm.add(frame, now)
}

// hopAssembler joins the fragments of hop datagrams from one member.
type hopAssembler struct {
	most, room int // hopAssemblies.parts, pending
	pending    map[uint32]*hopParts
	bytes      int // held in pending
}

type hopParts struct {
	parts [][]byte
	got   int
	bytes int
	at    time.Time
}

func (asm *hopAssembler) drop(id uint32) {
	asm.bytes -= asm.pending[id].bytes
	delete(asm.pending, id)
}

// add takes one hop datagram; returns the envelope once complete.
func (asm *hopAssembler) add(frame []byte, now time.Time) []byte {
	if len(frame) <= hopHeader {
		return nil
	}
	id, index, count := binary.BigEndian.Uint32(frame[1:]), int(frame[5]), int(frame[6])
	piece := frame[hopHeader:]
	if count == 0 || index >= count || count > asm.most {
		return nil
	}
	if count == 1 {
		return piece
	}
	if asm.pending == nil {
		asm.pending = make(map[uint32]*hopParts)
	}
	for key, parts := range asm.pending {
		if now.Sub(parts.at) > hopReassembly {
			asm.drop(key)
		}
	}
	parts := asm.pending[id]
	if parts == nil {
		if len(asm.pending) >= asm.room {
			return nil
		}
		parts = &hopParts{parts: make([][]byte, count), at: now}
		asm.pending[id] = parts
	}
	if len(parts.parts) != count || parts.parts[index] != nil || asm.bytes+len(piece) > hopPendingBytes {
		return nil
	}
	parts.parts[index] = slices.Clone(piece)
	parts.got++
	parts.bytes += len(piece)
	asm.bytes += len(piece)
	if parts.got < count {
		return nil
	}
	asm.drop(id)
	var env []byte
	for _, part := range parts.parts {
		env = append(env, part...)
	}
	return env
}

// relayInfo: for a relayed route of device, the relay way this device uses
// for its first hop now and how it sends on that hop ("" when the route is
// not relayed or the hop is forwarded).
func (link *memberLink) relayInfo(device DeviceID, route string) (relay, hop string) {
	kind := routeKind(route)
	if kind != RouteMember && kind != RouteCustom {
		return "", ""
	}
	var next DeviceID
	var room string
	link.current.mu.Lock()
	for _, candidate := range link.routesLocked(device) {
		if candidate.id == route && len(candidate.via) != 0 {
			next, room = candidate.via[0], candidate.room
		}
	}
	link.current.mu.Unlock()
	if next == "" || !link.terminateHop(next, room, false) {
		return MemberRelayForward, ""
	}
	link.mu.Lock()
	conn := link.preferredLocked(next)
	link.mu.Unlock()
	if conn != nil {
		if mode := conn.cc.Load(); mode != nil {
			hop = *mode
		}
	}
	return MemberRelayTerminate, hop
}

// SetMemberRelay saves and applies the way this device relays and sends
// over member relays (forward or terminate).
func (controller *Controller) SetMemberRelay(mode string) error {
	if err := controller.ready(); err != nil {
		return err
	}
	if !validMemberRelay(mode) {
		return controlError(ControlBadRequest, "member relay must be forward or terminate")
	}
	controller.mu.Lock()
	defer controller.mu.Unlock()
	return controller.edit(func(target *Config) error {
		target.MemberRelay = mode
		return nil
	})
}

// MemberRelay is the way this device relays and sends over member relays.
func (controller *Controller) MemberRelay() string {
	if controller == nil || controller.manager == nil {
		return MemberRelayForward
	}
	return controller.manager.memberRelayMode()
}
