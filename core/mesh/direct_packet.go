package mesh

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"
)

const (
	directData = iota
	directProbe
	directAck
	directControl
	directRoom      // a packet of the signalling room's own QUIC
	directRetire    // rotation: the sender asks to retire this path (direct_rotate.go)
	directRetireAck // rotation: the receiver retires it too
	// The listener takes its remote address only through a challenge: a
	// probe from an address the initiator signalled is answered with the
	// probe and a fresh challenge to that address; the initiator proves it
	// received it (only for one of its own outstanding probes), and the
	// address the proof comes from, the one challenged, is adopted. A probe
	// replayed from elsewhere, or a proof moved to another address, adopts
	// nothing.
	directChallenge // listener → initiator: probe (16) + challenge (16)
	directProof     // initiator → listener: challenge (16)
	directGone      // the sender ends this path: its network was turned off, or its program ends
	directLost      = 3 * time.Second
)

const (
	directChallengeTTL = 10 * time.Second
	directChallenges   = 4 // sources challenged at once
)

// Probe cadence by role: a path carrying data is probed often so a silent
// failure moves traffic to the standby within about a second; the chosen but
// idle path less; a standby path only often enough to keep its NAT mapping.
const (
	directProbeData = 250 * time.Millisecond
	// idle (chosen, no data): every directProbeIdle to directProbeIdleMax,
	// sparse like a QUIC connection's keepalives
	directProbeIdle     = 14500 * time.Millisecond
	directProbeIdleMax  = 15500 * time.Millisecond
	directProbeRecover  = time.Second                        // a degraded path the steering wants back
	directRecoverStep   = 10 * time.Second                   // its pace doubles every step
	directRecoverForget = 5 * time.Minute                    // sound this long: the next episode starts fast again (a path flipping between degraded and sound keeps its back-off)
	directControlSize   = 63                                 // the path's own control datagrams: 63 or 64 bytes
	directSeenTTL       = 2*directProbeIdleMax + time.Second // an idle path counts as seen this long after an answer
	directProbeStandby  = 15 * time.Second
	directDataRecent    = 2 * time.Second  // data written within: the data cadence
	directPickRecent    = 20 * time.Second // chosen within: the idle cadence, else standby
	directDataSize      = 200              // smaller writes (keepalives, acks) do not count as data
	directMissed        = 4                // probes unanswered: the path is lost (after directLost at least)
	directPaths         = 2                // paths kept per member: a primary and a standby
	directNonces        = 8
)

// directPath is a punched UDP path to one member. It belongs to the network's
// member link, not to the room that signalled it, so closing or rotating that
// room leaves it up. local and tag are the two room tags of the punch and bind
// its AEAD; plane and roomTag are the room whose own QUIC and member-help
// frames may also use it, rebound to a newer room when that one is gone.
type directPath struct {
	idleGap     time.Duration // the next idle probe's gap (mu)
	recoverFrom time.Time     // degraded and wanted back since (recoveryLocked; mu)
	healthyFrom time.Time     // not degraded since (mu)
	link        *memberLink
	device      DeviceID
	local, tag  Tag
	plane       *relay
	roomTag     Tag
	public      bool // signalled through public rendezvous: ends when the device turns it off
	socket      net.PacketConn
	aead        cipher.AEAD
	done        chan struct{}
	mu          sync.Mutex
	remote      net.Addr
	ack         time.Time
	latency     time.Duration
	probes      [directNonces]directNonce
	next        int
	sent        time.Time // last probe
	ackedSent   time.Time // send time of the latest acknowledged probe
	picked      time.Time // last chosen for a write
	data        time.Time // last data-sized write
	received    time.Time // last data-sized packet from the peer
	wanted      time.Time // a write wanted it while unverified: probe it fast
	dataFailure time.Time
	health      healthTrack
	rotation    pathRotation
	// listener: the initiator's signalled addresses (its remote is one of
	// them) and the challenges sent while it has none
	allowed    []netip.Addr
	challenges [directChallenges]directChallengeSent
	gone       bool // the peer said it leaves (directGone)
}

type directNonce struct {
	value [16]byte
	at    time.Time
}

type directChallengeSent struct {
	from  string
	value [16]byte
	at    time.Time
}

// installDirect starts the initiator's punched path; rotatable: both NATs
// keep their port per destination, so this side may rotate it.
func (link *memberLink) installDirect(plane *relay, device DeviceID, local, tag Tag, socket net.PacketConn, remote net.Addr, release func(), key [32]byte, rotatable bool) {
	link.startDirect(plane, device, local, tag, socket, remote, release, key, rotatable, nil)
}

// listenDirect starts the target's side of a punched path: its remote is
// one of allowed (the initiator's signalled addresses), taken through a
// challenge.
func (link *memberLink) listenDirect(plane *relay, device DeviceID, local, tag Tag, socket net.PacketConn, key [32]byte, allowed []netip.Addr) <-chan struct{} {
	return link.startDirect(plane, device, local, tag, socket, nil, nil, key, false, allowed)
}

func (link *memberLink) startDirect(plane *relay, device DeviceID, local, tag Tag, socket net.PacketConn, remote net.Addr, release func(), key [32]byte, rotatable bool, allowed []netip.Addr) <-chan struct{} {
	block, _ := aes.NewCipher(key[:])
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		panic(err)
	}
	path := &directPath{link: link, device: device, local: local, tag: tag, plane: plane, roomTag: tag, public: plane != nil && plane.public, socket: socket, aead: aead, remote: remote, done: make(chan struct{}),
		rotation: newPathRotation(rotatable), allowed: allowed}
	link.mu.Lock()
	accepted := link.ctx.Err() == nil && device != "" && len(link.paths[device]) < 4 && len(link.paths) < 128
	if accepted {
		link.paths[device] = append(link.paths[device], path)
		link.pathWorkers.Add(1)
		// a path punched again after one that kept failing (lost to loss,
		// re-punched) goes on with its back-off: no fast probing per punch
		if kept, ok := link.backoff[device]; ok && time.Since(kept.ended) < directRecoverForget {
			path.recoverFrom = kept.from
		}
	}
	link.mu.Unlock()
	if !accepted {
		socket.Close()
		if release != nil {
			release()
		}
		close(path.done)
		return path.done
	}
	go path.run(release)
	return path.done
}

// intervalLocked is the probe cadence for the path's current role.
func (path *directPath) intervalLocked(now time.Time) time.Duration {
	if !path.health.degraded {
		if path.healthyFrom.IsZero() {
			path.healthyFrom = now
		}
		if now.Sub(path.healthyFrom) >= directRecoverForget {
			path.recoverFrom = time.Time{} // a later episode is probed fast again
		}
	} else {
		path.healthyFrom = time.Time{}
	}
	switch {
	case path.ack.IsZero() || now.Sub(path.data) < directDataRecent || now.Sub(path.received) < directDataRecent ||
		now.Sub(path.wanted) < directDataRecent && path.recoverFrom.IsZero():
		// (a path recently degraded is not probed fast because a write wanted
		// it: its back-off lasts until it has been sound a while)
		return directProbeData
	case path.health.degraded && now.Sub(path.picked) < directPickRecent && path.recoveryLocked(now) < directProbeIdle:
		// degraded and wanted back: probed often enough to judge its
		// recovery at first, less and less often after (recoveryLocked)
		return path.recoveryLocked(now)
	case now.Sub(path.picked) < directPickRecent:
		return directProbeIdle
	default:
		return directProbeStandby
	}
}

// missedLocked counts the probes sent since the latest acknowledged one.
func (path *directPath) missedLocked() int {
	missed := 0
	for _, probe := range path.probes {
		if !probe.at.IsZero() && probe.at.After(path.ackedSent) {
			missed++
		}
	}
	return missed
}

// aliveLocked: acknowledged, and not yet given up on.
func (path *directPath) aliveLocked(now time.Time) bool {
	return path.remote != nil && !path.ack.IsZero() &&
		!(path.missedLocked() >= directMissed && now.Sub(path.ack) >= directLost)
}

// healthyLocked: answering its probes now. A silent primary stops being
// healthy after about a second of data cadence; RTT is allowed for.
func (path *directPath) healthyLocked(now time.Time) bool {
	if !path.aliveLocked(now) {
		return false
	}
	// overdue: probes past their answer time (RTT allowed for) and unanswered.
	// At most one: a silent path carrying data turns unhealthy within about a
	// second; a standby turned primary is judged by its fresh probes, not by
	// the age of its last (slow cadence) answer.
	grace := max(400*time.Millisecond, 2*path.latency)
	overdue := 0
	for _, probe := range path.probes {
		if !probe.at.IsZero() && probe.at.After(path.ackedSent) && now.Sub(probe.at) > grace {
			overdue++
		}
	}
	return overdue <= 1
}

// verifiedLocked: answering at the fast cadence now — a path writes carry
// data on. A slowly probed path (standby, or idle) is not verified until a
// fast probe it gets when wanted is answered, one round trip later.
func (path *directPath) verifiedLocked(now time.Time) bool {
	if !path.healthyLocked(now) {
		return false
	}
	// answered recently: at the data cadence within a second, at the idle
	// cadence within its period; a standby's slow answers are too old
	limit := max(time.Second, 3*path.latency)
	if path.intervalLocked(now) == directProbeIdle {
		limit = max(2*directProbeIdleMax+time.Second, 3*path.latency)
	}
	return now.Sub(path.ack) < limit
}

func (path *directPath) run(release func()) {
	link := path.link
	defer link.pathWorkers.Done()
	defer close(path.done)
	if release != nil {
		defer release()
	}
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		path.readLoop()
	}()
	defer func() {
		path.socket.Close()
		<-readDone
		path.mu.Lock()
		from := path.recoverFrom
		if !from.IsZero() && !path.healthyFrom.IsZero() && time.Since(path.healthyFrom) >= directRecoverForget {
			from = time.Time{}
		}
		path.mu.Unlock()
		link.mu.Lock()
		link.keepBackoffLocked(path.device, from, time.Now())
		for index, item := range link.paths[path.device] {
			if item == path {
				paths := link.paths[path.device]
				link.paths[path.device] = append(paths[:index], paths[index+1:]...)
				break
			}
		}
		if len(link.paths[path.device]) == 0 {
			delete(link.paths, path.device)
		}
		link.mu.Unlock()
	}()
	// the loop wakes at random moments around directProbeData: the path's
	// probes keep no beat an observer could pick out
	tick := time.NewTimer(directProbeData)
	defer tick.Stop()
	started := time.Now()
	for {
		now := time.Now()
		path.mu.Lock()
		ack, remote, public, gone := path.ack, path.remote, path.public, path.gone
		lost := !ack.IsZero() && !path.aliveLocked(now)
		var probe []byte
		interval := path.intervalLocked(now)
		if interval == directProbeIdle {
			if path.idleGap == 0 {
				path.idleGap = durationBetween(directProbeIdle, directProbeIdleMax)
			}
			interval = path.idleGap
		}
		if remote != nil && now.Sub(path.sent) >= interval {
			path.idleGap = 0
			slot := &path.probes[path.next]
			path.next = (path.next + 1) % directNonces
			if !slot.at.IsZero() && !path.ack.IsZero() {
				path.health.lost(now) // its probe of a round ago went unanswered
			}
			rand.Read(slot.value[:])
			slot.at, path.sent = now, now
			probe = slot.value[:]
		}
		path.mu.Unlock()
		if (ack.IsZero() && now.Sub(started) >= 10*time.Second) || lost || gone || path.retireDue(now) {
			return
		}
		if !link.peerAllowed(path.device) || public && !link.manager.publicActive() {
			path.leave() // ended here (the network turned off): the peer would go on
			return
		}
		if probe != nil {
			path.write(remote, directProbe, probe)
		}
		select {
		case <-link.ctx.Done():
			path.leave()
			return
		case <-readDone:
			return
		case <-tick.C:
			tick.Reset(durationBetween(directProbeData*3/5, directProbeData*7/5))
		}
	}
}

func directAAD(sender, recipient Tag) []byte {
	return append(append([]byte(domain+"direct/"), sender[:]...), recipient[:]...)
}

// write sends one packet of kind: [kind][data][padding][padding length 2],
// sealed. Data (member-link envelopes, room QUIC packets) and control frames
// go as they are, like a QUIC connection's; the path's own probes, answers,
// challenges, proofs and retirements take one of two acknowledgement-like
// datagram lengths (directControlSize).
func (path *directPath) write(remote net.Addr, kind byte, data []byte) error {
	// the path's own control packets take one of two lengths, like a QUIC
	// acknowledgement's datagram; data under that length (a keepalive, an
	// acknowledgement) is raised to the same two
	target := directControlSize + randomBelow(2)
	pad := max(0, target-(path.aead.Overhead()+1+len(data)+2))
	switch kind {
	case directData, directRoom, directControl:
		if path.aead.Overhead()+1+len(data)+2 >= directControlSize {
			pad = 0
		}
	}
	return path.writePadded(remote, kind, data, pad)
}

func (path *directPath) writePadded(remote net.Addr, kind byte, data []byte, pad int) error {
	plain := make([]byte, 1+len(data)+pad+2)
	plain[0] = kind
	copy(plain[1:], data)
	rand.Read(plain[1+len(data) : 1+len(data)+pad])
	binary.BigEndian.PutUint16(plain[len(plain)-2:], uint16(pad))
	body := path.aead.Seal(nil, nil, plain, directAAD(path.local, path.tag))
	_, err := path.socket.WriteTo(body, remote)
	return err
}

// directUnpad: kind and data of an opened packet (ok false when malformed).
func directUnpad(plain []byte) (byte, []byte, bool) {
	if len(plain) < 3 {
		return 0, nil, false
	}
	pad := int(binary.BigEndian.Uint16(plain[len(plain)-2:]))
	if 1+pad+2 > len(plain) {
		return 0, nil, false
	}
	return plain[0], plain[1 : len(plain)-2-pad], true
}

func (path *directPath) writeData(remote net.Addr, kind byte, data []byte, canRelay bool) bool {
	now := time.Now()
	path.mu.Lock()
	inCooldown := now.Sub(path.dataFailure) < directLost
	path.picked = now
	if len(data) >= directDataSize {
		path.data = now
	}
	path.health.load(now, len(data))
	path.mu.Unlock()
	if canRelay && inCooldown {
		return false
	}
	err := path.write(remote, kind, data)
	path.mu.Lock()
	if err != nil {
		path.dataFailure = time.Now()
	} else if len(data) >= directDataSize && time.Since(path.dataFailure) >= directLost || !canRelay { // small writes passing prove nothing about data
		path.dataFailure = time.Time{}
	}
	path.mu.Unlock()
	return err == nil
}

// leave tells the peer that this side is going, so that it does not count as
// online until its last answer is old. Twice: one may be lost.
func (path *directPath) leave() {
	path.mu.Lock()
	remote, told := path.remote, !path.ack.IsZero() && !path.gone
	path.mu.Unlock()
	if remote != nil && told {
		path.write(remote, directGone, nil)
		path.write(remote, directGone, nil)
	}
}

func (path *directPath) readLoop() {
	buffer := make([]byte, linkFrameMax+64)
	for {
		n, remote, err := path.socket.ReadFrom(buffer)
		if err != nil {
			return
		}
		data, err := path.aead.Open(nil, nil, buffer[:n], directAAD(path.tag, path.local))
		if err != nil {
			continue
		}
		kind, body, ok := directUnpad(data)
		if !ok {
			continue
		}
		path.mu.Lock()
		if path.remote == nil {
			reply := path.adoptLocked(remote, kind, body, time.Now())
			path.mu.Unlock()
			if reply != nil {
				path.write(remote, directChallenge, reply)
			}
			continue
		}
		if path.remote.String() != remote.String() {
			path.mu.Unlock()
			continue
		}
		if kind == directChallenge {
			// a challenge of the listener: answered for one of our own
			// outstanding probes only
			answer := len(body) == 32 && slices.ContainsFunc(path.probes[:], func(probe directNonce) bool {
				return !probe.at.IsZero() && bytes.Equal(probe.value[:], body[:16])
			})
			path.mu.Unlock()
			if answer {
				path.write(remote, directProof, body[16:])
			}
			continue
		}
		if kind == directAck && len(body) == 16 {
			for index, probe := range path.probes {
				if !probe.at.IsZero() && bytes.Equal(body, probe.value[:]) {
					now := time.Now()
					if probe.at.After(path.ackedSent) {
						path.ackedSent = probe.at
					}
					path.ack, path.latency = now, now.Sub(probe.at)
					path.probes[index].at = time.Time{}
					path.health.answered(now, path.latency)
					break
				}
			}
		}
		if (kind == directData || kind == directRoom) && len(body) >= directDataSize {
			path.received = time.Now()
		}
		plane, roomTag := path.plane, path.roomTag
		path.mu.Unlock()
		switch kind {
		case directProbe:
			if len(body) == 16 {
				path.write(remote, directAck, body)
			}
		case directData:
			if path.link.maskRelayed(path.device, body) {
				path.link.receiveEnvelope(linkLine{path: path}, path.device, body)
			}
		case directRoom:
			if plane != nil && plane.packets.ctx.Err() == nil {
				plane.packets.enqueue(relayAddr(roomTag), body)
			}
		case directRetire, directRetireAck:
			path.receiveRetire(kind)
		case directGone:
			// (sealed with this punch's own key: one replayed ends nothing but
			// the path it was said on)
			path.mu.Lock()
			path.gone = true
			path.mu.Unlock()
			return // run ends with it
		case directControl:
			if plane != nil && plane.packets.ctx.Err() == nil &&
				len(body) > 0 && len(body) <= publicBodyLimit && body[0] == memberHelpFrame {
				plane.packets.offerMemberHelp(Frame{Sender: roomTag, Body: body})
			}
		}
	}
}

// adoptLocked handles a packet of a listener that has no remote yet: a
// probe from a signalled address gets a challenge (the returned body, sent
// back to from), a proof of the challenge sent to from adopts from.
func (path *directPath) adoptLocked(from net.Addr, kind byte, body []byte, now time.Time) []byte {
	udp, ok := from.(*net.UDPAddr)
	if !ok || !slices.Contains(path.allowed, udp.AddrPort().Addr().Unmap().WithZone("")) {
		return nil
	}
	source := from.String()
	switch {
	case kind == directProbe && len(body) == 16:
		slot := &path.challenges[0]
		for index := range path.challenges {
			sent := &path.challenges[index]
			if sent.from == source {
				slot = sent
				break
			}
			if sent.at.Before(slot.at) {
				slot = sent
			}
		}
		slot.from, slot.at = source, now
		rand.Read(slot.value[:])
		return append(slices.Clone(body), slot.value[:]...)
	case kind == directProof && len(body) == 16:
		for index := range path.challenges {
			sent := &path.challenges[index]
			if sent.from == source && now.Sub(sent.at) < directChallengeTTL && bytes.Equal(sent.value[:], body) {
				path.remote = from
				path.challenges = [directChallenges]directChallengeSent{}
				return nil
			}
		}
	}
	return nil
}

// selectDirect picks the path for the next write among candidates: a healthy
// one, keeping the one last chosen (no flapping), else the lowest latency;
// with none healthy, the one acknowledged most recently. Both ends must use
// the same path or both stay busy: the end with the larger device follows,
// preferring the healthy path its peer last sent data on.
func selectDirect(paths []*directPath, now time.Time, follow bool, accept func(*directPath) bool) (*directPath, net.Addr, time.Duration) {
	if follow {
		var led *directPath
		var ledAt time.Time
		var ledRemote net.Addr
		var ledLatency time.Duration
		for _, path := range paths {
			if accept != nil && !accept(path) {
				continue
			}
			path.mu.Lock()
			healthy, received, remote, latency := path.healthyLocked(now) && path.rotation.retiring.IsZero(), path.received, path.remote, path.latency
			path.mu.Unlock()
			if healthy && now.Sub(received) < directDataRecent && received.After(ledAt) {
				led, ledAt, ledRemote, ledLatency = path, received, remote, latency
			}
		}
		if led != nil {
			return led, ledRemote, ledLatency
		}
	}
	var best *directPath
	var bestHealthy bool
	var bestPicked, bestAck time.Time
	var bestLatency time.Duration
	var bestRemote net.Addr
	for _, path := range paths {
		if accept != nil && !accept(path) {
			continue
		}
		path.mu.Lock()
		alive, healthy := path.aliveLocked(now), path.healthyLocked(now) && path.rotation.retiring.IsZero() // a retiring path only when no other
		picked, ack, latency, remote := path.picked, path.ack, path.latency, path.remote
		path.mu.Unlock()
		if !alive {
			continue
		}
		better := best == nil
		if !better && healthy != bestHealthy {
			better = healthy
		} else if !better && healthy {
			switch {
			case picked.After(bestPicked) && now.Sub(picked) < directPickRecent:
				better = true
			case now.Sub(picked) >= directPickRecent && now.Sub(bestPicked) >= directPickRecent:
				better = latency < bestLatency
			}
		} else if !better {
			better = ack.After(bestAck)
		}
		if better {
			best, bestHealthy, bestPicked, bestAck, bestLatency, bestRemote = path, healthy, picked, ack, latency, remote
		}
	}
	if best == nil {
		return nil, nil, 0
	}
	return best, bestRemote, bestLatency
}

// direct returns the path to device to write on next, if any is alive.
func (link *memberLink) direct(device DeviceID) (*directPath, net.Addr, time.Duration) {
	if link == nil {
		return nil, nil, 0
	}
	link.mu.Lock()
	defer link.mu.Unlock()
	return selectDirect(link.paths[device], time.Now(), link.current.device > device, nil)
}

// aliveDirects counts device's alive paths and returns their remote families.
func (link *memberLink) aliveDirects(device DeviceID) (count int, ipv4, ipv6 bool) {
	if link == nil {
		return 0, false, false
	}
	now := time.Now()
	link.mu.Lock()
	defer link.mu.Unlock()
	for _, path := range link.paths[device] {
		path.mu.Lock()
		alive, remote := path.aliveLocked(now), path.remote
		path.mu.Unlock()
		if !alive {
			continue
		}
		count++
		if udp, ok := remote.(*net.UDPAddr); ok && udp.IP.To4() != nil {
			ipv4 = true
		} else {
			ipv6 = true
		}
	}
	return count, ipv4, ipv6
}

// roomDirect is a live path signalled by plane to the member holding tag
// there: the room's own QUIC uses it as before.
func (link *memberLink) roomDirect(plane *relay, tag Tag) (*directPath, net.Addr) {
	if link == nil {
		return nil, nil
	}
	link.mu.Lock()
	defer link.mu.Unlock()
	var candidates []*directPath
	for _, paths := range link.paths {
		for _, path := range paths {
			path.mu.Lock()
			matches := path.plane == plane && path.roomTag == tag
			path.mu.Unlock()
			if matches {
				candidates = append(candidates, path)
			}
		}
	}
	var follow bool
	if len(candidates) != 0 {
		follow = link.current.device > candidates[0].device
	}
	path, remote, _ := selectDirect(candidates, time.Now(), follow, nil)
	return path, remote
}

// roomHealthy: roomDirect, and whether that path answers its probes now.
func (link *memberLink) roomHealthy(plane *relay, tag Tag) (*directPath, net.Addr, bool) {
	path, remote := link.roomDirect(plane, tag)
	if path == nil {
		return nil, nil, false
	}
	path.mu.Lock()
	defer path.mu.Unlock()
	return path, remote, path.healthyLocked(time.Now())
}

// rebind attaches device's paths whose room is gone to plane, where device
// holds tag: both ends see the member in that room and rebind alike.
func (link *memberLink) rebind(plane *relay, device DeviceID, tag Tag) {
	if link == nil {
		return
	}
	link.mu.Lock()
	defer link.mu.Unlock()
	for _, path := range link.paths[device] {
		path.mu.Lock()
		if path.plane == nil || path.plane.packets.ctx.Err() != nil {
			path.plane, path.roomTag, path.public = plane, tag, plane.public
		}
		path.mu.Unlock()
	}
}

// planeDirect is a live path to device signalled by plane (member-help frames
// over it reach that room only).
func (link *memberLink) planeDirect(plane *relay, device DeviceID) (*directPath, net.Addr) {
	if link == nil {
		return nil, nil
	}
	link.mu.Lock()
	defer link.mu.Unlock()
	path, remote, _ := selectDirect(link.paths[device], time.Now(), link.current.device > device, func(path *directPath) bool {
		path.mu.Lock()
		defer path.mu.Unlock()
		return path.plane == plane
	})
	return path, remote
}

// outboundDirect: the next write to device goes direct, and the path was
// acknowledged within onlineTTL (a slowly probed standby keeps a path alive
// longer, but does not by itself show the member online).
// healthyDirect is a path to device that answers its probes now, or, when
// there is none, the alive path it would otherwise use (healthy=false): a
// caller with another line prefers that line over an unhealthy path.
func (link *memberLink) healthyDirect(device DeviceID) (path *directPath, remote net.Addr, healthy bool) {
	path, remote, _ = link.direct(device)
	if path == nil {
		return nil, nil, false
	}
	now := time.Now()
	path.mu.Lock()
	healthy = path.verifiedLocked(now)
	if !healthy {
		path.wanted = now // verify it now: probe it fast
	}
	path.mu.Unlock()
	return path, remote, healthy
}

// directUsable: a path to device not known to be bad (the direct route can be
// chosen; packets wait for it to be verified, crossing a relay meanwhile).
func (link *memberLink) directUsable(device DeviceID) bool {
	path, _, _ := link.direct(device)
	if path == nil {
		return false
	}
	path.mu.Lock()
	defer path.mu.Unlock()
	return path.healthyLocked(time.Now())
}

// keepChecking keeps an unhealthy path on the idle probe cadence while
// traffic goes elsewhere, so it is found again soon after it recovers.
func (path *directPath) keepChecking() {
	path.mu.Lock()
	path.picked = time.Now()
	path.wanted = path.picked
	path.mu.Unlock()
}

func (link *memberLink) outboundDirect(device DeviceID) (time.Duration, bool) {
	path, _, latency := link.direct(device)
	if path == nil {
		return 0, false
	}
	path.mu.Lock()
	defer path.mu.Unlock()
	return latency, path.dataFailure.IsZero() && path.aliveLocked(time.Now())
}

// directSeen: some path to device was acknowledged within onlineTTL.
func (link *memberLink) directSeen(device DeviceID) bool {
	if link == nil {
		return false
	}
	link.mu.Lock()
	defer link.mu.Unlock()
	for _, path := range link.paths[device] {
		path.mu.Lock()
		// an idle path is probed every directProbeIdle-directProbeIdleMax:
		// seen while one of its last two answers is in
		seen := path.remote != nil && !path.ack.IsZero() && time.Since(path.ack) < max(onlineTTL, directSeenTTL)
		path.mu.Unlock()
		if seen {
			return true
		}
	}
	return false
}

// directBackoff: the recovery back-off of a device's last path, kept when the
// path ends (lost under loss, retired) for the next one punched to it.
type directBackoff struct {
	from, ended time.Time
}

func (link *memberLink) keepBackoffLocked(device DeviceID, from, now time.Time) {
	for known, kept := range link.backoff {
		if now.Sub(kept.ended) >= directRecoverForget {
			delete(link.backoff, known)
		}
	}
	if from.IsZero() {
		return
	}
	if kept, ok := link.backoff[device]; ok && kept.from.Before(from) {
		from = kept.from // the longer back-off of its paths
	}
	if link.backoff == nil {
		link.backoff = make(map[DeviceID]directBackoff)
	}
	if len(link.backoff) < 4*MaxMembers {
		link.backoff[device] = directBackoff{from: from, ended: now}
	}
}

// punchSpacing: while device's paths are in a recovery back-off (degraded,
// or lost and punched again), punches to it are spaced out the same way: a
// path that keeps failing under loss is not punched again every punchRetry
// (0: the usual spacing).
func (link *memberLink) punchSpacing(device DeviceID, now time.Time) time.Duration {
	link.mu.Lock()
	var from time.Time
	if kept, ok := link.backoff[device]; ok && now.Sub(kept.ended) < directRecoverForget {
		from = kept.from
	}
	paths := slices.Clone(link.paths[device])
	link.mu.Unlock()
	for _, path := range paths {
		path.mu.Lock()
		if !path.recoverFrom.IsZero() && (from.IsZero() || path.recoverFrom.Before(from)) {
			from = path.recoverFrom
		}
		path.mu.Unlock()
	}
	if from.IsZero() {
		return 0
	}
	steps := min(now.Sub(from)/directRecoverStep, 4)
	return min(punchRetry<<steps, punchBackoffMax)
}

const punchBackoffMax = 2 * time.Minute

// recoveryLocked: the probe interval of a degraded path the steering wants
// back (path.mu held): directProbeRecover for its first directRecoverStep,
// doubling every step after (at the idle pace from about 40 s on) until it
// has been sound for directRecoverForget.
func (path *directPath) recoveryLocked(now time.Time) time.Duration {
	if path.recoverFrom.IsZero() {
		path.recoverFrom = now
	}
	steps := min(now.Sub(path.recoverFrom)/directRecoverStep, 8)
	return min(directProbeIdle, directProbeRecover<<steps)
}
