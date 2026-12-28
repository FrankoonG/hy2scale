package mesh

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"math/rand/v2"
	"net/netip"
	"slices"
	"sync"
	"time"
)

const maxMemberFrame = 8192

type memberMessage struct {
	Record   Record   `json:"record"`
	Time     int64    `json:"time,omitempty"`
	Proof    []byte   `json:"proof,omitempty"`
	Rooms    []string `json:"rooms,omitempty"`
	ProofTag *Tag     `json:"proof_tag,omitempty"`
	// Lanes: the public relays the member uses ("kind address").
	Lanes []string `json:"lanes,omitempty"`
	// Public: the member's public addresses (public_addrs.go), signed by
	// PublicProof; with the proof and none, they are unknown.
	Public      []string `json:"public,omitempty"`
	PublicProof []byte   `json:"public_proof,omitempty"`
	// Caps: what the member can do beyond the base protocol (signed with
	// the presence).
	Caps []string `json:"caps,omitempty"`
	// Busy: on a public plane, the member is punching a path and wants the
	// others' presence fresh for a while (punch and reflection signalling
	// need it); signed with the presence, it only sets the pace of presence,
	// and one member gets that pace for publicPunchActive at a time.
	Busy bool `json:"busy,omitempty"`
}

// publicBusy: per public plane, the members that asked for fresh presence
// (written by receiveMember, read by the presence loop).
var publicBusy sync.Map // *relay -> *planeBusy

type planeBusy struct {
	mu      sync.Mutex
	members map[DeviceID]*memberBusy
}

type memberBusy struct {
	since, until, last time.Time
}

const (
	publicBusyHold = 10 * time.Second
	// the others follow a member's busy presence this long per round (a
	// helper's part is quick; the pair itself punches on at its own pace for
	// publicPunchActive)
	publicBusyFollow = time.Minute
	// a member busy for publicBusyFollow is not heard again until it has
	// been quiet this long (a member cannot keep everyone fast)
	publicBusyRest = 30 * time.Minute
)

// noteBusy records device's request; true when it starts fast presence.
func (plane *relay) noteBusy(device DeviceID, now time.Time) bool {
	value, ok := publicBusy.Load(plane)
	if !ok {
		return false
	}
	busy := value.(*planeBusy)
	busy.mu.Lock()
	defer busy.mu.Unlock()
	member := busy.members[device]
	if member == nil {
		if len(busy.members) >= 4*MaxMembers {
			return false
		}
		member = &memberBusy{since: now}
		busy.members[device] = member
	}
	if now.Sub(member.last) >= publicBusyRest {
		member.since = now // a new round of punching
	}
	member.last = now
	if now.Sub(member.since) >= publicBusyFollow {
		return false
	}
	fresh := !now.Before(member.until)
	member.until = now.Add(publicBusyHold)
	return fresh
}

func (plane *relay) othersBusy(now time.Time) bool {
	value, ok := publicBusy.Load(plane)
	if !ok {
		return false
	}
	busy := value.(*planeBusy)
	busy.mu.Lock()
	defer busy.mu.Unlock()
	active := false
	for device, member := range busy.members {
		if now.Sub(member.last) >= publicBusyRest {
			delete(busy.members, device)
			continue
		}
		active = active || now.Before(member.until)
	}
	return active
}

type roomAnnouncement struct {
	nodes   []string
	time    int64
	message memberMessage
}

func frameAAD(room RoomID, sender Tag) []byte {
	return append(append([]byte(domain+"membership/"), room[:]...), sender[:]...)
}

// liveProof is what a presence signs: the room, tag and time, whether it asks
// for fast presence, the node rooms it is in, the public relays it uses and
// its capabilities.
func liveProof(id Identity, tag Tag, millis int64, busy bool, rooms, lanes, caps []string) []byte {
	proof := append([]byte(domain+"presence/3/"), id.RoomID[:]...)
	proof = binary.BigEndian.AppendUint64(append(proof, tag[:]...), uint64(millis))
	proof = append(proof, byte(boolOrder(busy)))
	for _, list := range [][]string{rooms, lanes, caps} {
		proof = binary.BigEndian.AppendUint16(proof, uint16(len(list)))
		for _, item := range list {
			proof = append(binary.BigEndian.AppendUint16(proof, uint16(len(item))), item...)
		}
	}
	return proof
}

const (
	maxPresenceLanes = maxLaneAnnounce
	maxPresenceCaps  = 16
	maxPresenceItem  = 600
)

// Public presence: while a member present on the public plane has fewer than
// directPaths direct paths (a primary or a standby is being punched; punch
// signalling wants fresh presence on both sides), presence goes out every
// 2-3 s; otherwise, and after publicPunchActive without success, once a
// minute or so.
const (
	publicPunchActive  = 5 * time.Minute
	publicPresenceIdle = 45 * time.Second
	// a member silent this long on a public plane is answered at once when
	// heard again (beyond the idle pace)
	publicPresenceStale = 3 * time.Minute
	memberHelpCheck     = 5 * time.Second
)

// keepDirectsChecked: with presence on public relays only once a minute, a
// member reached directly is shown online by its direct path answering
// probes (directSeen). An idle path drops to the standby probe cadence,
// slower than onlineTTL, so the primary path of each member is kept on the
// idle cadence (direct UDP, not relay traffic) while this plane runs. Path
// rotation, asked for with the punch rounds, is asked for here as well: the
// rounds run with presence, now rarely.
func (plane *relay) keepDirectsChecked(ctx context.Context) {
	ticker := time.NewTicker(directPickRecent / 2)
	defer ticker.Stop()
	for {
		current := plane.current
		current.mu.Lock()
		link := current.linkLocked()
		var members []DeviceID
		for device := range current.records {
			if device != current.device && current.memberLocked(device) {
				members = append(members, device)
			}
		}
		current.mu.Unlock()
		if link != nil {
			for _, device := range members {
				if path, _, _ := link.direct(device); path != nil {
					path.mu.Lock()
					path.picked = time.Now()
					path.mu.Unlock()
				}
				if count, _, _ := link.aliveDirects(device); count >= directPaths {
					link.rotateDirect(device)
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// publicPresenceDelay: fast while a member has no direct path (busy: this
// device's, or another member's asking for fresh presence), every 4-6 s
// while this device only punches a standby path (standby), else slow.
func (plane *relay) publicPresenceDelay(busy, standby bool, now time.Time) time.Duration {
	switch {
	case busy || plane.othersBusy(now):
		return 2*time.Second + rand.N(time.Second)
	case standby:
		return 4*time.Second + rand.N(2*time.Second)
	}
	return publicPresenceIdle + rand.N(30*time.Second)
}

// publicPunching: some member present here wants a direct path punched
// (local: this device paces its presence fast for it); shared: one has no
// direct path at all, which this device's presence asks the others to help
// with (Busy). A standby path being punched keeps only the pair fast: one
// member short of its standby must not hold the whole network at 2-3 s.
func (plane *relay) publicPunching(punching map[DeviceID]time.Time, now time.Time) (local, shared bool) {
	current := plane.current
	current.mu.Lock()
	link := current.linkLocked()
	var waiting []DeviceID
	for device, live := range plane.presence {
		if device != current.device && now.Sub(live.seen) <= 2*time.Minute && !current.nodePeerLocked(device) {
			waiting = append(waiting, device)
		}
	}
	current.mu.Unlock()
	for _, device := range waiting {
		count, _, _ := link.aliveDirects(device)
		if count >= directPaths {
			delete(punching, device)
			continue
		}
		since, ok := punching[device]
		if !ok {
			since = now
			punching[device] = now
		}
		if now.Sub(since) < publicPunchActive {
			local = true
			shared = shared || count == 0
		}
	}
	for device, since := range punching {
		if now.Sub(since) > 12*publicPunchActive {
			delete(punching, device)
		}
	}
	return local, shared
}

func memberCipher(id Identity) cipher.AEAD {
	block, err := aes.NewCipher(id.frame[:])
	if err != nil {
		panic(err)
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		panic(err)
	}
	return aead
}

func (manager *Manager) persist(current *network) {
	if manager.save == nil || current.ctx.Err() != nil {
		return
	}
	current.mu.Lock()
	revision := current.revision
	if revision == current.saved {
		current.mu.Unlock()
		return
	}
	records := current.snapshotLocked()
	current.mu.Unlock()
	if manager.save(current.id.RoomID.String(), records) == nil {
		current.mu.Lock()
		current.saved = revision
		current.mu.Unlock()
	}
}

func (manager *Manager) syncMembers(ctx context.Context, current *network, wireID Identity, stream MemberStream, target RoomTarget, onPlane func(*relay), node bool) {
	if node {
		// a node room's operator sees no frame kinds (room_mask.go)
		stream = newMaskedRoomStream(stream, wireID)
	}
	manager.syncMemberPlane(ctx, current, wireID, wireID.RoomID, stream, target.NodeID, false, onPlane)
}

func (manager *Manager) syncMemberPlane(ctx context.Context, current *network, wireID Identity, epochRoom RoomID, stream MemberStream, roomID string, public bool, onPlane ...func(*relay)) {
	ctx, cancel := context.WithCancel(ctx)
	defer stream.Close()
	defer cancel()
	plane, err := newRelay(ctx, manager, current, wireID, stream)
	if err != nil {
		return
	}
	defer plane.close()
	for _, note := range onPlane {
		if note != nil {
			note(plane)
		}
	}
	plane.roomID, plane.public = roomID, public
	plane.epochRoom = epochRoom
	_, plane.assisted = stream.(*memberHelpStream)
	plane.packets.controlOnly = public
	plane.presence = make(map[DeviceID]presence)
	if !public {
		plane.discovery = manager.startDiscovery(ctx, plane)
	}
	current.mu.Lock()
	if ctx.Err() != nil || current.dataRoomLocked().RoomID != epochRoom || !current.memberLocked(current.device) {
		current.mu.Unlock()
		return
	}
	current.rooms[roomID] = plane
	current.mu.Unlock()
	defer func() {
		current.mu.Lock()
		if current.rooms[roomID] == plane {
			delete(current.rooms, roomID)
		}
		current.mu.Unlock()
	}()
	aead := memberCipher(wireID)
	go plane.serve()
	if !plane.assisted {
		go func() {
			for ctx.Err() == nil {
				select {
				case <-ctx.Done():
					return
				case frame := <-plane.packets.helpInbox:
					plane.receiveMemberHelp(frame)
				}
			}
		}()
	}
	go func() {
		defer cancel()
		for ctx.Err() == nil {
			frame, err := stream.Receive(ctx)
			if err != nil {
				return
			}
			if frame.Left {
				current.mu.Lock()
				for device, live := range plane.presence {
					if live.tag == frame.Sender {
						live.tag, live.seen = Tag{}, time.Time{}
						plane.presence[device] = live
					}
				}
				current.mu.Unlock()
				continue
			}
			if len(frame.Body) == 0 {
				continue
			}
			switch frame.Body[0] {
			case 0:
				frame.Body = frame.Body[1:]
				plane.receiveMember(aead, frame, time.Now())
			case relayPacket, roomOnlyPacket:
				if !public {
					plane.packets.receive(frame)
				}
			case punchFrame:
				plane.receivePunch(frame)
			case linkFrame:
				if !public {
					plane.receiveLink(frame)
				}
			case memberHelpFrame:
				if !plane.assisted {
					plane.packets.offerMemberHelp(frame)
				}
			case discoveryFrame:
				if !public {
					plane.discovery.offer(frame)
				}
			}
		}
	}()
	tag := stream.Tag()
	position := 0
	punching := make(map[DeviceID]time.Time)
	gossiped := make(map[DeviceID]gossipNote) // what this plane last passed on, per member
	started := time.Now()
	var lastRecord Record    // the own record a presence of this plane carried last
	var nextRecord time.Time // when the full own record is due again
	var lastRooms []string   // the room list the last full presence carried
	var lastAddrs []string   // the public addresses the last full presence carried
	fullRepeats := 0         // full presences still to send after a change of them
	forceRecord := true
	unsent := 0 // presences in a row that could not be sent
	if public {
		publicBusy.Store(plane, &planeBusy{members: make(map[DeviceID]*memberBusy)})
		defer publicBusy.Delete(plane)
		go plane.keepDirectsChecked(ctx)
	}
	for ctx.Err() == nil {
		current.mu.Lock()
		record := current.records[current.device]
		var peers []Tag
		for device, live := range plane.presence {
			if device != current.device && plane.validPeerLocked(device, live.tag) && (!public || !current.nodePeerLocked(device)) {
				peers = append(peers, live.tag)
			}
		}
		var rooms []string
		for name, joined := range current.rooms {
			if !joined.public && name != "" && len(name) <= 63 && joined.packets.ctx.Err() == nil {
				rooms = append(rooms, name)
			}
		}
		var gossip []memberMessage
		var records []Record
		if !public {
			records = current.snapshotLocked()
		}
		// passed on: a member's record when it changed or gossipRecordEvery
		// went by, its announcement from another room when newer and
		// gossipAnnounceEvery went by (inside presenceTTL): an idle room
		// carries little more than the presences
		now := time.Now()
		for _, member := range records {
			if member.Device == current.device {
				continue
			}
			note := gossiped[member.Device]
			// not into a room the member is present in itself
			if announcement := current.announced[member.Device]; len(announcement.nodes) != 0 && time.Since(time.UnixMilli(announcement.time)) < presenceTTL &&
				announcement.time > note.announced && now.Sub(note.announcedAt) >= gossipAnnounceEvery &&
				!plane.validPeerLocked(member.Device, plane.presence[member.Device].tag) {
				gossip = append(gossip, announcement.message)
				note.announced, note.announcedAt = announcement.time, now
				gossiped[member.Device] = note
			}
		}
		for range min(4, len(records)) {
			member := records[position%len(records)]
			position = (position + 1) % len(records)
			if member.Device == current.device {
				continue
			}
			note := gossiped[member.Device]
			if member != note.record || now.Sub(note.recordAt) >= gossipRecordEvery {
				gossip = append(gossip, memberMessage{Record: member})
				note.record, note.recordAt = member, now
			}
			gossiped[member.Device] = note
		}
		if len(gossiped) > 2*MaxMembers {
			clear(gossiped)
		}
		current.mu.Unlock()
		slices.Sort(rooms)
		for _, peer := range peers {
			plane.runPunch(peer)
		}
		millis := time.Now().UnixMilli()
		send := func(message memberMessage) bool {
			body, err := json.Marshal(message)
			if err != nil || len(body)+aead.Overhead() > maxMemberFrame {
				return false
			}
			sendCtx, stop := context.WithTimeout(ctx, 150*time.Millisecond)
			defer stop()
			return stream.Send(sendCtx, Tag{}, aead.Seal([]byte{0}, nil, body, frameAAD(wireID.RoomID, tag))) == nil
		}
		current.mu.Lock()
		lanes := slices.Clone(current.lanesInUse)
		current.mu.Unlock()
		addrs := publicList(plane.manager.publicAddrsSelf())
		caps := []string{capRelayTerminate, CapExitDNS, capRoomOnly}
		var punchingHere, busy bool
		if public {
			punchingHere, busy = plane.publicPunching(punching, time.Now())
		}
		// the own record rides along only when this plane may not have it:
		// the first presence, a change, a peer newly seen, every
		// presenceRecordMin-presenceRecordMax; otherwise only the device names it (its
		// length would otherwise tell the device on every presence)
		sent, sentRooms := record, rooms
		if !slices.Equal(addrs, lastAddrs) {
			// the public addresses ride only on full presences: a change of
			// them goes out on the next few, so one lost frame does not hold
			// them back until the next full record
			lastAddrs, fullRepeats = addrs, 3
		}
		full := forceRecord || fullRepeats > 0
		if fullRepeats > 0 {
			fullRepeats--
		}
		if !full && record == lastRecord && slices.Equal(rooms, lastRooms) && now.Before(nextRecord) {
			// a bare presence on a node room: the device id only, no room
			// list either (a device in many rooms would otherwise send larger
			// presences than any other); receivers keep the last full one's
			sent = Record{Device: record.Device}
			if !public {
				sentRooms = nil
			}
		} else {
			// due again at a random point of presenceRecordMin-presenceRecordMax:
			// no device keeps a phase of its own
			lastRecord, lastRooms, forceRecord = record, slices.Clone(rooms), false
			nextRecord = now.Add(durationBetween(presenceRecordMin, presenceRecordMax))
		}
		message := memberMessage{Record: sent, Time: millis, Rooms: sentRooms, Lanes: lanes, Proof: ed25519.Sign(current.key, liveProof(wireID, tag, millis, busy, sentRooms, lanes, caps)),
			Caps: caps, Busy: busy}
		// the public addresses ride with the full record on a node room
		// (a presence without their proof leaves the known ones as they are;
		// a change of them makes the next presence a full one), and always
		// on a public plane (its punching wants them)
		if public || !sent.bare() {
			message.Public, message.PublicProof = addrs, ed25519.Sign(current.key, publicProof(wireID, tag, millis, addrs))
		}
		if send(message) {
			unsent = 0
		} else {
			unsent++
			if !sent.bare() {
				forceRecord = true // a full presence not sent: the next one is full
			}
		}
		if assisted, ok := stream.(*memberHelpStream); ok {
			assisted.check(plane)
		} else {
			plane.requestMemberHelp()
		}
		for _, message := range gossip {
			send(message)
		}
		// about a second, at no fixed beat
		delay := durationBetween(presenceEveryMin, presenceEveryMax)
		if !public && len(peers) == 0 {
			// alone in this node room (a gateway's room, say): seldom; a
			// member arriving announces itself and is answered at once
			delay = durationBetween(presenceAloneMin, presenceAloneMax)
		}
		if public {
			// a member-help stream exists only to get two members a direct
			// path: it keeps the punching pace for a while, then the
			// presences' (no direct path may come of it); a member with no
			// direct path keeps the fast pace, a standby path a slower one
			helping := plane.assisted && time.Since(started) < memberHelpFast
			delay = plane.publicPresenceDelay(busy || helping, punchingHere, time.Now())
			if plane.assisted && time.Since(started) >= memberHelpFast {
				delay = durationBetween(presenceEveryMin, presenceEveryMax)
			}
			// one not sent (a slow moment, a relay's limit) is tried again
			// soon, later each time: nobody here knows this device until then
			if unsent > 0 {
				wait := presenceRetry << min(unsent-1, 5)
				delay = min(delay, durationBetween(wait, 2*wait))
			}
		}
		// between presences on a public plane, member help is still asked
		// for (and an assisted stream checked) at its own pace; a relay
		// connection come back sends presence at once (frames sent while it
		// was down are lost: events on relays are ephemeral)
		deadline := time.Now().Add(delay)
		refresher, _ := stream.(interface{ generation() uint64 })
		var generation uint64
		if refresher != nil {
			generation = refresher.generation()
		}
		lastCheck := time.Now()
		for waiting := true; waiting && ctx.Err() == nil; {
			timer := time.NewTimer(min(time.Until(deadline), time.Second))
			select {
			case <-ctx.Done():
			case <-timer.C:
				now := time.Now()
				if refresher != nil && refresher.generation() != generation {
					waiting = false
					break
				}
				if now.Sub(lastCheck) < memberHelpCheck && now.Before(deadline) {
					break
				}
				lastCheck = now
				// a member with no direct path wakes the pace at once; a standby
				// path being punched, a pace slower than the standby one
				punchingNow, noPath := plane.publicPunching(punching, now)
				if !now.Before(deadline) || public && delay > memberHelpCheck && (noPath || plane.othersBusy(now) || punchingNow && delay > 12*time.Second) {
					// due, or a path is now wanted (one was retired or lost)
					waiting = false
				} else if assisted, ok := stream.(*memberHelpStream); ok {
					assisted.check(plane)
				} else {
					plane.requestMemberHelp()
				}
			case <-plane.announce:
				forceRecord = true // a peer newly seen may not have the record yet
				waiting = false
			}
			timer.Stop()
		}
	}
}

func (plane *relay) receiveMember(aead cipher.AEAD, frame Frame, now time.Time) {
	current := plane.current
	if frame.Sender == (Tag{}) || len(frame.Body) > maxMemberFrame {
		return
	}
	body, err := aead.Open(nil, nil, frame.Body, frameAAD(plane.wireID.RoomID, frame.Sender))
	if err != nil {
		return
	}
	var message memberMessage
	if json.Unmarshal(body, &message) != nil || message.Record.Device == current.device {
		return
	}
	var addrs [2]netip.Addr
	addrsOK := false
	if message.Time == 0 {
		// a bare (self-signed) record, as gossiped: nothing of a presence may
		// ride along unsigned
		if len(message.Proof) != 0 || len(message.Rooms) != 0 || message.ProofTag != nil || len(message.Lanes) != 0 ||
			len(message.Public) != 0 || len(message.PublicProof) != 0 || len(message.Caps) != 0 || message.Busy {
			return
		}
	} else {
		if len(message.Rooms) > maxDERPPaths || !slices.IsSorted(message.Rooms) || len(message.Lanes) > maxPresenceLanes || len(message.Caps) > maxPresenceCaps {
			return
		}
		for _, node := range message.Rooms {
			if len(node) == 0 || len(node) > 63 {
				return
			}
		}
		for _, item := range append(slices.Clone(message.Lanes), message.Caps...) {
			if len(item) > maxPresenceItem {
				return
			}
		}
		if ttl := plane.presenceTTL(); message.Time < now.Add(-ttl).UnixMilli() || message.Time > now.Add(ttl).UnixMilli() {
			return
		}
		public, ok := parseDevice(message.Record.Device)
		tag := frame.Sender
		if message.ProofTag != nil {
			tag = *message.ProofTag
		}
		if !ok || tag == (Tag{}) || !ed25519.Verify(public, liveProof(plane.wireID, tag, message.Time, message.Busy, message.Rooms, message.Lanes, message.Caps), message.Proof) {
			return
		}
		addrs, addrsOK = verifiedPublic(public, plane.wireID, tag, message)
	}
	current.mu.Lock()
	defer current.mu.Unlock()
	if current.ctx.Err() != nil || !current.memberLocked(message.Record.Device) {
		return
	}
	if message.Time != 0 && message.Record.bare() {
		// a presence naming its sender only: its record is known already
		// (it rides along on the first presence, on changes and every
		// presenceRecordMin-presenceRecordMax)
		if current.records[message.Record.Device].Device == "" {
			return
		}
	} else if !current.id.VerifyRecord(message.Record, now) {
		return
	} else {
		current.mergeLocked(message.Record)
	}
	member := current.records[message.Record.Device]
	if addrsOK && member.Device != "" {
		current.notePublicLocked(member.Device, addrs, message.Time)
	}
	if message.Time != 0 && member.Device != "" {
		current.noteCapsLocked(member.Device, message.Caps, message.Time)
	}
	if len(message.Lanes) != 0 && message.ProofTag == nil && member.Device != current.device {
		current.noteLaneHintsLocked(message.Lanes, member.Device, now)
	}
	if !plane.public && message.Time > current.announced[member.Device].time {
		forward := message
		if forward.ProofTag == nil {
			forward.ProofTag = &frame.Sender
		}
		nodes := message.Rooms
		if len(nodes) == 0 && message.Record.bare() {
			nodes = current.announced[member.Device].nodes // a bare presence: the rooms stay as last told
		}
		current.announced[member.Device] = roomAnnouncement{nodes: nodes, time: message.Time, message: forward}
	}
	previous := plane.presence[member.Device]
	if member.Device != "" && message.ProofTag == nil && message.Time > previous.time {
		plane.presence[member.Device] = presence{tag: frame.Sender, time: message.Time, seen: now}
		busy := plane.public && message.Busy && plane.noteBusy(member.Device, now)
		// a public plane's presences come a minute apart (longer than its
		// presence TTL): answering each as from a member back after a while
		// made every presence draw one from every member
		stale := plane.presenceTTL()
		if plane.public {
			stale = publicPresenceStale
		}
		if busy || previous.tag != frame.Sender || now.Sub(previous.seen) >= stale {
			select { // it may dial at once: let it hear this device too
			case plane.announce <- struct{}{}:
			default:
			}
		}
		if now.UnixMilli()-member.LastSeen >= 60_000 || now.Sub(previous.seen) >= plane.presenceTTL() {
			member.LastSeen = now.UnixMilli()
			current.mergeLocked(member)
		}
	}
}

// Gossip pacing (the presence loop): a member's record is passed on again
// after gossipRecordEvery unless it changed; an announcement it made in
// another room after gossipAnnounceEvery (well inside presenceTTL).
const (
	gossipRecordEvery   = 60 * time.Second
	gossipAnnounceEvery = 8 * time.Second
	// presences on a node room: every presenceEveryMin-presenceEveryMax; a
	// member is present while its last presence is presenceTTL old at most
	// (two and a half of the longest gap; one that leaves says so at once:
	// the room tells its departure); the full own record every
	// presenceRecordMin-presenceRecordMax
	presenceEveryMin  = 5 * time.Second
	presenceEveryMax  = 10 * time.Second
	presenceTTL       = 25 * time.Second
	presenceRetry     = 2 * time.Second // a public presence not sent: again after 1-2 of these, doubled each time
	presenceAloneMin  = 20 * time.Second // alone in a node room
	presenceAloneMax  = 30 * time.Second
	memberHelpFast    = 10 * time.Second // a member-help stream's punching pace lasts this long
	presenceRecordMin = 20 * time.Second
	presenceRecordMax = 40 * time.Second
)

// bare: the record names its device only (a presence that does not carry
// it).
func (record Record) bare() bool {
	return record.Name == (Field{}) && record.IPv4 == (Field{}) && record.Exit == (Field{}) && record.Relay == (Field{})
}

type gossipNote struct {
	record      Record
	recordAt    time.Time
	announced   int64 // the announcement's time passed on last
	announcedAt time.Time
}
