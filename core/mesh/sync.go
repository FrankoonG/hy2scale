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
	// Caps: what the member can do beyond the base protocol (unsigned:
	// a false claim only fails the claimant's own routes).
	Caps []string `json:"caps,omitempty"`
}

type roomAnnouncement struct {
	nodes   []string
	time    int64
	message memberMessage
}

func frameAAD(room RoomID, sender Tag) []byte {
	return append(append([]byte(domain+"membership/"), room[:]...), sender[:]...)
}

func liveProof(id Identity, tag Tag, millis int64, rooms []string) []byte {
	proof := append([]byte(domain+"presence/"), id.RoomID[:]...)
	proof = binary.BigEndian.AppendUint64(append(proof, tag[:]...), uint64(millis))
	for _, node := range rooms {
		proof = append(append(proof, byte(len(node))), node...)
	}
	return proof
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

func (manager *Manager) syncMembers(ctx context.Context, current *network, wireID Identity, stream MemberStream, target RoomTarget) {
	manager.syncMemberPlane(ctx, current, wireID, wireID.RoomID, stream, target.NodeID, false)
}

func (manager *Manager) syncMemberPlane(ctx context.Context, current *network, wireID Identity, epochRoom RoomID, stream MemberStream, roomID string, public bool) {
	ctx, cancel := context.WithCancel(ctx)
	defer stream.Close()
	defer cancel()
	plane, err := newRelay(ctx, manager, current, wireID, stream)
	if err != nil {
		return
	}
	defer plane.close()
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
			case relayPacket:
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
		for range min(4, len(records)) {
			member := records[position%len(records)]
			position = (position + 1) % len(records)
			if member.Device != current.device {
				message := memberMessage{Record: member}
				if announcement := current.announced[member.Device]; len(announcement.nodes) != 0 && time.Since(time.UnixMilli(announcement.time)) < onlineTTL {
					gossip = append(gossip, announcement.message)
				}
				gossip = append(gossip, message)
			}
		}
		current.mu.Unlock()
		slices.Sort(rooms)
		for _, peer := range peers {
			plane.runPunch(peer)
		}
		millis := time.Now().UnixMilli()
		send := func(message memberMessage) {
			body, err := json.Marshal(message)
			if err != nil || len(body)+aead.Overhead() > maxMemberFrame {
				return
			}
			sendCtx, stop := context.WithTimeout(ctx, 150*time.Millisecond)
			defer stop()
			_ = stream.Send(sendCtx, Tag{}, aead.Seal([]byte{0}, nil, body, frameAAD(wireID.RoomID, tag)))
		}
		current.mu.Lock()
		lanes := slices.Clone(current.lanesInUse)
		current.mu.Unlock()
		addrs := publicList(plane.manager.publicAddrsSelf())
		send(memberMessage{Record: record, Time: millis, Rooms: rooms, Lanes: lanes, Proof: ed25519.Sign(current.key, liveProof(wireID, tag, millis, rooms)),
			Public: addrs, PublicProof: ed25519.Sign(current.key, publicProof(wireID, tag, millis, addrs)), Caps: []string{capRelayTerminate, CapExitDNS}})
		if assisted, ok := stream.(*memberHelpStream); ok {
			assisted.check(plane)
		} else {
			plane.requestMemberHelp()
		}
		for _, message := range gossip {
			send(message)
		}
		delay := time.Second
		if public {
			delay = 2*time.Second + rand.N(time.Second)
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
		case <-timer.C:
		case <-plane.announce:
		}
		timer.Stop()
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
	if message.Time != 0 {
		if len(message.Rooms) > maxDERPPaths || !slices.IsSorted(message.Rooms) {
			return
		}
		for _, node := range message.Rooms {
			if len(node) == 0 || len(node) > 63 {
				return
			}
		}
		if message.Time < now.Add(-onlineTTL).UnixMilli() || message.Time > now.Add(onlineTTL).UnixMilli() {
			return
		}
		public, ok := parseDevice(message.Record.Device)
		tag := frame.Sender
		if message.ProofTag != nil {
			tag = *message.ProofTag
		}
		if !ok || tag == (Tag{}) || !ed25519.Verify(public, liveProof(plane.wireID, tag, message.Time, message.Rooms), message.Proof) {
			return
		}
		addrs, addrsOK = verifiedPublic(public, plane.wireID, tag, message)
	}
	current.mu.Lock()
	defer current.mu.Unlock()
	if current.ctx.Err() != nil || !current.memberLocked(message.Record.Device) || !current.id.VerifyRecord(message.Record, now) {
		return
	}
	current.mergeLocked(message.Record)
	member := current.records[message.Record.Device]
	if addrsOK && member.Device != "" {
		current.notePublicLocked(member.Device, addrs, message.Time)
	}
	if message.Time != 0 && member.Device != "" {
		current.noteCapsLocked(member.Device, message.Caps, message.Time)
	}
	if len(message.Lanes) != 0 && message.ProofTag == nil && member.Device != current.device {
		current.noteLaneHintsLocked(message.Lanes, now)
	}
	if !plane.public && message.Time > current.announced[member.Device].time {
		forward := message
		if forward.ProofTag == nil {
			forward.ProofTag = &frame.Sender
		}
		current.announced[member.Device] = roomAnnouncement{nodes: message.Rooms, time: message.Time, message: forward}
	}
	previous := plane.presence[member.Device]
	if member.Device != "" && message.ProofTag == nil && message.Time > previous.time {
		plane.presence[member.Device] = presence{tag: frame.Sender, time: message.Time, seen: now}
		if previous.tag != frame.Sender || now.Sub(previous.seen) >= onlineTTL {
			select { // it may dial at once: let it hear this device too
			case plane.announce <- struct{}{}:
			default:
			}
		}
		if now.UnixMilli()-member.LastSeen >= 60_000 || now.Sub(previous.seen) >= onlineTTL {
			member.LastSeen = now.UnixMilli()
			current.mergeLocked(member)
		}
	}
}
