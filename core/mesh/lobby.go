package mesh

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"time"
)

const (
	lobbyBeacon     byte = 7
	lobbyChunk           = MemoryRoomMaxFrameSize - 4 - SessionRecordOverhead
	lobbyMaxMessage      = 2 * 1024 * 1024

	lobbyAssemblyBudget = 2 * lobbyMaxMessage
	lobbyAssemblyIdle   = 5 * time.Second
	lobbyAssemblyMaxAge = 15 * time.Second
)

type LobbyCursor struct {
	Revision MembershipHash   `json:"revision"`
	Tips     []MembershipHash `json:"tips"`
	Offset   int              `json:"offset"`
	BaseTips []MembershipHash `json:"base_tips,omitempty"`
}

type LobbyOffer struct {
	Entry         MembershipHash `json:"entry"`
	Number        uint64         `json:"number"`
	Commitment    MembershipHash `json:"commitment"`
	Key           GroupKey       `json:"key"`
	AdmissionPair [32]byte       `json:"admission_pair,omitempty,omitzero"`
}

type LobbyMessage struct {
	Request   bool                    `json:"request,omitempty"`
	WantKey   bool                    `json:"want_key,omitempty"`
	Known     MembershipHash          `json:"known"`
	Tips      []MembershipHash        `json:"tips,omitempty"`
	BaseTips  []MembershipHash        `json:"base_tips,omitempty"`
	Admitter  DeviceID                `json:"admitter,omitempty"`
	Join      *JoinRequest            `json:"join,omitempty"`
	Complete  *MembershipHash         `json:"complete,omitempty"`
	Cursor    *LobbyCursor            `json:"cursor,omitempty"`
	Offset    int                     `json:"offset,omitempty"`
	More      bool                    `json:"more,omitempty"`
	Preparing bool                    `json:"preparing,omitempty"`
	Offer     *LobbyOffer             `json:"offer,omitempty"`
	EpochKey  *LobbyOffer             `json:"epoch_key,omitempty"`
	Pair      *[32]byte               `json:"pair,omitempty"`
	Directory *directoryAdvertisement `json:"directory,omitempty"`
	Ack       MembershipHash          `json:"ack"`
	Failure   bool                    `json:"failure,omitempty"`
	Denied    bool                    `json:"denied,omitempty"`
	Entries   []json.RawMessage       `json:"entries,omitempty"`
	Removal   *MembershipEntry        `json:"removal,omitempty"`
}

type LobbyHooks struct {
	PeerLimit     int
	Now           func() time.Time
	Authorize     func(DeviceID) bool
	Opened        func(*Session)
	Request       func(*Session) (LobbyMessage, bool)
	Handle        func(*Session, LobbyMessage) (LobbyMessage, bool)
	Expire        func(time.Time)
	RotationState func() (MembershipState, bool)
	Rotate        func(MembershipHash, time.Time)
	Device        DeviceID
}

type lobbyPacket struct {
	Message  *LobbyMessage  `json:"message,omitempty"`
	Rotation MembershipHash `json:"rotation"`
}

type lobbyPeer struct {
	session   *Session
	initiator *SessionInitiator
	responder *SessionResponder
	seen      time.Time
	started   time.Time
	rotation  lobbyRotationOffer

	assembly         []byte
	chunks           uint16
	next             uint16
	assemblyStarted  time.Time
	assemblyProgress time.Time
}

func (peer *lobbyPeer) assemblyExpired(stamp time.Time) bool {
	return peer.chunks != 0 && (stamp.Sub(peer.assemblyProgress) >= lobbyAssemblyIdle || stamp.Sub(peer.assemblyStarted) >= lobbyAssemblyMaxAge)
}

func RunLobby(ctx context.Context, stream MemberStream, scope RendezvousScope, key ed25519.PrivateKey, hooks LobbyHooks) {
	chunkSize := lobbyChunk
	if bounded, ok := stream.(interface{ frameLimit() int }); ok {
		chunkSize = min(chunkSize, bounded.frameLimit()-4-SessionRecordOverhead)
		if chunkSize <= 0 {
			_ = stream.Close()
			return
		}
	}
	now := hooks.Now
	if now == nil {
		now = time.Now
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer stream.Close()
	local := stream.Tag()
	endpoint, err := NewSessionEndpoint(SessionConfig{Room: scope.Room, Epoch: scope.Epoch, PSK: scope.Secret, Local: local, Identity: key, Now: now})
	if err != nil {
		return
	}
	frames := make(chan Frame)
	go func() {
		defer close(frames)
		for {
			frame, err := stream.Receive(ctx)
			if err != nil {
				return
			}
			select {
			case frames <- frame:
			case <-ctx.Done():
				return
			}
		}
	}()
	peers := make(map[Tag]*lobbyPeer)
	buffered := 0
	var election lobbyRotationElection
	send := func(tag Tag, peer *lobbyPeer, packet lobbyPacket) {
		if !hooks.Authorize(peer.session.Peer()) {
			return
		}
		body, err := json.Marshal(packet)
		if err != nil || len(body) > lobbyMaxMessage {
			return
		}
		defer clear(body)
		total := uint16((len(body) + chunkSize - 1) / chunkSize)
		for offset := 0; offset < len(body); offset += chunkSize {
			chunk := binary.BigEndian.AppendUint16(nil, total)
			chunk = binary.BigEndian.AppendUint16(chunk, uint16(offset/chunkSize))
			chunk = append(chunk, body[offset:min(offset+chunkSize, len(body))]...)
			record, err := peer.session.Seal(chunk)
			clear(chunk)
			if err != nil || stream.Send(ctx, tag, record) != nil {
				return
			}
		}
	}
	beacon := func() {
		if scope.Historical {
			return
		}
		var nonce [32]byte
		rand.Read(nonce[:])
		body := sessionHeaderFor(lobbyBeacon, nonce, now())
		mac := sessionMAC(endpoint.state.macKey, local, Tag{}, body)
		_ = stream.Send(ctx, Tag{}, append(body, mac[:]...))
	}
	resetAssembly := func(peer *lobbyPeer) {
		buffered -= cap(peer.assembly)
		clear(peer.assembly)
		peer.assembly, peer.chunks, peer.next = nil, 0, 0
		peer.assemblyStarted, peer.assemblyProgress = time.Time{}, time.Time{}
	}
	defer func() {
		for _, peer := range peers {
			resetAssembly(peer)
		}
	}()
	remove := func(tag Tag, peer *lobbyPeer) {
		if peer != nil {
			resetAssembly(peer)
			delete(peers, tag)
		}
	}
	beacon()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			stamp := now()
			beacon()
			var projection MembershipState
			var ready bool
			if hooks.RotationState != nil {
				projection, ready = hooks.RotationState()
			}
			for tag, peer := range peers {
				if stamp.Sub(peer.seen) > 8*time.Second || stamp.Sub(peer.started) > 15*time.Minute || peer.session != nil && !hooks.Authorize(peer.session.Peer()) {
					remove(tag, peer)
					continue
				}
				if peer.session == nil {
					continue
				}
				if peer.assemblyExpired(stamp) {
					resetAssembly(peer)
				}
				var packet lobbyPacket
				if ready {
					packet.Rotation = projection.Revision
				}
				if message, ok := hooks.Request(peer.session); ok {
					packet.Message = &message
					if message.Removal != nil {
						packet.Rotation = MembershipHash{}
					}
				}
				send(tag, peer, packet)
			}
			if hooks.Expire != nil {
				hooks.Expire(stamp)
			}
			if hooks.RotationState != nil {
				election.reconcile(hooks, peers, projection, ready, stamp)
			}
		case frame, ok := <-frames:
			if !ok {
				return
			}
			peer := peers[frame.Sender]
			if frame.Left {
				remove(frame.Sender, peer)
				continue
			}
			if len(frame.Body) < 2 || frame.Sender == (Tag{}) || frame.Sender == local || frame.Body[0] != SessionVersion {
				continue
			}
			stamp := now()
			if frame.Body[1] == lobbyBeacon {
				if scope.Mailbox && scope.Listen || !scope.Mailbox && !scope.Historical && string(local[:]) >= string(frame.Sender[:]) || peer != nil || len(peers) >= hooks.PeerLimit || len(frame.Body) != sessionHeader+sessionMACSize || !sessionFresh(sessionTimestamp(frame.Body), stamp, sessionWindow) {
					continue
				}
				mac := sessionMAC(endpoint.state.macKey, frame.Sender, Tag{}, frame.Body[:sessionHeader])
				if !hmac.Equal(mac[:], frame.Body[sessionHeader:]) || endpoint.state.admit(stamp, &sessionHello{from: frame.Sender, id: [32]byte(frame.Body[10:sessionHeader])}, sessionTimestamp(frame.Body)) != nil {
					continue
				}
				var start *SessionInitiator
				var body []byte
				var err error
				if scope.Mailbox {
					start, body, err = endpoint.StartMailbox(frame.Sender, scope.Secret)
				} else {
					start, body, err = endpoint.Start(frame.Sender)
				}
				if err == nil && stream.Send(ctx, frame.Sender, body) == nil {
					peers[frame.Sender] = &lobbyPeer{initiator: start, started: stamp, seen: stamp}
				}
				continue
			}
			switch SessionFrameType(frame.Body) {
			case SessionB1, SessionMailboxHello:
				if scope.Historical || peer != nil || len(peers) >= hooks.PeerLimit {
					continue
				}
				var pending *SessionResponder
				var body []byte
				var err error
				if scope.Mailbox && scope.Listen && frame.Body[1] == SessionMailboxHello {
					pending, body, err = endpoint.AcceptMailbox(frame.Sender, scope.Secret, frame.Body)
				} else if !scope.Mailbox && frame.Body[1] == SessionB1 {
					pending, body, err = endpoint.Accept(frame.Sender, frame.Body)
				} else {
					continue
				}
				if err == nil && stream.Send(ctx, frame.Sender, body) == nil {
					peers[frame.Sender] = &lobbyPeer{responder: pending, started: stamp, seen: stamp}
				}
			case SessionB2:
				if peer == nil || peer.initiator == nil {
					continue
				}
				session, body, err := peer.initiator.Finish(frame.Sender, frame.Body)
				if err == nil && hooks.Authorize(session.Peer()) && stream.Send(ctx, frame.Sender, body) == nil {
					peer.session, peer.initiator, peer.seen = session, nil, stamp
					if hooks.Opened != nil {
						hooks.Opened(session)
					}
				} else {
					remove(frame.Sender, peer)
				}
			case SessionB4:
				if peer == nil || peer.responder == nil {
					continue
				}
				session, err := peer.responder.Confirm(frame.Sender, frame.Body)
				if err == nil && hooks.Authorize(session.Peer()) {
					peer.session, peer.responder, peer.seen = session, nil, stamp
					if hooks.Opened != nil {
						hooks.Opened(session)
					}
				}
			case SessionB5:
				if peer == nil || peer.session == nil || len(frame.Body) > chunkSize+4+SessionRecordOverhead {
					continue
				}
				chunk, err := peer.session.Open(frame.Sender, frame.Body)
				if err != nil {
					continue
				}
				if len(chunk) <= 4 || !hooks.Authorize(peer.session.Peer()) {
					resetAssembly(peer)
					clear(chunk)
					continue
				}
				peer.seen = stamp
				if peer.assemblyExpired(stamp) {
					resetAssembly(peer)
				}
				total, index := binary.BigEndian.Uint16(chunk[:2]), binary.BigEndian.Uint16(chunk[2:4])
				if total == 0 || int(total) > (lobbyMaxMessage+chunkSize-1)/chunkSize || index >= total {
					resetAssembly(peer)
					clear(chunk)
					continue
				}
				if index == 0 {
					resetAssembly(peer)
					peer.chunks, peer.assemblyStarted = total, stamp
				}
				need := len(peer.assembly) + len(chunk) - 4
				if index != peer.next || total != peer.chunks || need > lobbyMaxMessage {
					resetAssembly(peer)
					clear(chunk)
					continue
				}
				if current := cap(peer.assembly); need > current {
					if need-current > lobbyAssemblyBudget-buffered {
						for _, other := range peers {
							if other != peer && other.assemblyExpired(stamp) {
								resetAssembly(other)
							}
						}
					}
					available := current + lobbyAssemblyBudget - buffered
					if need > available {
						resetAssembly(peer)
						clear(chunk)
						continue
					}
					capacity := min(max(2*current, need), available, lobbyMaxMessage)
					assembly := make([]byte, len(peer.assembly), capacity)
					copy(assembly, peer.assembly)
					clear(peer.assembly)
					peer.assembly = assembly
					buffered += capacity - current
				}
				peer.assembly = append(peer.assembly, chunk[4:]...)
				clear(chunk)
				peer.next++
				peer.assemblyProgress = stamp
				if peer.next != total {
					continue
				}
				var packet lobbyPacket
				err = json.Unmarshal(peer.assembly, &packet)
				resetAssembly(peer)
				if err != nil {
					continue
				}
				peer.rotation = lobbyRotationOffer{revision: packet.Rotation, seen: stamp}
				if packet.Message != nil {
					if reply, ok := hooks.Handle(peer.session, *packet.Message); ok {
						send(frame.Sender, peer, lobbyPacket{Message: &reply})
					}
				}
			}
		}
	}
}
