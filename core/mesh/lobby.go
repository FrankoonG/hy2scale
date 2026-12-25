package mesh

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	mathrand "math/rand/v2"
	"time"

	"golang.org/x/time/rate"
)

const (
	lobbyBeacon byte = 7
	// lobbyRetainedBeacon: a retained lobby is here; it accepts no handshake
	// but starts one when answered with a beacon
	lobbyRetainedBeacon byte = 8
	// lobbyNotice: a retained lobby's copy of a signed removal entry, sent to
	// a beacon (MAC'd with the lobby key, no handshake) or to the removed
	// device once it showed itself in a handshake; an empty one marks a
	// beacon answered
	lobbyNotice     byte = 9
	lobbyNoticeMax       = 2048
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
	// Shown names the session (admissionSessionName) whose code (Session.SAS)
	// the sender displays for an admission that waits for approval; the devices
	// meet in several sessions, and both must display the same one
	Shown string `json:"shown,omitempty"`

	// unsaved (never sent): the request is not answered yet, this device's
	// own membership is still being written; the lobby asks again
	unsaved bool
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
	// Quiet: the peer is reached another way (a direct path, a node room);
	// on public relays its session is then kept without keepalives
	Quiet func(DeviceID) bool
	// Notices: in a retained lobby, the removal entries (JSON) to send to a
	// device beaconing there before any handshake; RemovalNotice: the entry
	// of a device that showed itself in a handshake there and is not
	// authorized (nil: none). Notice receives one in a current lobby.
	Notices       func() [][]byte
	RemovalNotice func(DeviceID) []byte
	Notice        func([]byte)
	// Behind: the peer's request names history this device does not have, so
	// this device's own request is due now, not at the next keepalive (one to
	// a quiet peer would never be)
	Behind func(DeviceID, LobbyMessage) bool
	// LeaveNotice: the entry by which a device that is not authorized left
	// the network itself (nil: it did not), sent back to it as a notice: it
	// keeps offering the entry until it gets one
	LeaveNotice func(DeviceID) []byte
	// ResponderRank: in a retained lobby, this device's turn to answer a
	// beacon from tag now (0 at once; n after n·historicalFallback, only when
	// no other member has answered by then; negative: never). One member
	// answers, so a beaconing device cannot count the members online by
	// their answers.
	ResponderRank func(tag Tag, now time.Time) int
}

// deferredBeacon: a retained-lobby beacon this device answers at due unless
// another member answered it after since.
type deferredBeacon struct {
	since, due time.Time
	body       []byte
}

type lobbyPacket struct {
	Message  *LobbyMessage  `json:"message,omitempty"`
	Rotation MembershipHash `json:"rotation"`
}

// lobbyPacing: how often a lobby speaks. In a node room and on public relays
// alike it beacons when it opens or reconnects, then every 30-60 s, and answers a newcomer's beacon at
// once (so meeting takes a round trip, not a beacon period); an established
// peer is sent a packet when it changed (a transfer in progress moves at the
// same pace as in a room), otherwise as a keepalive every 20-40 s, or every
// 10-15 s while an admission or catch-up waits on it (approvals and transfers
// expire after lobbyTransferIdle). A newcomer is answered at most once per
// answerRepeat, so a handshake that keeps failing does not loop.
type lobbyPacing struct {
	beacon, beaconJitter       time.Duration // 0: every tick
	keepalive, keepaliveJitter time.Duration // 0: every tick
	busyKeepalive              time.Duration
	idle                       time.Duration // an established peer silent this long is dropped
	handshake                  time.Duration // a handshake not done this long is dropped
	answer                     time.Duration // least gap between answering beacons; 0: never answer
	answerRepeat               time.Duration // least gap between answers to one tag
}

var (
	// a node room is paced as the public relays are (an idle lobby on a busy
	// connection is room bandwidth and a pattern of its own): only meeting is
	// quicker there
	roomLobbyPacing = lobbyPacing{beacon: 30 * time.Second, beaconJitter: 30 * time.Second,
		keepalive: 20 * time.Second, keepaliveJitter: 20 * time.Second, busyKeepalive: 10 * time.Second,
		idle: 110 * time.Second, handshake: 15 * time.Second, answer: time.Second, answerRepeat: 10 * time.Second}
	publicLobbyPacing = lobbyPacing{beacon: 30 * time.Second, beaconJitter: 30 * time.Second,
		keepalive: 20 * time.Second, keepaliveJitter: 20 * time.Second, busyKeepalive: 10 * time.Second,
		idle: 110 * time.Second, handshake: 15 * time.Second, answer: 2 * time.Second, answerRepeat: 10 * time.Second}
)

func jittered(base, jitter time.Duration) time.Duration {
	if jitter <= 0 {
		return base
	}
	return base + mathrand.N(jitter)
}

// A retained (historical) lobby answers nobody and only starts handshakes, at
// a bounded rate and once per beacon tag, so a member back from an old epoch
// can catch up. The responder of a handshake shows its identity first, so
// starting it lets this device see who answered before showing its own; the
// handshake completes only with a current member (hooks.Authorize: a removed
// device is refused, as the ledger says). It beacons once, when it opens.
const (
	historicalStartEvery = 5 * time.Second
	historicalTagOnce    = 30 * time.Second
	historicalFallback   = 2 * time.Second  // the next member's turn to answer
	historicalReply      = time.Second      // a beacon this soon after ours answers it
	historicalAnswerOnce = 20 * time.Second // a tag answered this lately is not answered again
	lobbyRotationRepeat  = 4 * time.Second  // a rotation offer counts while 8 s fresh
	// least gap between requests sent early for the same history of a peer:
	// two devices whose histories do not merge must not keep each other going
	lobbyPullRepeat = 30 * time.Second
	// a quiet peer (reached another way, hooks.Quiet) is sent packets only
	// when they change and is kept this long without hearing from it
	quietIdle = 15 * time.Minute
	// a request held until this device's membership is saved is at most this
	// long encoded (a member's own are a few KiB); a longer one is dropped
	lobbyWaitingMax = 64 << 10
)

type lobbyPeer struct {
	session   *Session
	initiator *SessionInitiator
	responder *SessionResponder
	seen      time.Time
	started   time.Time
	rotation  lobbyRotationOffer

	lastPacket []byte
	lastSent   time.Time
	keepalive  time.Duration

	// pulled: the peer's revision this device last asked for early, and when
	pulled   MembershipHash
	pulledAt time.Time

	// waiting: the peer's last request, not answered because this device's
	// membership was being saved: handled again each tick until it is. The
	// peer sends an unchanged request again only after 20-40 s, or never
	// (hooks.Quiet), and other members take its beacon for answered
	waiting *LobbyMessage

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
	pacing := roomLobbyPacing
	if paced, ok := stream.(interface{ lobbyPacing() lobbyPacing }); ok {
		pacing = paced.lobbyPacing()
	}
	refresher, _ := stream.(interface{ generation() uint64 })
	var generation uint64
	if refresher != nil {
		generation = refresher.generation()
	}
	historicalStarts := rate.NewLimiter(rate.Every(historicalStartEvery), 2)
	historicalTags := make(map[Tag]time.Time)
	// quiet: an established peer this device reaches another way (a direct
	// path, a node room): only changes are sent, no keepalives
	quiet := func(peer *lobbyPeer) bool {
		return pacing.keepalive > 0 && hooks.Quiet != nil && peer.session != nil && hooks.Quiet(peer.session.Peer())
	}
	peers := make(map[Tag]*lobbyPeer)
	buffered := 0
	var election lobbyRotationElection
	// send: a packet to an established peer; keepalive packets equal to the
	// last one sent are skipped until the peer's keepalive is due
	send := func(tag Tag, peer *lobbyPeer, packet lobbyPacket, keepalive bool) {
		if !hooks.Authorize(peer.session.Peer()) {
			return
		}
		body, err := json.Marshal(packet)
		if err != nil || len(body) > lobbyMaxMessage {
			return
		}
		if keepalive && pacing.keepalive > 0 {
			stamp := now()
			same := bytes.Equal(body, peer.lastPacket)
			// a rotation offer counts only while fresh (the election's 8 s):
			// repeated every lobbyRotationRepeat, to quiet peers as well
			rotating := packet.Rotation != (MembershipHash{})
			if rotating && peer.keepalive > lobbyRotationRepeat {
				peer.keepalive = lobbyRotationRepeat
			}
			if same && (stamp.Sub(peer.lastSent) < peer.keepalive || quiet(peer) && !rotating) ||
				scope.Historical && packet.Message == nil {
				// a retained lobby keeps no session alive once it is idle,
				// nor does any lobby with a peer reached another way
				clear(body)
				return
			}
			clear(peer.lastPacket)
			peer.lastPacket, peer.lastSent = bytes.Clone(body), stamp
			peer.keepalive = jittered(pacing.keepalive, pacing.keepaliveJitter)
			if message := packet.Message; message != nil && (message.Join != nil || message.Complete != nil ||
				message.Cursor != nil || message.WantKey || message.Removal != nil) {
				// admission or catching up: the other side waits on it
				peer.keepalive = jittered(pacing.busyKeepalive, pacing.busyKeepalive/2)
			}
			if rotating {
				peer.keepalive = min(peer.keepalive, lobbyRotationRepeat)
			}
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
	var tellLeave func(tag Tag, device DeviceID, stamp time.Time) bool
	// size: the encoded length of message
	handle := func(tag Tag, peer *lobbyPeer, message LobbyMessage, size int) {
		reply, ok := hooks.Handle(peer.session, message)
		if message.Request {
			peer.waiting = nil
		}
		if message.Removal != nil && tellLeave(tag, peer.session.Peer(), now()) {
			// taken: told at once, this lobby may close with the epoch
			return
		}
		if ok {
			send(tag, peer, lobbyPacket{Message: &reply}, false)
		} else if reply.unsaved && size <= lobbyWaitingMax {
			message.Directory = nil // taken in already
			peer.waiting = &message
		}
	}
	// a retained lobby beacons only when it opens or reconnects, with a
	// beacon of its own kind: members still on that epoch answer it with
	// theirs, and the retained lobby starts the handshake
	var retainedBeaconAt, otherRetainedAt time.Time
	beacon := func() {
		kind := lobbyBeacon
		if scope.Historical {
			kind = lobbyRetainedBeacon
		}
		var nonce [32]byte
		rand.Read(nonce[:])
		body := sessionHeaderFor(kind, nonce, now())
		mac := sessionMAC(endpoint.state.macKey, local, Tag{}, body)
		if scope.Historical {
			retainedBeaconAt = now()
		}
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
	// notice: a notice frame to tag (entry empty: only a mark that the
	// beacon was answered, ignored on receipt)
	notice := func(tag Tag, entry []byte, stamp time.Time) {
		if len(entry) > lobbyNoticeMax {
			return
		}
		body := append(sessionHeaderFor(lobbyNotice, [32]byte{}, stamp), entry...)
		rand.Read(body[10:sessionHeader])
		mac := sessionMAC(endpoint.state.macKey, local, tag, body)
		_ = stream.Send(ctx, tag, append(body, mac[:]...))
	}
	// tellRemoval: a device refused in a retained lobby (shown in a
	// handshake, or its session no longer authorized) gets the entry of its
	// own removal, if it was removed (hooks.RemovalNotice)
	tellRemoval := func(tag Tag, device DeviceID, stamp time.Time) {
		if scope.Historical && hooks.RemovalNotice != nil {
			if entry := hooks.RemovalNotice(device); entry != nil {
				notice(tag, entry, stamp)
			}
		}
	}
	tellLeave = func(tag Tag, device DeviceID, stamp time.Time) bool {
		if hooks.LeaveNotice == nil {
			return false
		}
		entry := hooks.LeaveNotice(device)
		if entry != nil {
			notice(tag, entry, stamp)
		}
		return entry != nil
	}
	// observer: the room tells which tags a retained lobby's answer went to
	observer, _ := stream.(interface{ answeredSince(Tag, time.Time) bool })
	// deferred: beacons in a retained lobby this device answers only if no
	// other member has by its turn (the room tells which tags others wrote
	// to), or once its handshake budget allows
	deferred := make(map[Tag]deferredBeacon)
	// startHistorical answers a beacon in a retained lobby: the removals
	// made up to that epoch (hooks.Notices: a device removed then learns its
	// removal, and of nothing later) go to whoever beacons there, without a
	// handshake, then a handshake only a current member completes. The
	// beaconer shows its identity first: a device refused then gets the
	// entry of its own removal (one made in a later epoch too) and nothing
	// else, nor who sent it
	startHistorical := func(sender Tag, beaconBody []byte, stamp time.Time) {
		for tag, at := range historicalTags {
			if stamp.Sub(at) >= historicalTagOnce {
				delete(historicalTags, tag)
			}
		}
		if _, tried := historicalTags[sender]; tried || len(historicalTags) >= 4*hooks.PeerLimit+16 ||
			observer != nil && observer.answeredSince(sender, stamp.Add(-historicalAnswerOnce)) {
			// one answer per beaconer however many members hold the lobby:
			// a tag answered lately, by this device or by another member
			// (whatever turn each took, however lately it opened the lobby
			// or took the beacon in), is not answered again until
			// historicalAnswerOnce has passed
			return
		}
		if !historicalStarts.AllowN(stamp, 1) {
			// the handshake budget is spent (a lobby opening is answered
			// by every device still on its epoch at once): the answer waits
			// for it rather than for the beaconer's next beacon, 30-60 s
			// on, while a member behind on the epochs still takes a device
			// removed there for a member
			if _, waiting := deferred[sender]; !waiting && len(deferred) < 4*hooks.PeerLimit+16 {
				deferred[sender] = deferredBeacon{since: stamp, due: stamp.Add(historicalStartEvery), body: bytes.Clone(beaconBody)}
			}
			return
		}
		historicalTags[sender] = stamp
		// the answer begins with notice frames, an empty one when there is
		// no removal (ignored on receipt): other members see that it was
		// answered and do not answer too
		var notices [][]byte
		if hooks.Notices != nil {
			notices = hooks.Notices()
		}
		sent := 0
		for _, entry := range notices {
			if len(entry) <= lobbyNoticeMax {
				notice(sender, entry, stamp)
				sent++
			}
		}
		if sent == 0 {
			notice(sender, nil, stamp)
		}
		if endpoint.state.admit(stamp, &sessionHello{from: sender, id: [32]byte(beaconBody[10:sessionHeader])}, sessionTimestamp(beaconBody)) != nil {
			return
		}
		var start *SessionInitiator
		var body []byte
		var err error
		if scope.Mailbox {
			start, body, err = endpoint.StartMailbox(sender, scope.Secret)
		} else {
			start, body, err = endpoint.Start(sender)
		}
		if err == nil && stream.Send(ctx, sender, body) == nil {
			peers[sender] = &lobbyPeer{initiator: start, started: stamp, seen: stamp}
		}
	}
	beacon()
	nextBeacon := now().Add(jittered(pacing.beacon, pacing.beaconJitter))
	var lastAnswer time.Time
	answerPending := false
	answered := make(map[Tag]time.Time)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			stamp := now()
			if refresher != nil {
				if current := refresher.generation(); current != generation {
					generation = current
					if !scope.Historical {
						beacon() // the relay connection was re-established
						nextBeacon = stamp.Add(jittered(pacing.beacon, pacing.beaconJitter))
					}
				}
			}
			if !stamp.Before(nextBeacon) {
				if !scope.Historical {
					beacon()
				}
				nextBeacon = stamp.Add(jittered(pacing.beacon, pacing.beaconJitter))
			}
			if answerPending && stamp.Sub(lastAnswer) >= pacing.answer {
				answerPending, lastAnswer = false, stamp
				beacon()
			}
			for tag, item := range deferred {
				if stamp.Before(item.due) {
					continue
				}
				delete(deferred, tag)
				if observer != nil && observer.answeredSince(tag, item.since) || !sessionFresh(sessionTimestamp(item.body), stamp, sessionWindow) {
					continue
				}
				startHistorical(tag, item.body, stamp)
			}
			var projection MembershipState
			var ready bool
			if hooks.RotationState != nil {
				projection, ready = hooks.RotationState()
			}
			for tag, peer := range peers {
				idle := pacing.idle
				if peer.session == nil {
					idle = pacing.handshake
				} else if quiet(peer) {
					idle = quietIdle
				}
				if stamp.Sub(peer.seen) > idle || stamp.Sub(peer.started) > 15*time.Minute {
					remove(tag, peer)
					continue
				}
				if peer.session != nil && !hooks.Authorize(peer.session.Peer()) {
					// the session ends; in a retained lobby a member removed
					// meanwhile is told so (one behind on the epochs gets it
					// at once, not at its next beacon)
					tellRemoval(tag, peer.session.Peer(), stamp)
					tellLeave(tag, peer.session.Peer(), stamp)
					remove(tag, peer)
					continue
				}
				if peer.session == nil {
					continue
				}
				if peer.assemblyExpired(stamp) {
					resetAssembly(peer)
				}
				if peer.waiting != nil {
					handle(tag, peer, *peer.waiting, 0)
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
				send(tag, peer, packet, true)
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
			if frame.Body[1] == lobbyBeacon || frame.Body[1] == lobbyRetainedBeacon {
				retained := frame.Body[1] == lobbyRetainedBeacon
				if retained && scope.Historical {
					otherRetainedAt = stamp
				}
				if retained && (scope.Historical || scope.Mailbox) || peer != nil || len(peers) >= hooks.PeerLimit ||
					len(frame.Body) != sessionHeader+sessionMACSize || !sessionFresh(sessionTimestamp(frame.Body), stamp, sessionWindow) {
					continue
				}
				mac := sessionMAC(endpoint.state.macKey, frame.Sender, Tag{}, frame.Body[:sessionHeader])
				if !hmac.Equal(mac[:], frame.Body[sessionHeader:]) {
					continue
				}
				if retained || scope.Mailbox && scope.Listen || !scope.Mailbox && !scope.Historical && string(local[:]) >= string(frame.Sender[:]) {
					// the newcomer starts the handshake: tell it at once that
					// this device is here rather than at the next beacon
					// (one beacon answers every newcomer: one within the
					// answer gap is sent when the gap ends, not dropped)
					if pacing.answer > 0 && stamp.Sub(answered[frame.Sender]) >= pacing.answerRepeat {
						if len(answered) >= 4*hooks.PeerLimit+16 {
							for tag, at := range answered {
								if stamp.Sub(at) >= pacing.answerRepeat {
									delete(answered, tag)
								}
							}
						}
						if len(answered) < 4*hooks.PeerLimit+16 {
							answered[frame.Sender] = stamp
							if stamp.Sub(lastAnswer) >= pacing.answer {
								lastAnswer = stamp
								beacon()
							} else {
								answerPending = true
							}
						}
					}
					continue
				}
				if scope.Historical && hooks.ResponderRank != nil {
					// one member answers: the first by rank at once, the next
					// ones only when nobody has answered by their turn (the
					// first may not hold this lobby: a member still in that
					// epoch, offline from the others' view)
					rank := hooks.ResponderRank(frame.Sender, stamp)
					if rank < 0 {
						continue
					}
					switch {
					case stamp.Sub(retainedBeaconAt) < historicalReply:
						// an answer to this lobby's own beacon (it told who
						// is here already): a member still in that epoch
						rank = 0
					case rank == 0 && stamp.Sub(otherRetainedAt) < historicalReply:
						// it may answer another member's: that one goes first
						rank = 1
					}
					if rank > 0 {
						if _, waiting := deferred[frame.Sender]; !waiting && len(deferred) < 4*hooks.PeerLimit+16 {
							deferred[frame.Sender] = deferredBeacon{since: stamp, due: stamp.Add(time.Duration(rank) * historicalFallback), body: bytes.Clone(frame.Body)}
						}
						continue
					}
				}
				if scope.Historical {
					startHistorical(frame.Sender, frame.Body, stamp)
					continue
				}
				if endpoint.state.admit(stamp, &sessionHello{from: frame.Sender, id: [32]byte(frame.Body[10:sessionHeader])}, sessionTimestamp(frame.Body)) != nil {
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
			if frame.Body[1] == lobbyNotice {
				body := frame.Body
				if scope.Historical || scope.Mailbox || hooks.Notice == nil || len(body) <= sessionHeader+sessionMACSize ||
					len(body) > sessionHeader+lobbyNoticeMax+sessionMACSize || !sessionFresh(sessionTimestamp(body), stamp, sessionWindow) {
					continue
				}
				signed := body[:len(body)-sessionMACSize]
				if mac := sessionMAC(endpoint.state.macKey, frame.Sender, local, signed); hmac.Equal(mac[:], body[len(signed):]) {
					hooks.Notice(bytes.Clone(signed[sessionHeader:]))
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
				authorized := err == nil && hooks.Authorize(session.Peer())
				if authorized && stream.Send(ctx, frame.Sender, body) == nil {
					peer.session, peer.initiator, peer.seen = session, nil, stamp
					if hooks.Opened != nil {
						hooks.Opened(session)
					}
				} else {
					if err == nil && !authorized {
						tellRemoval(frame.Sender, session.Peer(), stamp)
						tellLeave(frame.Sender, session.Peer(), stamp)
					}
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
				} else if err == nil {
					tellLeave(frame.Sender, session.Peer(), stamp)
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
				size := len(peer.assembly)
				err = json.Unmarshal(peer.assembly, &packet)
				resetAssembly(peer)
				if err != nil {
					continue
				}
				peer.rotation = lobbyRotationOffer{revision: packet.Rotation, seen: stamp}
				if message := packet.Message; message != nil {
					if message.Request && hooks.Behind != nil && hooks.Behind(peer.session.Peer(), *message) &&
						(message.Known != peer.pulled || stamp.Sub(peer.pulledAt) >= lobbyPullRepeat) {
						peer.pulled, peer.pulledAt = message.Known, stamp
						clear(peer.lastPacket)
						peer.lastPacket = nil // sent at the next tick
					}
					handle(frame.Sender, peer, *packet.Message, size)
				}
			}
		}
	}
}
