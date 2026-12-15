package mesh

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	mathrand "math/rand/v2"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// Public rooms carry sealed frames on topics derived from the scope secret.
//
// Topics rotate hourly, but each scope's hour starts at its own offset (from
// the scope secret), and a room watches the next topic a few minutes before
// its period starts and the previous one a few minutes after, so no device
// switches all its topics at a common instant and a room survives a period
// change (same tag, same sessions). A sealed frame is padded by a random
// length. Every received frame is authenticated (AES-GCM) before anything
// else; only authentic frames from another device count against the room's
// rate limit. Topic names are secret material of the members and never go on
// the wire: a Nostr lane derives the topic's NIP-46 key pair from them, an
// MQTT lane maps them to ordinary topic paths. A frame for one member goes,
// where the lane can address it, to the lane key that member's frames came
// from (on Nostr, as the topic key's reply).
const (
	publicHeader    = 16 + 16 + 8 + 2
	publicFrameMax  = 3072
	publicFrameMin  = publicHeader + 28 + 2 // the smallest frame (a two-byte body)
	publicBodyLimit = publicFrameMax - 28 - publicHeader
	publicFreshness = time.Minute
	publicPeriod    = time.Hour
	publicOverlap   = 3 * time.Minute
)

// publicFrameSize: the sealed size of a frame carrying body bytes: a random
// padding up to a quarter of the frame (no fixed sizes on a broker; a Nostr
// event pads it again, to a NIP-44 length).
func publicFrameSize(body int) int {
	size := body + publicHeader + 28
	return min(size+mathrand.N(16+size/4), publicFrameMax)
}

func publicFrameSizeValid(size int) bool {
	return size >= publicFrameMin && size <= publicFrameMax
}

// secp256k1's field prime; a topic name is an x-coordinate on the curve
// y² = x³ + 7.
var secp256k1P, _ = new(big.Int).SetString("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f", 16)

// publicTopicName lifts material to a valid x-only public key: hashed again
// until x < p and x³ + 7 is a square mod p (two tries on average).
func publicTopicName(material [32]byte) string {
	exponent := new(big.Int).Rsh(new(big.Int).Sub(secp256k1P, big.NewInt(1)), 1)
	for {
		x := new(big.Int).SetBytes(material[:])
		if x.Cmp(secp256k1P) < 0 {
			value := new(big.Int).Exp(x, big.NewInt(3), secp256k1P)
			value.Add(value, big.NewInt(7)).Mod(value, secp256k1P)
			if value.Sign() == 0 || new(big.Int).Exp(value, exponent, secp256k1P).Cmp(big.NewInt(1)) == 0 {
				return hex.EncodeToString(material[:])
			}
		}
		material = sha256.Sum256(material[:])
	}
}

func publicLaneMaterial(scope RendezvousScope, period int64, label string) [32]byte {
	mac := hmac.New(sha256.New, scope.Secret[:])
	mac.Write([]byte(label))
	mac.Write(scope.Room[:])
	mac.Write(binary.BigEndian.AppendUint64(nil, scope.Epoch))
	mac.Write(binary.BigEndian.AppendUint64(nil, uint64(period)))
	return [32]byte(mac.Sum(nil))
}

// publicPeriodOffset: where this scope's hour starts (seconds past the hour).
func publicPeriodOffset(scope RendezvousScope) int64 {
	material := publicLaneMaterial(scope, 0, "period-offset")
	return int64(binary.BigEndian.Uint64(material[:8]) % uint64(publicPeriod/time.Second))
}

func publicPeriodAt(scope RendezvousScope, now time.Time) int64 {
	return (now.Unix() - publicPeriodOffset(scope)) / int64(publicPeriod/time.Second)
}

func publicPeriodStart(scope RendezvousScope, period int64) time.Time {
	return time.Unix(period*int64(publicPeriod/time.Second)+publicPeriodOffset(scope), 0)
}

// publicPeriods: the periods whose topics a room watches at now.
func publicPeriods(scope RendezvousScope, now time.Time) []int64 {
	period := publicPeriodAt(scope, now)
	periods := []int64{period}
	if now.Sub(publicPeriodStart(scope, period)) < publicOverlap {
		periods = append(periods, period-1)
	}
	if publicPeriodStart(scope, period+1).Sub(now) < publicOverlap {
		periods = append(periods, period+1)
	}
	return periods
}

type publicPeriodKey struct {
	topic string
	aead  cipher.AEAD
}

func newPublicKey(scope RendezvousScope, period int64) (publicPeriodKey, error) {
	name := publicLaneMaterial(scope, period, "topic")
	key := publicLaneMaterial(scope, period, "frame")
	defer clear(key[:])
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return publicPeriodKey{}, err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return publicPeriodKey{}, err
	}
	return publicPeriodKey{topic: publicTopicName(name), aead: aead}, nil
}

type publicLobby struct {
	hub    *laneHub
	scope  RendezvousScope
	tag    Tag
	member bool
	limit  *rate.Limiter
	inbox  chan LaneMessage
	closed chan struct{}
	once   sync.Once

	// direct: a room on one session of its own, for one period's topic
	// (OpenPublicLobby on a lane without LaneConnector)
	direct       LaneSession
	directPeriod int64

	mu      sync.Mutex
	seen    map[[12]byte]time.Time
	keys    map[int64]publicPeriodKey
	from    map[Tag]string    // a device's lane key, from its last authentic frame
	answers map[Tag]time.Time // tags another device last wrote to
}

// answeredSince: another device wrote to tag after since.
func (room *publicLobby) answeredSince(tag Tag, since time.Time) bool {
	room.mu.Lock()
	defer room.mu.Unlock()
	at, ok := room.answers[tag]
	return ok && !at.Before(since)
}

// OpenPublicLobby adapts one lane to the authenticated membership lobby for
// the period of now. It accepts only session control frames, not the room
// data plane. A LaneConnector lane gets a connection of its own, which
// follows the clock; any other lane gets one session on that period's topic.
func OpenPublicLobby(ctx context.Context, lane Lane, scope RendezvousScope, now time.Time) (MemberStream, error) {
	if _, ok := lane.(LaneConnector); ok {
		hub := newLaneHub(context.Background(), nil, PublicEndpoint{}, lane)
		room, err := openPublicRoom(ctx, hub, scope, now, false)
		if err != nil {
			hub.cancel()
			return nil, err
		}
		return room, nil
	}
	room := newPublicRoom(nil, scope, false)
	room.directPeriod = publicPeriodAt(scope, now)
	key, err := room.key(room.directPeriod)
	if err != nil {
		return nil, err
	}
	session, err := lane.Open(ctx, LaneTopic{Name: key.topic})
	if err != nil {
		return nil, err
	}
	room.direct = session
	return room, nil
}

func newPublicRoom(hub *laneHub, scope RendezvousScope, member bool) *publicLobby {
	room := &publicLobby{hub: hub, scope: scope, member: member, limit: rate.NewLimiter(32, 64),
		inbox: make(chan LaneMessage, hubRoomQueue), closed: make(chan struct{}),
		seen: make(map[[12]byte]time.Time), keys: make(map[int64]publicPeriodKey)}
	rand.Read(room.tag[:])
	return room
}

func openPublicRoom(ctx context.Context, hub *laneHub, scope RendezvousScope, now time.Time, member bool) (*publicLobby, error) {
	room := newPublicRoom(hub, scope, member)
	// the room follows the clock: its topics are those of the time now
	_ = now
	key, err := room.key(publicPeriodAt(scope, time.Now()))
	if err != nil {
		return nil, err
	}
	if err := hub.register(room); err != nil {
		return nil, err
	}
	if err := hub.waitWatching(ctx, key.topic); err != nil {
		room.Close()
		return nil, err
	}
	return room, nil
}

func (room *publicLobby) Tag() Tag        { return room.tag }
func (room *publicLobby) frameLimit() int { return publicBodyLimit }

func (room *publicLobby) Close() error {
	var err error
	room.once.Do(func() {
		close(room.closed)
		if room.direct != nil {
			err = room.direct.Close()
		} else {
			room.hub.unregister(room)
		}
	})
	return err
}

// kill: the hub is gone.
func (room *publicLobby) kill() {
	room.once.Do(func() { close(room.closed) })
}

func (room *publicLobby) key(period int64) (publicPeriodKey, error) {
	room.mu.Lock()
	defer room.mu.Unlock()
	if key, ok := room.keys[period]; ok {
		return key, nil
	}
	key, err := newPublicKey(room.scope, period)
	if err != nil {
		return publicPeriodKey{}, err
	}
	for known := range room.keys {
		if known < period-2 || known > period+2 {
			delete(room.keys, known)
		}
	}
	room.keys[period] = key
	return key, nil
}

// topics the room watches at now (called by the hub).
func (room *publicLobby) topics(now time.Time) []string {
	var topics []string
	for _, period := range publicPeriods(room.scope, now) {
		if key, err := room.key(period); err == nil {
			topics = append(topics, key.topic)
		}
	}
	return topics
}

func (room *publicLobby) deliver(message LaneMessage) {
	select {
	case room.inbox <- message:
	default:
	}
}

// generation changes when the room's relay connection was re-established.
func (room *publicLobby) generation() uint64 {
	if room.hub == nil {
		return 0
	}
	return room.hub.generation.Load()
}

func (room *publicLobby) lobbyPacing() lobbyPacing { return publicLobbyPacing }

func isLobbyFrame(body []byte) bool {
	return SessionFrameType(body) != 0 || (len(body) == sessionHeader+sessionMACSize && body[0] == SessionVersion &&
		(body[1] == lobbyBeacon || body[1] == lobbyRetainedBeacon)) ||
		len(body) >= sessionHeader+sessionMACSize && body[0] == SessionVersion && body[1] == lobbyNotice
}

func (room *publicLobby) accepts(body []byte) bool {
	if room.member {
		return len(body) > 1 && (body[0] == 0 || body[0] == punchFrame || body[0] == memberHelpFrame)
	}
	return isLobbyFrame(body)
}

func (room *publicLobby) Send(ctx context.Context, to Tag, body []byte) error {
	if len(body) > publicBodyLimit {
		return ErrRoomFrameTooLarge
	}
	if !room.accepts(body) {
		return ErrRoomClosed
	}
	select {
	case <-room.closed:
		return ErrRoomClosed
	default:
	}
	now := time.Now()
	period := publicPeriodAt(room.scope, now)
	if room.direct != nil {
		period = room.directPeriod
	}
	key, err := room.key(period)
	if err != nil {
		return err
	}
	plain := make([]byte, publicFrameSize(len(body))-key.aead.Overhead())
	defer clear(plain)
	copy(plain[:16], room.tag[:])
	copy(plain[16:32], to[:])
	binary.BigEndian.PutUint64(plain[32:40], uint64(now.Unix()))
	binary.BigEndian.PutUint16(plain[40:42], uint16(len(body)))
	copy(plain[publicHeader:], body)
	rand.Read(plain[publicHeader+len(body):])
	sealed := key.aead.Seal(nil, nil, plain, []byte(key.topic))
	if room.direct != nil {
		return room.direct.Send(ctx, sealed)
	}
	via := ""
	if to != (Tag{}) {
		room.mu.Lock()
		via = room.from[to]
		room.mu.Unlock()
	}
	return room.hub.publish(ctx, key.topic, via, sealed)
}

// priority: how much the room's topics matter when a relay caps the topics
// of a connection (0 first): the data room, the epoch lobby and a join in
// progress, then pair mailboxes, the lobbies of issued invites, retained
// lobbies.
func (room *publicLobby) priority() int {
	switch {
	case room.scope.Historical:
		return 3
	case room.scope.Invite != (MembershipHash{}) && room.scope.Peer == "":
		return 2
	case room.scope.Mailbox:
		return 1
	default:
		return 0
	}
}

// open authenticates wire against the keys of the periods watched now,
// trying the one of its topic first.
func (room *publicLobby) open(topic string, wire []byte, now time.Time) ([]byte, int64, bool) {
	periods := publicPeriods(room.scope, now)
	if room.direct != nil {
		periods = []int64{room.directPeriod}
	}
	for pass := range 2 {
		for _, period := range periods {
			key, err := room.key(period)
			if err != nil || (key.topic == topic) != (pass == 0) {
				continue
			}
			if plain, err := key.aead.Open(nil, nil, wire, []byte(key.topic)); err == nil {
				return plain, period, true
			}
		}
	}
	return nil, 0, false
}

func (room *publicLobby) Receive(ctx context.Context) (Frame, error) {
	for {
		var message LaneMessage
		if room.direct != nil {
			data, err := room.direct.Recv(ctx)
			if err != nil {
				return Frame{}, err
			}
			message.Data = data
		} else {
			select {
			case <-room.closed:
				return Frame{}, ErrRoomClosed
			case <-ctx.Done():
				return Frame{}, ctx.Err()
			case message = <-room.inbox:
			}
		}
		wire := message.Data
		if !publicFrameSizeValid(len(wire)) {
			continue
		}
		now := time.Now()
		nonce := [12]byte(wire[:12])
		room.mu.Lock()
		deadline, known := room.seen[nonce]
		room.mu.Unlock()
		if known && !now.After(deadline) {
			continue
		}
		plain, period, ok := room.open(message.Topic, wire, now)
		if !ok {
			continue
		}
		sender, dest := Tag(plain[:16]), Tag(plain[16:32])
		stamp := time.Unix(int64(binary.BigEndian.Uint64(plain[32:40])), 0)
		length := int(binary.BigEndian.Uint16(plain[40:42]))
		// from another device (a relay echoes this device's own frames), for
		// this room, fresh, well formed and not seen before: only such a
		// frame counts against the room's limit (stale or replayed copies
		// anyone republishes cost nothing but a decryption)
		if stamped := publicPeriodAt(room.scope, stamp); stamped < period-1 || stamped > period+1 ||
			sender == (Tag{}) || sender == room.tag ||
			stamp.After(now.Add(publicFreshness)) || now.After(stamp.Add(publicFreshness)) ||
			length > len(plain)-publicHeader || !room.accepts(plain[publicHeader:publicHeader+length]) {
			clear(plain)
			continue
		}
		if dest != (Tag{}) && dest != room.tag {
			// for another device: dropped; a retained lobby's answer (it
			// begins with a notice frame) is noted, since a retained lobby
			// answers a beacon only when no other member has
			body := plain[publicHeader : publicHeader+length]
			if len(body) >= 2 && body[0] == SessionVersion && body[1] == lobbyNotice {
				room.mu.Lock()
				if room.answers == nil || len(room.answers) >= 1024 {
					room.answers = make(map[Tag]time.Time)
				}
				room.answers[dest] = now
				room.mu.Unlock()
			}
			clear(plain)
			continue
		}
		room.mu.Lock()
		if len(room.seen) >= 4096 {
			for key, expires := range room.seen {
				if now.After(expires) {
					delete(room.seen, key)
				}
			}
		}
		deadline, known = room.seen[nonce]
		if (known && !now.After(deadline)) || len(room.seen) >= 4096 {
			room.mu.Unlock()
			clear(plain)
			continue
		}
		room.seen[nonce] = stamp.Add(publicFreshness)
		room.mu.Unlock()
		if !room.limit.Allow() {
			clear(plain)
			continue
		}
		body := append([]byte(nil), plain[publicHeader:publicHeader+length]...)
		clear(plain)
		if message.From != "" && room.hub != nil {
			room.mu.Lock()
			if room.from == nil || len(room.from) >= 1024 {
				room.from = make(map[Tag]string)
			}
			room.from[sender] = message.From
			room.mu.Unlock()
			room.hub.noteCorrespondent(message.Topic, message.From)
		}
		return Frame{Sender: sender, Body: body}, nil
	}
}
