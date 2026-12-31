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
	"math"
	mathrand "math/rand/v2"
	"slices"
	"sync"
	"sync/atomic"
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

// publicTopicName: material hashed again until it is a valid x-only public
// key (two tries on average; the curve check is the Nostr crypto's).
func publicTopicName(material [32]byte) string {
	for !defaultNostrCrypto.ValidX(material) {
		material = sha256.Sum256(material[:])
	}
	return hex.EncodeToString(material[:])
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
	relay  string // the relay the room is on (laneToken); empty on a standalone lane
	scope  RendezvousScope
	tag    Tag
	member bool
	rank   int          // priority of a signal room (signal_rooms.go); 0: by scope
	shares publicShares // each sender's fair share of limit
	inbox  chan LaneMessage
	closed chan struct{}
	once   sync.Once

	// direct: a room on one session of its own, for one period's topic
	// (OpenPublicLobby on a lane without LaneConnector)
	direct       LaneSession
	directPeriod int64

	replay *publicReplay // the device's, shared by its rooms on every lane

	mu   sync.Mutex
	keys map[int64]publicPeriodKey
	from map[Tag]string // a device's lane key, from its last authentic frame
}

// answeredSince: a retained lobby's answer (this device's or another
// member's) went to tag after since.
func (room *publicLobby) answeredSince(tag Tag, since time.Time) bool {
	return room.replay.answeredSince(tag, since)
}

// OpenPublicLobby adapts one lane to the authenticated membership lobby for
// the period of now. It accepts only session control frames, not the room
// data plane. A LaneConnector lane gets a connection of its own, which
// follows the clock; any other lane gets one session on that period's topic.
func OpenPublicLobby(ctx context.Context, lane Lane, scope RendezvousScope, now time.Time) (MemberStream, error) {
	if _, ok := lane.(LaneConnector); ok {
		hub := newLaneHub(context.Background(), nil, standaloneEndpoint(lane), lane)
		room, err := openPublicRoom(ctx, hub, scope, now, false)
		if err != nil {
			hub.cancel()
			return nil, err
		}
		return room, nil
	}
	room := newPublicRoom(nil, scope, false)
	room.relay = roomRelay(standaloneEndpoint(lane))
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

// standaloneEndpoint: the relay a lane opened outside a Manager is on, when it
// says so (a test's lane, to meet a Manager's rooms on that relay).
func standaloneEndpoint(lane Lane) PublicEndpoint {
	if named, ok := lane.(interface{ RelayForTest() PublicEndpoint }); ok {
		return named.RelayForTest()
	}
	return PublicEndpoint{}
}

func roomRelay(endpoint PublicEndpoint) string {
	if endpoint.Address == "" {
		return ""
	}
	return laneToken(endpoint)
}

// PublicDeviceForTest is one device's public rooms on one connection of a
// lane (sharing the device's replay sets; a scope with Historical set is a
// retained lobby). Test only.
type PublicDeviceForTest struct{ hub *laneHub }

func NewPublicDeviceForTest(lane Lane) *PublicDeviceForTest {
	hub := newLaneHub(context.Background(), nil, standaloneEndpoint(lane), lane)
	hub.replays = &publicReplays{}
	return &PublicDeviceForTest{hub: hub}
}

// Open opens a lobby room for scope; closing it takes it off the device.
func (device *PublicDeviceForTest) Open(ctx context.Context, scope RendezvousScope) (MemberStream, error) {
	return openPublicRoom(ctx, device.hub, scope, time.Now(), false)
}

// OpenPublicRoomsForTest opens a lobby room for each scope as one device's.
// Test only.
func OpenPublicRoomsForTest(ctx context.Context, lane Lane, scopes []RendezvousScope) ([]MemberStream, error) {
	device := NewPublicDeviceForTest(lane)
	var rooms []MemberStream
	for _, scope := range scopes {
		room, err := device.Open(ctx, scope)
		if err != nil {
			for _, room := range rooms {
				_ = room.Close()
			}
			device.hub.cancel()
			return nil, err
		}
		rooms = append(rooms, room)
	}
	return rooms, nil
}

// PublicTopicsForTest: the topic names a room of scope watches now. Test only.
func PublicTopicsForTest(scope RendezvousScope, now time.Time) []string {
	return newPublicRoom(nil, scope, false).topics(now)
}

func newPublicRoom(hub *laneHub, scope RendezvousScope, member bool) *publicLobby {
	room := &publicLobby{hub: hub, scope: scope, member: member,
		inbox: make(chan LaneMessage, hubRoomQueue), closed: make(chan struct{}),
		keys: make(map[int64]publicPeriodKey)}
	room.replay = &publicReplay{}
	if hub != nil && hub.replays != nil {
		room.replay = hub.replays.forScope(scope)
	}
	if hub != nil {
		room.relay = roomRelay(hub.endpoint)
	}
	rand.Read(room.tag[:])
	return room
}

// publicReplay: the frames of one scope a device accepted lately (by nonce,
// until they are stale), across its rooms of that scope on every lane (a
// frame opens only on the relay it was sent on, see publicAssociated). One set
// per scope: whoever holds one scope's key (a removed member, an old
// epoch's) can fill only that scope's set.
type publicReplay struct {
	mu   sync.Mutex
	seen map[[12]byte]time.Time
	used time.Time // last frame recorded (or the set made)
	// answers: the beacon tags a retained lobby's answer (it begins with a
	// notice frame) went to lately, this device's or another member's, as
	// any of the device's rooms of the scope saw them: a room opened later
	// (the epoch just retired here, or the relay connection renewed) knows
	// them too
	answers map[Tag]time.Time
}

// noteAnswer: a retained lobby's answer went to tag at now.
func (replay *publicReplay) noteAnswer(tag Tag, now time.Time) {
	replay.mu.Lock()
	defer replay.mu.Unlock()
	if replay.answers == nil || len(replay.answers) >= 1024 {
		replay.answers = make(map[Tag]time.Time)
	}
	replay.answers[tag] = now
}

func (replay *publicReplay) answeredSince(tag Tag, since time.Time) bool {
	replay.mu.Lock()
	defer replay.mu.Unlock()
	at, ok := replay.answers[tag]
	return ok && !at.Before(since)
}

const (
	publicReplayLimit  = 8192 // nonces a scope's set holds (frames pass the room's rate limit first)
	publicReplayScopes = 1024
)

// publicShares: a rate (a room's, a topic's on a connection) among its
// senders. Whoever holds a scope's key (a removed member, in a retained
// lobby) can send authentic frames at any rate. While the rate has room
// (its limiter at least half full) every frame is taken; once it is
// pressed, the rate is shared max-min fairly: each sender's rate of frames
// taken (over about publicShareTau) is held to the level at which the
// senders' rates, each capped there, fill the rate. A sender below it (a
// visitor, a member's presence) always gets through; a single heavy sender
// among light ones (a transfer) keeps nearly all of the rate; a few flooders
// are held to an equal share each, of three quarters of the rate (the rest
// stays free for light and new senders). A sender (an author's lane key where the
// lane binds frames to one, else the authenticated sender tag) not heard
// lately first needs a newcomer's token (a flood of fresh tags gets no more
// than those).
//
// Whoever holds the key can also make a sender of every frame (a fresh tag
// each time, where nothing binds frames to a lane key: MQTT). So the level
// counts a sender on its own only once it has settled (frames taken at
// least publicShareSettle apart); until then its frames count together with
// every other unsettled sender's, as one sender. A flood of fresh tags is
// then one heavy sender in the level (each of its frames still needs a
// newcomer's token while pressed), and neither drags the level of the
// members who speak steadily down nor evicts them from the table.
type publicShares struct {
	rate      float64 // the rate shared (0: publicRoomRate)
	uncounted bool    // not counted in publicShareRefused (not a room's)
	mu        sync.Mutex
	limit     *rate.Limiter
	senders   map[string]*publicShare
	unsettled publicShare // the unsettled senders' frames, together
	newcomer  *rate.Limiter
	swept     time.Time
	level     float64 // the fair level, computed at levelAt
	levelAt   time.Time
}

type publicShare struct {
	rate    float64   // frames taken a second (a moving average), at at
	at      time.Time // rate counted to
	seen    time.Time // last frame taken
	first   time.Time // first frame taken
	settled bool
}

const (
	publicRoomRate      = 32              // authentic frames a second a room takes (burst 2x)
	publicShareWindow   = 2 * time.Minute // a member speaks at least this often
	publicShareTau      = 2 * time.Second // the moving average's time constant
	publicShareSettle   = time.Second     // a sender's frames this far apart settle it
	publicNewcomerRate  = 4               // senders not heard lately, a second, while pressed
	publicShareSenders  = 1024
	publicShareHeadroom = 0.75 // of the rate the senders' levels fill while pressed: the rest stays for light and new senders
)

// setRate changes the rate shared.
func (shares *publicShares) setRate(total float64) {
	shares.mu.Lock()
	defer shares.mu.Unlock()
	shares.rate = total
	if shares.limit != nil {
		shares.limit.SetLimit(rate.Limit(total))
		shares.limit.SetBurst(int(2 * total))
	}
}

func (shares *publicShares) refused(counter *atomic.Int64) {
	if !shares.uncounted {
		counter.Add(1)
	}
}

func (share *publicShare) rateAt(now time.Time) float64 {
	return share.rate * math.Exp(-now.Sub(share.at).Seconds()/publicShareTau.Seconds())
}

// fairLevelLocked: the level at which the senders' rates, each capped
// there, fill total (infinite when they do not reach it).
func (shares *publicShares) fairLevelLocked(total float64, now time.Time) float64 {
	if now.Sub(shares.levelAt) < 100*time.Millisecond {
		return shares.level
	}
	rates := make([]float64, 0, len(shares.senders)+1)
	for _, share := range shares.senders {
		if r := share.rateAt(now); share.settled && r > 0.01 {
			rates = append(rates, r)
		}
	}
	if r := shares.unsettled.rateAt(now); r > 0.01 {
		rates = append(rates, r)
	}
	slices.Sort(rates)
	level, remaining := math.Inf(1), total
	for i, r := range rates {
		if r*float64(len(rates)-i) >= remaining {
			level = remaining / float64(len(rates)-i)
			break
		}
		remaining -= r
	}
	shares.level, shares.levelAt = level, now
	return level
}

func (shares *publicShares) allow(sender string, now time.Time) bool {
	shares.mu.Lock()
	defer shares.mu.Unlock()
	total := shares.rate
	if total == 0 {
		total = publicRoomRate
	}
	if shares.senders == nil {
		shares.senders = make(map[string]*publicShare)
		shares.limit = rate.NewLimiter(rate.Limit(total), int(2*total))
		shares.newcomer = rate.NewLimiter(publicNewcomerRate, 2*publicNewcomerRate)
	}
	if now.Sub(shares.swept) >= time.Second {
		shares.swept = now
		for key, share := range shares.senders {
			if now.Sub(share.seen) > publicShareWindow {
				if !share.settled {
					shares.leaveUnsettledLocked(share, now)
				}
				delete(shares.senders, key)
			}
		}
	}
	pressed := shares.limit.TokensAt(now) < total
	share, ok := shares.senders[sender]
	if !ok {
		if pressed && !shares.newcomer.AllowN(now, 1) {
			shares.refused(&publicShareRefused.newcomer)
			return false
		}
		if len(shares.senders) >= publicShareSenders {
			// full: the unsettled sender silent longest makes room, else the
			// sender silent longest
			var oldest string
			for key, item := range shares.senders {
				if old := shares.senders[oldest]; oldest == "" || old.settled && !item.settled ||
					old.settled == item.settled && item.seen.Before(old.seen) {
					oldest = key
				}
			}
			if old := shares.senders[oldest]; !old.settled {
				shares.leaveUnsettledLocked(old, now)
			}
			delete(shares.senders, oldest)
		}
		share = &publicShare{at: now, seen: now, first: now}
		shares.senders[sender] = share
	}
	// each sender is held to the level by its own rate (an unsettled one
	// too: one that sent a burst on arrival is not held back by another's)
	current := share.rateAt(now)
	if pressed && current > 0 && current >= shares.fairLevelLocked(publicShareHeadroom*total, now) {
		shares.refused(&publicShareRefused.share)
		return false
	}
	if !shares.limit.AllowN(now, 1) {
		shares.refused(&publicShareRefused.rate)
		return false
	}
	// each sender's own rate is kept, and the unsettled ones' sum besides
	// (moving averages add up): a sender settling takes its part out
	share.rate, share.at, share.seen = share.rateAt(now)+1/publicShareTau.Seconds(), now, now
	if !share.settled {
		shares.unsettled.rate, shares.unsettled.at = shares.unsettled.rateAt(now)+1/publicShareTau.Seconds(), now
		if now.Sub(share.first) >= publicShareSettle {
			share.settled = true
			shares.leaveUnsettledLocked(share, now)
		}
	}
	return true
}

// leaveUnsettledLocked takes an unsettled sender's part out of their sum.
func (shares *publicShares) leaveUnsettledLocked(share *publicShare, now time.Time) {
	shares.unsettled.rate, shares.unsettled.at = max(0, shares.unsettled.rateAt(now)-share.rateAt(now)), now
}

// publicShareRefused counts the frames shares refused, process-wide (a
// test's diagnostic).
var publicShareRefused struct{ newcomer, share, rate atomic.Int64 }

// PublicShareRefusedForTest: frames refused so far for want of a
// newcomer's token, of the sender's share, of the whole rate. Test only.
func PublicShareRefusedForTest() (newcomer, share, rate int64) {
	return publicShareRefused.newcomer.Load(), publicShareRefused.share.Load(), publicShareRefused.rate.Load()
}

// publicReplays: a device's replay sets, by scope.
type publicReplays struct {
	mu   sync.Mutex
	sets map[[32]byte]*publicReplay
}

func (replays *publicReplays) forScope(scope RendezvousScope) *publicReplay {
	key := publicLaneMaterial(scope, 0, "replay-set")
	replays.mu.Lock()
	defer replays.mu.Unlock()
	if set, ok := replays.sets[key]; ok {
		return set
	}
	if replays.sets == nil {
		replays.sets = make(map[[32]byte]*publicReplay)
	}
	if len(replays.sets) >= publicReplayScopes {
		// full: the set used longest ago makes room (one at a time, so the
		// scopes in use keep theirs and no frame is taken twice)
		var oldest [32]byte
		var oldestUsed time.Time
		first := true
		for key, set := range replays.sets {
			set.mu.Lock()
			used := set.used
			set.mu.Unlock()
			if first || used.Before(oldestUsed) {
				oldest, oldestUsed, first = key, used, false
			}
		}
		delete(replays.sets, oldest)
	}
	set := &publicReplay{used: time.Now()}
	replays.sets[key] = set
	return set
}

func (replay *publicReplay) known(nonce [12]byte, now time.Time) bool {
	replay.mu.Lock()
	defer replay.mu.Unlock()
	expires, ok := replay.seen[nonce]
	return ok && !now.After(expires)
}

// add records nonce until expires; false when it is known already (or the
// set is full of frames not yet stale).
func (replay *publicReplay) add(nonce [12]byte, expires, now time.Time) bool {
	replay.mu.Lock()
	defer replay.mu.Unlock()
	if replay.seen == nil {
		replay.seen = make(map[[12]byte]time.Time)
	}
	if at, ok := replay.seen[nonce]; ok && !now.After(at) {
		return false
	}
	if len(replay.seen) >= publicReplayLimit {
		for key, at := range replay.seen {
			if now.After(at) {
				delete(replay.seen, key)
			}
		}
		if len(replay.seen) >= publicReplayLimit {
			return false
		}
	}
	replay.seen[nonce] = expires
	replay.used = now
	return true
}

func openPublicRoom(ctx context.Context, hub *laneHub, scope RendezvousScope, now time.Time, member bool) (*publicLobby, error) {
	room := newPublicRoom(hub, scope, member)
	// the room follows the clock: its topics are those of the time now
	_ = now
	if err := watchPublicRoom(ctx, hub, room); err != nil {
		return nil, err
	}
	return room, nil
}

// watchPublicRoom puts room on hub and waits until the relay carries it (on
// an error it is off again).
func watchPublicRoom(ctx context.Context, hub *laneHub, room *publicLobby) error {
	key, err := room.key(publicPeriodAt(room.scope, time.Now()))
	if err != nil {
		return err
	}
	if err := hub.register(room); err != nil {
		return err
	}
	if err := hub.waitWatching(ctx, key.topic); err != nil {
		room.Close()
		return err
	}
	return nil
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
	seal := func(binding string) ([]byte, error) {
		return key.aead.Seal(nil, nil, plain, publicAssociated(key.topic, binding, room.relay)), nil
	}
	if room.direct != nil {
		sealed, _ := seal("")
		return room.direct.Send(ctx, sealed)
	}
	if room.scope.Historical && to != (Tag{}) && len(body) >= 2 && body[0] == SessionVersion && body[1] == lobbyNotice {
		room.replay.noteAnswer(to, now) // this device's rooms of the scope answer it once
	}
	via := ""
	// a retained lobby's answer goes to the topic, not as a reply to the
	// beaconer's own key: the other members must see it was answered
	if to != (Tag{}) && !room.scope.Historical {
		room.mu.Lock()
		via = room.from[to]
		room.mu.Unlock()
	}
	return room.hub.publish(ctx, key.topic, via, seal)
}

// priority: how much the room's topics matter when a relay caps the topics
// of a connection (0 first): the data room, the epoch lobby and a join in
// progress, then pair mailboxes, the lobbies of issued invites, retained
// lobbies, and signal rooms last.
func (room *publicLobby) priority() int {
	switch {
	case room.rank != 0:
		return room.rank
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

// publicAssociated: a frame's associated data: its topic, on a lane that
// binds frames to their author (LaneSealer) that author's key, and the relay
// it is sent on. A frame copied to another relay, or published again under
// another key, does not open: a copy that came first would be taken instead
// of the original (one replay set per device), under the sender's tag of the
// other relay's room, and punching with that member would stop.
func publicAssociated(topic, binding, relay string) []byte {
	associated := topic
	if binding != "" || relay != "" {
		associated += "/" + binding
	}
	if relay != "" {
		associated += "/" + relay
	}
	return []byte(associated)
}

// open authenticates wire against the keys of the periods watched now,
// trying the one of its topic first.
func (room *publicLobby) open(topic, binding string, wire []byte, now time.Time) ([]byte, int64, bool) {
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
			if plain, err := key.aead.Open(nil, nil, wire, publicAssociated(key.topic, binding, room.relay)); err == nil {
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
		if room.replay.known(nonce, now) {
			continue
		}
		plain, period, ok := room.open(message.Topic, message.Binding, wire, now)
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
				room.replay.noteAnswer(dest, now)
			}
			clear(plain)
			continue
		}
		senderKey := message.Binding
		if senderKey == "" {
			senderKey = string(sender[:])
		}
		if room.replay.known(nonce, now) || !room.shares.allow(senderKey, now) || !room.replay.add(nonce, stamp.Add(publicFreshness), now) {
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
