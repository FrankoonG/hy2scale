package mesh

import (
	"bytes"
	"container/list"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	mathrand "math/rand/v2"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"
)

// Nostr carries rendezvous frames as NIP-46 (Nostr Connect) traffic, made
// real: each topic is a key pair every member holds (NostrTopicKey: the
// bunker's), each connection has a throwaway key per topic (the client's).
// A frame for the room is a request: kind 24133 from the client key with one
// "p" tag naming the topic key, its content a NIP-44 v2 encryption between
// the two (a member decrypts it with the topic key); a frame for one member
// is a reply from the topic key to the client key that member published
// from. Subscriptions are those of go-nostr's NIP-46 use
// ({"kinds":[24133],"since":now,"limit":0,"#p":[...]}, subscription ids
// "<n>:"), written as go-nostr writes them; a changed set closes the
// subscription and opens a new one. Events are ephemeral (never stored).
// A relay refusing a subscription (CLOSED) costs that subscription, which is
// asked for again later; an oversized message is read and dropped.
const (
	nostrKind             = 24133
	nostrFrameLimit       = 64 << 10
	NostrPayloadLimit     = 8 << 10
	nostrTimeout          = 10 * time.Second
	nostrMaxSubscriptions = 8
	nostrSlotTopics       = 24 // topics per subscription once they must share
	nostrTopicRate        = 64 // events a second one topic may bring on a connection (rooms take 32)
	nostrMaxInflight      = 32
	nostrOKMisses         = 2               // publishes in a row without an OK end the connection
	nostrRefusals         = 3               // publishes in a row refused (OK false, not a rate limit) end it too
	nostrOKWait           = 4 * time.Second // how long an OK may take: a distant or busy relay is not a dead one
	nostrUselessBudget    = 2 << 20         // bytes a minute of messages not for this connection
)

var (
	ErrNostrRateLimited  = errors.New("nostr relay rate limited")
	ErrNostrRejected     = errors.New("nostr relay rejected event")
	ErrNostrRelayClosed  = errors.New("nostr relay closed subscription")
	ErrNostrAuthRequired = errors.New("nostr relay requires authentication")
	ErrNostrFrameLimit   = errors.New("nostr frame exceeds limit")
	ErrNostrClosed       = errors.New("nostr session closed")
	errNostrNoOK         = errors.New("nostr relay does not acknowledge events")
	errNostrUseless      = errors.New("nostr relay sends too much that is not for this connection")
)

// NostrWire carries whole WebSocket text messages with one concurrent reader
// and writer. Read must enforce its limit while reading; a message over it is
// consumed and reported as ErrNostrFrameLimit, the wire staying usable; any
// other error ends the wire. Close interrupts both.
type NostrWire interface {
	Read(context.Context, int) ([]byte, error)
	Write(context.Context, []byte) error
	Close() error
}

// NostrSigner is a disposable BIP340 key with an x-only public key.
type NostrSigner interface {
	PublicKey() [32]byte
	Sign([32]byte) ([64]byte, error)
}

type NostrLaneOptions struct {
	// Dial opens a text WebSocket whose lifetime is independent of ctx after
	// success. It may return ErrNostrRateLimited (e.g. HTTP 429).
	Dial func(context.Context, string) (NostrWire, error)
	// NewSigner and Verify are no longer used: the lane's keys are its own
	// (it needs their secrets for NIP-44). Kept for source compatibility.
	NewSigner func() (NostrSigner, error)
	Verify    func(pubkey, id [32]byte, sig [64]byte) bool
	// FetchRelayLimits enables bounded, best-effort NIP-11 discovery before dialing.
	FetchRelayLimits bool
	// RootCAs, if set, replaces the system roots for wss (tests).
	RootCAs *x509.CertPool
	// Crypto is the secp256k1 the lane signs, derives keys and computes
	// NIP-44 conversation keys with; nil: core/nostrcrypto (btcec).
	Crypto NostrCrypto
}

type NostrLane struct {
	endpoint string
	options  NostrLaneOptions
	info     *nostrInfo
	mu       sync.Mutex
	retryAt  time.Time
	delay    time.Duration
	// flooded: when and how long the last flood put reconnecting off
	floodAt    time.Time
	floodDelay time.Duration
	crypto     NostrCrypto
}

var _ Lane = (*NostrLane)(nil)
var _ LaneConnector = (*NostrLane)(nil)
var _ LaneConn = (*nostrConn)(nil)
var _ LaneReplier = (*nostrConn)(nil)

// NewNostrLane binds one relay. It never falls back or retries a publish.
func NewNostrLane(endpoint string, options NostrLaneOptions) (*NostrLane, error) {
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" {
		return nil, errors.New("invalid nostr relay endpoint")
	}
	if parsed.Scheme != "wss" && !(parsed.Scheme == "ws" &&
		(parsed.Hostname() == "localhost" || parsed.Hostname() == "127.0.0.1" || parsed.Hostname() == "::1")) {
		return nil, errors.New("nostr relay requires wss outside loopback")
	}
	if options.Crypto == nil {
		options.Crypto = defaultNostrCrypto
	}
	if options.Dial == nil {
		roots := options.RootCAs
		options.Dial = func(ctx context.Context, endpoint string) (NostrWire, error) {
			return dialNostrWebSocketWith(ctx, endpoint, roots)
		}
	}
	lane := &NostrLane{endpoint: endpoint, options: options, crypto: options.Crypto}
	if options.FetchRelayLimits {
		lane.info = newNostrInfo(*parsed)
	}
	return lane, nil
}

func (lane *NostrLane) cooldown() error {
	lane.mu.Lock()
	defer lane.mu.Unlock()
	if remaining := time.Until(lane.retryAt); remaining > 0 {
		return fmt.Errorf("%w: retry in %s", ErrNostrRateLimited, remaining.Round(time.Millisecond))
	}
	return nil
}

// flooded: a connection to this relay ended for what the relay poured into
// it; reconnecting waits a minute, doubling up to 30 while it keeps doing
// so (a relay cannot make this device read its budget every few seconds).
func (lane *NostrLane) flooded() {
	lane.mu.Lock()
	defer lane.mu.Unlock()
	now := time.Now()
	if lane.floodDelay == 0 || now.Sub(lane.floodAt) > time.Hour {
		lane.floodDelay = time.Minute
	} else {
		lane.floodDelay = min(2*lane.floodDelay, 30*time.Minute)
	}
	lane.floodAt = now
	if until := now.Add(lane.floodDelay); until.After(lane.retryAt) {
		lane.retryAt = until
	}
}

func (lane *NostrLane) rateLimited() error {
	lane.mu.Lock()
	defer lane.mu.Unlock()
	now := time.Now()
	if !now.Before(lane.retryAt) {
		if lane.delay == 0 || now.Sub(lane.retryAt) > time.Minute {
			lane.delay = time.Second
		} else {
			lane.delay = min(2*lane.delay, time.Minute)
		}
		lane.retryAt = now.Add(lane.delay)
	}
	return ErrNostrRateLimited
}

// Open watches a single topic on a connection of its own.
func (lane *NostrLane) Open(ctx context.Context, topic LaneTopic) (LaneSession, error) {
	if !nostrValidTopic(topic.Name) {
		return nil, errors.New("invalid nostr topic")
	}
	conn, err := lane.Connect(ctx)
	if err != nil {
		return nil, err
	}
	if err := conn.Watch(ctx, []string{topic.Name}); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return &nostrTopicSession{conn: conn.(*nostrConn), topic: topic.Name}, nil
}

// Check has the connection asked at once whether it still works.
func (conn *nostrConn) Check() {
	if wire, ok := conn.wire.(interface{ Check() }); ok {
		wire.Check()
	}
}

// Connect opens the relay connection; Watch subscribes.
func (lane *NostrLane) Connect(ctx context.Context) (LaneConn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := lane.cooldown(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, nostrTimeout)
	defer cancel()
	limits, err := lane.relayLimits(ctx)
	if err != nil {
		return nil, err
	}
	if err := limits.canSubscribe(); err != nil {
		return nil, err
	}
	// a subscription for one topic must fit the relay's message limit
	zero := strings.Repeat("0", 64)
	if _, err := nostrOutboundFrame(limits, nostrRequest("1:", []string{zero, zero})); err != nil {
		return nil, err
	}
	wire, err := lane.options.Dial(ctx, lane.endpoint)
	if errors.Is(err, ErrNostrRateLimited) {
		return nil, lane.rateLimited()
	}
	if err != nil {
		return nil, err
	}
	if wire == nil {
		return nil, errors.New("nostr dialer returned no connection")
	}
	nostrBudgets(lane.crypto)
	lifetime, stop := context.WithCancel(context.Background())
	conn := &nostrConn{
		lane: lane, wire: wire, limits: limits, stop: stop, done: make(chan struct{}), lifetime: lifetime,
		inbox: make(chan LaneMessage, 256), writeGate: make(chan struct{}, 1), watchGate: make(chan struct{}, 1),
		topics: make(map[string]bool), acks: make(map[string]chan error), clients: make(map[string][2][32]byte),
		keys: make(map[string]nostrKeyRole), pending: make(map[string]chan error),
		correspondents: make(map[string]map[string]time.Time), newKeys: nostrConnBudget(), strangers: rate.NewLimiter(nostrStrangerConnRate, 2*nostrStrangerConnRate),
	}
	go conn.read(lifetime)
	return conn, nil
}

func nostrValidTopic(name string) bool {
	if len(name) == 0 || len(name) > 256 {
		return false
	}
	for _, char := range name {
		if char < '!' || char > '~' {
			return false
		}
	}
	return true
}

// nostrSubCounter numbers subscriptions process-wide, as go-nostr does.
var nostrSubCounter atomic.Int64

func nostrSubID() string { return strconv.FormatInt(nostrSubCounter.Add(1), 10) + ":" }

// nostrFilter is go-nostr's Filter as it serialises one: kinds, since,
// limit (0: nothing stored is wanted), then the tag.
type nostrFilter struct {
	Kinds []int    `json:"kinds"`
	Since int64    `json:"since"`
	Limit int      `json:"limit"`
	P     []string `json:"#p"`
}

func nostrRequest(sub string, keys []string) []any {
	return []any{"REQ", sub, nostrFilter{Kinds: []int{nostrKind}, Since: time.Now().Unix(), P: keys}}
}

// nostrEvent in go-nostr's field order.
type nostrEvent struct {
	Kind      int        `json:"kind"`
	ID        string     `json:"id"`
	PublicKey string     `json:"pubkey"`
	CreatedAt int64      `json:"created_at"`
	Tags      [][]string `json:"tags"`
	Content   string     `json:"content"`
	Signature string     `json:"sig"`
}

func (event nostrEvent) digest() [32]byte {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	_ = encoder.Encode([]any{0, event.PublicKey, event.CreatedAt, event.Kind, event.Tags, event.Content})
	return sha256.Sum256(bytes.TrimSuffix(buffer.Bytes(), []byte("\n")))
}

// nostrContentLimit: a NIP-44 payload of NostrPayloadLimit bytes (base64)
var nostrContentLimit = base64.StdEncoding.EncodedLen(1 + 32 + 2 + nip44PaddedLen(base64.StdEncoding.EncodedLen(NostrPayloadLimit)) + 32)

// nostrKeyRole: what a "p" this connection subscribes to stands for.
type nostrKeyRole struct {
	topic  string
	client bool // this connection's client key for topic (else the topic key)
}

type nostrConn struct {
	lane               *NostrLane
	wire               NostrWire
	limits             nostrLimits
	stop               context.CancelFunc
	lifetime           context.Context
	done               chan struct{}
	inbox              chan LaneMessage
	writeGate          chan struct{}
	watchGate          chan struct{}
	once               sync.Once
	terminal, closeErr error
	okMisses           atomic.Int32
	refusals           atomic.Int32
	newKeys            *publicShares // this connection's share of the ECDH budget, by topic
	strangers          *rate.Limiter // and of the strangers' (authors without the members' mark)
	retained           map[string]bool
	admit              map[string]*nostrTopicShares // each topic's share of the connection (nostrTopicRate)

	mu             sync.Mutex
	topics         map[string]bool
	wanted         []string // the last Watch, for resubscribing
	subs           []*nostrSub
	acks           map[string]chan error
	clients        map[string][2][32]byte          // topic -> this connection's client key (secret, public)
	keys           map[string]nostrKeyRole         // subscribed "p" -> role
	correspondents map[string]map[string]time.Time // topic -> client keys seen -> when
	pending        map[string]chan error           // REQs waiting for EOSE, by subscription
	retry          *time.Timer
	replied        map[string]time.Time // topic/client key -> last NIP-46 reply
	uselessFrom    time.Time
	uselessBytes   int
	retryDelay     time.Duration
	retired        [nostrRetiredSubs]string // subscription ids this connection closed lately (a ring)
	retiredNext    int
}

// nostrRetiredSubs: how many closed subscription ids a connection still
// takes events under (for the keys it watches).
const nostrRetiredSubs = 32

func (conn *nostrConn) retireLocked(id string) {
	if id == "" {
		return
	}
	conn.retired[conn.retiredNext] = id
	conn.retiredNext = (conn.retiredNext + 1) % len(conn.retired)
}

// retiredSub: sub is a subscription this connection closed lately.
func (conn *nostrConn) retiredSub(sub string) bool {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	return sub != "" && slices.Contains(conn.retired[:], sub)
}

// nostrSub: a group of topics, asked for in two subscriptions: id for the
// topics' keys, clientID for this connection's client keys.
type nostrSub struct {
	id       string
	clientID string
	topics   []string
	open     bool
}

func (sub *nostrSub) ids() []string { return []string{sub.id, sub.clientID} }

func (sub *nostrSub) has(id string) bool { return id != "" && (sub.id == id || sub.clientID == id) }

func (conn *nostrConn) finish(err error) {
	conn.once.Do(func() {
		conn.terminal = err
		close(conn.done)
		conn.stop()
		conn.closeErr = conn.wire.Close()
		conn.mu.Lock()
		if conn.retry != nil {
			conn.retry.Stop()
		}
		conn.mu.Unlock()
	})
}

func (conn *nostrConn) failure() error {
	select {
	case <-conn.done:
		return conn.terminal
	default:
		return nil
	}
}

func (conn *nostrConn) Close() error {
	conn.finish(ErrNostrClosed)
	return conn.closeErr
}

func nostrOutboundFrame(limits nostrLimits, message []any) ([]byte, error) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(message); err != nil {
		return nil, err
	}
	frame := bytes.TrimSuffix(buffer.Bytes(), []byte("\n"))
	if len(frame) > nostrFrameLimit {
		return nil, ErrNostrFrameLimit
	}
	if nostrExceeds(len(frame), limits.Message) {
		return nil, nostrLimitError("max_message_length")
	}
	return frame, nil
}

// write: a frame begun is finished, also when ctx ends first (its sender then
// waits no longer): the other rooms' frames follow it on this connection.
func (conn *nostrConn) write(ctx context.Context, frame []byte) error {
	select {
	case conn.writeGate <- struct{}{}:
	case <-conn.done:
		return conn.failure()
	case <-ctx.Done():
		return ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		<-conn.writeGate
		return err
	}
	written := make(chan error, 1)
	go func() {
		writing, cancel := context.WithTimeout(context.WithoutCancel(ctx), nostrTimeout)
		defer cancel()
		err := conn.wire.Write(writing, frame)
		if err != nil {
			conn.finish(err)
		}
		<-conn.writeGate
		written <- err
	}()
	select {
	case err := <-written:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// nostrSlots: how many subscriptions a connection keeps (fewer when the relay
// advertises fewer); past that, topics share them, up to nostrSlotTopics
// each, and the least important topics are left out.
func (conn *nostrConn) nostrSlots() int {
	slots := nostrMaxSubscriptions
	if limit := conn.limits.Subscriptions; limit != nil && *limit > 0 {
		slots = min(slots, *limit)
	}
	return slots
}

// clientKey: this connection's client key for topic (made on first use).
func (conn *nostrConn) clientKeyLocked(topic string) ([32]byte, [32]byte, error) {
	if pair, ok := conn.clients[topic]; ok {
		return pair[0], pair[1], nil
	}
	secret, public, err := newNostrClientKey(conn.lane.crypto, topic)
	if err != nil {
		return secret, public, err
	}
	if len(conn.clients) >= 4*nostrMaxSubscriptions*nostrSlotTopics {
		clear(conn.clients)
	}
	conn.clients[topic] = [2][32]byte{secret, public}
	return secret, public, nil
}

// subKeysLocked: the "p" values of a subscription group's topics: the
// topics' keys (the bunker side), and this connection's client keys for them
// (the client side), asked for in two subscriptions, never in one filter.
func (conn *nostrConn) subKeysLocked(topics []string) (topicKeys, clientKeys []string, err error) {
	for _, topic := range topics {
		_, topicKey, err := nostrTopicKey(conn.lane.crypto, topic)
		if err != nil {
			return nil, nil, err
		}
		_, clientKey, err := conn.clientKeyLocked(topic)
		if err != nil {
			return nil, nil, err
		}
		topicHex, clientHex := hex.EncodeToString(topicKey[:]), hex.EncodeToString(clientKey[:])
		conn.keys[topicHex] = nostrKeyRole{topic: topic}
		conn.keys[clientHex] = nostrKeyRole{topic: topic, client: true}
		topicKeys, clientKeys = append(topicKeys, topicHex), append(clientKeys, clientHex)
	}
	return topicKeys, clientKeys, nil
}

// Watch subscribes to topics, given most important first. Topics a relay
// cannot carry are left out; the connection never fails for their number.
func (conn *nostrConn) Watch(ctx context.Context, topics []string) error {
	select {
	case conn.watchGate <- struct{}{}:
		defer func() { <-conn.watchGate }()
	case <-conn.done:
		return conn.failure()
	case <-ctx.Done():
		return ctx.Err()
	}
	if err := conn.failure(); err != nil {
		return err
	}
	var valid []string
	for _, topic := range topics {
		if nostrValidTopic(topic) && !slices.Contains(valid, topic) {
			valid = append(valid, topic)
		}
	}
	// a group of topics takes two subscriptions (topic keys, client keys)
	slots := max(1, conn.nostrSlots()/2)
	valid = valid[:min(len(valid), slots*nostrSlotTopics)]
	ctx, cancel := context.WithTimeout(ctx, nostrTimeout)
	defer cancel()
	conn.mu.Lock()
	conn.wanted = slices.Clone(valid)
	for len(conn.subs) < slots {
		conn.subs = append(conn.subs, &nostrSub{})
	}
	// keep each topic in its subscription; place new ones in the emptiest
	before := make([][]string, len(conn.subs))
	for index, sub := range conn.subs {
		before[index] = slices.Clone(sub.topics)
		sub.topics = slices.DeleteFunc(sub.topics, func(topic string) bool { return !slices.Contains(valid, topic) })
	}
	for _, topic := range valid {
		if conn.topics[topic] && slices.ContainsFunc(conn.subs, func(sub *nostrSub) bool { return slices.Contains(sub.topics, topic) }) {
			continue
		}
		best := conn.subs[0]
		for _, sub := range conn.subs[1:] {
			if len(sub.topics) < len(best.topics) {
				best = sub
			}
		}
		best.topics = append(best.topics, topic)
	}
	for topic := range conn.topics {
		if !slices.Contains(valid, topic) {
			delete(conn.topics, topic)
		}
	}
	for _, topic := range valid {
		conn.topics[topic] = true
	}
	type change struct {
		frames [][]byte
		waits  map[string]chan error
		sub    *nostrSub
	}
	// the keys subscribed to are those of the topics now carried
	clear(conn.keys)
	for _, sub := range conn.subs {
		if _, _, err := conn.subKeysLocked(sub.topics); err != nil {
			conn.mu.Unlock()
			return err
		}
	}
	var changes []change
	for index, sub := range conn.subs {
		// a subscription's topics stay in importance order: a small message
		// limit drops the least important
		order := func(topic string) int { return slices.Index(valid, topic) }
		slices.SortFunc(sub.topics, func(a, b string) int { return order(a) - order(b) })
		if slices.Equal(slices.Sorted(slices.Values(sub.topics)), slices.Sorted(slices.Values(before[index]))) && (sub.open || len(sub.topics) == 0) {
			continue
		}
		var frames [][]byte
		if sub.open {
			// a go-nostr subscription is never changed: closed, and a new one
			for _, id := range sub.ids() {
				if frame, err := nostrOutboundFrame(conn.limits, []any{"CLOSE", id}); err == nil {
					frames = append(frames, frame)
				}
				conn.retireLocked(id)
			}
			sub.open = false
		}
		if len(sub.topics) == 0 {
			if len(frames) != 0 {
				changes = append(changes, change{frames: frames, sub: sub})
			}
			continue
		}
		sub.id, sub.clientID = nostrSubID(), nostrSubID()
		if nostrExceeds(len(sub.id), conn.limits.SubID) || nostrExceeds(len(sub.clientID), conn.limits.SubID) {
			conn.mu.Unlock()
			return nostrLimitError("max_subid_length")
		}
		topicKeys, clientKeys, err := conn.subKeysLocked(sub.topics)
		if err != nil {
			conn.mu.Unlock()
			return err
		}
		topicFrame, err := nostrOutboundFrame(conn.limits, nostrRequest(sub.id, topicKeys))
		for err != nil && len(sub.topics) > 1 {
			// a relay with a small message limit carries fewer topics
			sub.topics = sub.topics[:len(sub.topics)-1]
			topicKeys, clientKeys = topicKeys[:len(sub.topics)], clientKeys[:len(sub.topics)]
			topicFrame, err = nostrOutboundFrame(conn.limits, nostrRequest(sub.id, topicKeys))
		}
		if err != nil {
			conn.mu.Unlock()
			return err
		}
		clientFrame, err := nostrOutboundFrame(conn.limits, nostrRequest(sub.clientID, clientKeys))
		if err != nil {
			conn.mu.Unlock()
			return err
		}
		// the topic keys' subscription is waited on; the client keys' one
		// follows it unwaited (as go-nostr subscribes), a CLOSED for it
		// handled as for any open subscription
		waits := map[string]chan error{sub.id: make(chan error, 1)}
		for id, wait := range waits {
			conn.pending[id] = wait
		}
		changes = append(changes, change{append(frames, topicFrame, clientFrame), waits, sub})
	}
	conn.mu.Unlock()
	defer func() {
		conn.mu.Lock()
		for _, item := range changes {
			for id, wait := range item.waits {
				if conn.pending[id] == wait {
					delete(conn.pending, id)
				}
			}
		}
		conn.mu.Unlock()
	}()
	for _, item := range changes {
		for _, frame := range item.frames {
			if err := conn.write(ctx, frame); err != nil {
				// subscribed in part, and nobody would ask for the rest:
				// a new connection subscribes to everything
				conn.finish(err)
				return err
			}
		}
	}
	// a subscription the relay refuses (CLOSED) loses its topics; the others
	// stay. Only a connection none of whose subscriptions holds fails.
	var refused error
	held := false
	for _, item := range changes {
		if len(item.waits) == 0 {
			continue
		}
		var failed error
		for _, wait := range item.waits {
			select {
			case err := <-wait:
				if err != nil {
					failed = err
				}
			case <-conn.done:
				return conn.failure()
			case <-ctx.Done():
				conn.finish(ctx.Err())
				return ctx.Err()
			}
		}
		conn.mu.Lock()
		if failed != nil {
			// a group stands with both its subscriptions or not at all
			refused = failed
			for _, id := range item.sub.ids() {
				if conn.pending[id] == nil {
					if frame, err := nostrOutboundFrame(conn.limits, []any{"CLOSE", id}); err == nil {
						defer func() {
							if err := conn.write(ctx, frame); err != nil {
								conn.finish(err)
							}
						}()
					}
				}
			}
			conn.dropSubLocked(item.sub)
		} else {
			item.sub.open = true
			held = true
		}
		conn.mu.Unlock()
	}
	if refused != nil {
		conn.scheduleResubscribe(refused)
	}
	if refused != nil && !held && !conn.anyOpen() {
		return refused
	}
	return nil
}

// dropSubLocked: the relay closed sub; its topics are no longer received
// (conn.mu held) until the resubscription.
func (conn *nostrConn) dropSubLocked(sub *nostrSub) {
	sub.open = false
	for _, topic := range sub.topics {
		delete(conn.topics, topic)
	}
	sub.topics = nil
}

// scheduleResubscribe asks for the wanted topics again after a backoff: a
// relay that closed a subscription (a restart of its limits, a policy) may
// take it again. One that wants authentication is asked rarely.
func (conn *nostrConn) scheduleResubscribe(reason error) {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	if conn.retry != nil || conn.failure() != nil {
		return
	}
	switch {
	case errors.Is(reason, ErrNostrAuthRequired):
		conn.retryDelay = 30 * time.Minute
	case conn.retryDelay == 0:
		conn.retryDelay = 5 * time.Second
	default:
		conn.retryDelay = min(2*conn.retryDelay, 5*time.Minute)
	}
	conn.retry = time.AfterFunc(conn.retryDelay, func() {
		conn.mu.Lock()
		conn.retry = nil
		wanted := slices.Clone(conn.wanted)
		conn.mu.Unlock()
		if conn.failure() != nil {
			return
		}
		if err := conn.Watch(conn.lifetime, wanted); err == nil && conn.allHeld() {
			conn.mu.Lock()
			conn.retryDelay = 0
			conn.mu.Unlock()
		}
	})
}

func (conn *nostrConn) allHeld() bool {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	for _, topic := range conn.wanted {
		if !conn.topics[topic] {
			return false
		}
	}
	return true
}

func (conn *nostrConn) anyOpen() bool {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	return slices.ContainsFunc(conn.subs, func(sub *nostrSub) bool { return sub.open })
}

// Conversation keys. Anyone who knows a topic's public key (the "p" of its
// events) can send requests from fresh keys, each costing an ECDH, and can
// make them MAC-valid (it computes the same ECDH): neither a key nor a valid
// MAC says "member". So keys live in tiers, process-wide, each dropping its
// least recently used: pinned (an author the room authenticated, and this
// device's own keys), repeated (an author whose MAC passed twice), and a
// small probation tier for every other key computed (MAC failed or passed
// once; a key replayed with junk content then costs no new ECDH). A flood of
// fresh keys churns probation only.
//
// A new author with the members' mark (nostrClientMarked) or the topic key
// takes the budgets below; any other takes a small strangers' budget, so
// outsiders' fresh keys do not crowd out a member's first frame.
//
// An author not yet known costs an ECDH from two budgets: its connection's
// (a relay flooding one connection spends only that one's) within the
// node's, both sized by the ECDH cost measured on this device (at most a
// tenth of a core; a slow CPU gets a smaller budget). Each is shared among
// the topics as a room's rate is among its senders (publicShares): whoever
// knows one topic's name can make marked keys for it, and a flood of them
// is held to that topic's share, leaving the rest to the other topics (other
// networks') on the connection and on the node.
var nostrConversations = conversationTiers{
	pinned: newConversationCache(4096), repeated: newConversationCache(1024), probation: newConversationCache(1024),
	failed: newConversationCache(1024),
}

var (
	nostrBudgetOnce sync.Once
	nostrBudgetMu   sync.Mutex
	nostrNewKeys    = &publicShares{uncounted: true} // the node's, by topic
	nostrConnRate   float64
)

// nostrBudgets sizes the ECDH budgets from the measured cost of one (after
// an untimed first call, which builds the library's tables; the median of a
// few), measured again a minute later, once the process has settled.
func nostrBudgets(crypto NostrCrypto) {
	nostrBudgetOnce.Do(func() {
		nostrSizeBudgets(crypto)
		time.AfterFunc(time.Minute, func() { nostrSizeBudgets(crypto) })
	})
}

func nostrSizeBudgets(crypto NostrCrypto) {
	var secret, peer [32]byte
	secret[31], peer = 1, [32]byte{0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98}
	_, _ = nip44Conversation(crypto, secret, peer)
	var costs [5]time.Duration
	for i := range costs {
		start := time.Now()
		_, _ = nip44Conversation(crypto, secret, peer)
		costs[i] = time.Since(start)
	}
	slices.Sort(costs[:])
	cost := max(costs[len(costs)/2], 10*time.Microsecond)
	node := min(100, max(10, float64(100*time.Millisecond)/float64(cost)))
	nostrNewKeys.setRate(node)
	nostrBudgetMu.Lock()
	nostrConnRate = node / 3
	nostrBudgetMu.Unlock()
}

// nostrBudget: whose ECDH a new conversation key is.
type nostrBudget int

const (
	nostrBudgetOwn      nostrBudget = iota // this device's own publish
	nostrBudgetMember                      // an author with the members' mark (or the topic key)
	nostrBudgetStranger                    // any other author
	nostrBudgetRetained                    // a marked author (or the topic key) on a retained lobby's topic
	nostrBudgetGranted                     // an ECDH a retained topic's turn gave (nostrRetainedTurn)

	nostrStrangerRate     = 5 // ECDHs a second for strangers, node-wide
	nostrStrangerConnRate = 2 // and on one connection
)

var nostrStrangers = rate.NewLimiter(nostrStrangerRate, 2*nostrStrangerRate)

// SetRetained: the topics of retained lobbies only (LaneRetainedTopics).
func (conn *nostrConn) SetRetained(topics map[string]bool) {
	conn.mu.Lock()
	conn.retained = topics
	conn.mu.Unlock()
}

// nostrConnBudget: a new connection's share of the ECDH budget, by topic.
func nostrConnBudget() *publicShares {
	nostrBudgetMu.Lock()
	defer nostrBudgetMu.Unlock()
	return &publicShares{rate: nostrConnRate, uncounted: true}
}

func conversationIndex(secret, theirs [32]byte) [32]byte {
	return sha256.Sum256(append(append([]byte(domain+"nip44-index/"), secret[:]...), theirs[:]...))
}

// conversation: the NIP-44 key between our secret and their key; known when
// it came from the cache. A fresh key (our own publish) is pinned at once;
// any other enters probation, moving up as its frames authenticate (or to
// the failed tier when its first frame does not). Retained topics' keys come
// by turns (nostrRetainedTurn), as nostrBudgetGranted.
func (conn *nostrConn) conversation(secret, theirs [32]byte, budget nostrBudget, topic string) (key [32]byte, known, ok bool) {
	index := conversationIndex(secret, theirs)
	if key, ok := nostrConversations.get(index); ok {
		return key, true, true
	}
	switch budget {
	case nostrBudgetMember:
		now := time.Now()
		if !(conn.newKeys.allow(topic, now) && nostrNewKeys.allow(topic, now)) {
			return key, false, false
		}
	case nostrBudgetStranger:
		if !(conn.strangers.Allow() && nostrStrangers.Allow()) {
			return key, false, false
		}
	case nostrBudgetRetained:
		return key, false, false // only by turns
	}
	fresh := budget == nostrBudgetOwn
	key, err := nip44Conversation(conn.lane.crypto, secret, theirs)
	if err != nil {
		return key, false, false
	}
	if fresh {
		nostrConversations.pin(index, key)
	} else {
		nostrConversations.probation.put(&conversationEntry{index: index, key: key})
	}
	return key, false, true
}

// conversationTiers: pinned (authors the room authenticated, and this
// device's own keys), repeated (MAC passed twice), probation (computed, MAC
// passed once or not yet checked) and failed (the first frame's MAC failed:
// kept so a key replayed with junk costs no new ECDH, apart from probation
// so a flood of junk keys never evicts a key whose frames were sound).
type conversationTiers struct {
	pinned, repeated, probation, failed *conversationCache
}

func (tiers conversationTiers) get(index [32]byte) ([32]byte, bool) {
	for _, tier := range []*conversationCache{tiers.pinned, tiers.repeated, tiers.probation, tiers.failed} {
		if entry := tier.get(index); entry != nil {
			return entry.key, true
		}
	}
	return [32]byte{}, false
}

// valid: a frame under index passed its MAC; twice, and the key moves up.
func (tiers conversationTiers) valid(index, key [32]byte) {
	if tiers.pinned.get(index) != nil || tiers.repeated.get(index) != nil {
		return
	}
	entry := tiers.probation.take(index)
	if entry == nil {
		entry = tiers.failed.take(index)
	}
	if entry == nil {
		entry = &conversationEntry{index: index, key: key}
	}
	if entry.valid++; entry.valid >= 2 {
		tiers.repeated.put(entry)
	} else {
		tiers.probation.put(entry)
	}
}

// invalid: a frame under index failed its MAC; a key no frame has passed
// under moves from probation to the failed tier.
func (tiers conversationTiers) invalid(index [32]byte) {
	if entry := tiers.probation.get(index); entry == nil || entry.valid > 0 {
		return
	}
	if entry := tiers.probation.take(index); entry != nil {
		tiers.failed.put(entry)
	}
}

// pin: the room authenticated a frame of this key's author (or it is ours).
func (tiers conversationTiers) pin(index, key [32]byte) {
	if tiers.pinned.get(index) != nil {
		return
	}
	tiers.repeated.take(index)
	tiers.probation.take(index)
	tiers.failed.take(index)
	tiers.pinned.put(&conversationEntry{index: index, key: key})
}

// conversationCache: a bounded map, least recently used out.
type conversationCache struct {
	mu    sync.Mutex
	limit int
	order *list.List
	items map[[32]byte]*list.Element
}

type conversationEntry struct {
	index, key [32]byte
	valid      int // frames under it whose MAC passed
}

func newConversationCache(limit int) *conversationCache {
	return &conversationCache{limit: limit, order: list.New(), items: make(map[[32]byte]*list.Element)}
}

func (cache *conversationCache) get(index [32]byte) *conversationEntry {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	element, ok := cache.items[index]
	if !ok {
		return nil
	}
	cache.order.MoveToFront(element)
	return element.Value.(*conversationEntry)
}

func (cache *conversationCache) take(index [32]byte) *conversationEntry {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	element, ok := cache.items[index]
	if !ok {
		return nil
	}
	cache.order.Remove(element)
	delete(cache.items, index)
	return element.Value.(*conversationEntry)
}

func (cache *conversationCache) put(entry *conversationEntry) {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if element, ok := cache.items[entry.index]; ok {
		cache.order.MoveToFront(element)
		return
	}
	cache.items[entry.index] = cache.order.PushFront(entry)
	for cache.order.Len() > cache.limit {
		oldest := cache.order.Back()
		cache.order.Remove(oldest)
		entry := oldest.Value.(*conversationEntry)
		delete(cache.items, entry.index)
		clear(entry.key[:])
	}
}

func (conn *nostrConn) Publish(ctx context.Context, topic string, data []byte) error {
	return conn.PublishTo(ctx, topic, "", data)
}

// PublishTo: a frame for the room (to empty) goes as a request from this
// connection's client key to the topic key; a frame for the member that
// published from client key to goes as the topic key's reply to it.
func (conn *nostrConn) PublishTo(ctx context.Context, topic, to string, data []byte) error {
	if len(data) > NostrPayloadLimit {
		return ErrNostrFrameLimit
	}
	return conn.PublishSealed(ctx, topic, to, func(string) ([]byte, error) { return data, nil })
}

// PublishSealed: as PublishTo, the frame sealed for its author's key (the
// binding is the author's hex key, as receivers see it on the event).
func (conn *nostrConn) PublishSealed(ctx context.Context, topic, to string, seal func(binding string) ([]byte, error)) error {
	if !nostrValidTopic(topic) {
		return errors.New("invalid nostr topic")
	}
	ctx, cancel := context.WithTimeout(ctx, nostrTimeout)
	defer cancel()
	if err := conn.failure(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := conn.lane.cooldown(); err != nil {
		return err
	}
	topicSecret, topicKey, err := nostrTopicKey(conn.lane.crypto, topic)
	if err != nil {
		return err
	}
	conn.mu.Lock()
	clientSecret, clientKey, err := conn.clientKeyLocked(topic)
	_, known := conn.correspondents[topic][to]
	conn.mu.Unlock()
	if err != nil {
		return err
	}
	author, authorKey, recipient := clientSecret, clientKey, topicKey
	var peer [32]byte
	if to != "" && known && nostrDecodeHex(peer[:], to) && peer != clientKey {
		author, authorKey, recipient = topicSecret, topicKey, peer
	}
	data, err := seal(hex.EncodeToString(authorKey[:]))
	if err != nil {
		return err
	}
	if len(data) > NostrPayloadLimit {
		return ErrNostrFrameLimit
	}
	return conn.sendEvent(ctx, author, authorKey, recipient, []byte(base64.StdEncoding.EncodeToString(data)))
}

// sendEvent publishes a kind-24133 event from author to recipient, its
// content plaintext encrypted with NIP-44, and waits for the relay's OK. An
// event written when ctx reaches its deadline counts as sent (nil): member
// sends allow 150 ms, less than the round trip to many relays. Its OK is
// still awaited, up to nostrOKWait.
func (conn *nostrConn) sendEvent(ctx context.Context, author, authorKey, recipient [32]byte, plaintext []byte) error {
	conversation, _, ok := conn.conversation(author, recipient, nostrBudgetOwn, "")
	if !ok {
		return errNostrKey
	}
	content, err := NIP44Encrypt(plaintext, conversation)
	if err != nil {
		return err
	}
	if err := conn.limits.publish(1, len(content)); err != nil {
		return err
	}
	event := nostrEvent{
		Kind: nostrKind, PublicKey: hex.EncodeToString(authorKey[:]), CreatedAt: time.Now().Unix(),
		Tags: [][]string{{"p", hex.EncodeToString(recipient[:])}}, Content: content,
	}
	id := event.digest()
	signature, err := conn.lane.crypto.Sign(author, id)
	if err != nil {
		return err
	}
	event.ID, event.Signature = hex.EncodeToString(id[:]), hex.EncodeToString(signature[:])
	frame, err := nostrOutboundFrame(conn.limits, []any{"EVENT", event})
	if err != nil {
		return err
	}
	ack := make(chan error, 1)
	conn.mu.Lock()
	if len(conn.acks) >= nostrMaxInflight {
		conn.mu.Unlock()
		return ErrNostrRateLimited
	}
	conn.acks[event.ID] = ack
	conn.mu.Unlock()
	if err := conn.write(ctx, frame); err != nil {
		conn.forgetAck(event.ID)
		return err
	}
	settled := make(chan error, 1)
	go func() { settled <- conn.awaitOK(event.ID, ack) }()
	select {
	case err := <-settled:
		return err
	case <-ctx.Done():
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil
		}
		return ctx.Err()
	}
}

// awaitOK waits for the relay's answer to a written event. A relay that stops
// acknowledging (stalled, or holding the connection with a trickled message)
// is given up, as is one that refuses every event.
func (conn *nostrConn) awaitOK(id string, ack <-chan error) error {
	timer := time.NewTimer(nostrOKWait)
	defer timer.Stop()
	select {
	case err := <-ack: // receiveAck forgot it
		conn.okMisses.Store(0)
		if err == nil {
			conn.refusals.Store(0)
		} else if errors.Is(err, ErrNostrRejected) && conn.refusals.Add(1) >= nostrRefusals {
			// it takes none of this device's events: its sender may be
			// gone by now (ctx) and counts them as sent
			conn.finish(err)
		}
		return err
	case <-conn.done:
		conn.forgetAck(id)
		return conn.failure()
	case <-timer.C:
		conn.forgetAck(id)
		if conn.okMisses.Add(1) >= nostrOKMisses {
			conn.finish(errNostrNoOK)
		}
		return context.DeadlineExceeded
	}
}

// Taking implements LaneTaker: the last event was not refused and its OK came.
func (conn *nostrConn) Taking() bool {
	return conn.refusals.Load() == 0 && conn.okMisses.Load() == 0
}

func (conn *nostrConn) forgetAck(id string) {
	conn.mu.Lock()
	delete(conn.acks, id)
	conn.mu.Unlock()
}

func (conn *nostrConn) Recv(ctx context.Context) (LaneMessage, error) {
	if err := conn.failure(); err != nil {
		return LaneMessage{}, err
	}
	if err := ctx.Err(); err != nil {
		return LaneMessage{}, err
	}
	select {
	case message := <-conn.inbox:
		return message, nil
	case <-conn.done:
		return LaneMessage{}, conn.failure()
	case <-ctx.Done():
		return LaneMessage{}, ctx.Err()
	}
}

// settle answers the REQ of subscription sub waiting for EOSE.
func (conn *nostrConn) settle(sub string, err error) {
	conn.mu.Lock()
	wait := conn.pending[sub]
	delete(conn.pending, sub)
	conn.mu.Unlock()
	if wait != nil {
		wait <- err
	}
}

// ours: sub is one of this connection's subscriptions.
func (conn *nostrConn) ours(sub string) bool {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	return slices.ContainsFunc(conn.subs, func(item *nostrSub) bool { return item.has(sub) })
}

func (conn *nostrConn) read(ctx context.Context) {
	for {
		frame, err := conn.wire.Read(ctx, nostrFrameLimit)
		if errors.Is(err, ErrNostrFrameLimit) || err == nil && len(frame) > nostrFrameLimit {
			continue // an oversized message (anyone may publish one) is dropped
		}
		if err != nil {
			if errors.Is(err, errWSDiscardBudget) {
				conn.lane.flooded()
			}
			conn.finish(err)
			return
		}
		admitted, checked := conn.admitRaw(frame)
		if checked && !admitted {
			continue // over its author's share of the topic: dropped before it is parsed
		}
		var message []json.RawMessage
		if json.Unmarshal(frame, &message) != nil || len(message) < 2 {
			if conn.useless(len(frame)) {
				return
			}
			continue
		}
		// what is not for this connection (a NOTICE, an unknown verb, an
		// event outside its subscriptions) counts against a small budget. An
		// event for a key the connection watches (checked) under a
		// subscription it closed lately is taken as under an open one: a
		// relay goes on delivering under a closed one for a while, or for
		// good if it ignores CLOSE, once the topics are regrouped (a room
		// opened, a period turned). Counting those would let a flood of one
		// such topic end the connection, and with it every room on the relay.
		useful := false
		switch nostrString(message[0]) {
		case "EOSE":
			if len(message) == 2 {
				useful = conn.ours(nostrString(message[1]))
				conn.settle(nostrString(message[1]), nil)
			}
		case "EVENT":
			if sub := nostrString(message[1]); len(message) == 3 && (conn.ours(sub) || checked && conn.retiredSub(sub)) {
				useful = true
				conn.receiveEvent(message[2], checked)
			}
		case "OK":
			if len(message) == 4 {
				useful = conn.receiveAck(message)
			}
		case "CLOSED":
			if sub := nostrString(message[1]); len(message) == 3 && conn.ours(sub) {
				useful = true
				// the relay ends this subscription only
				err := ErrNostrRelayClosed
				switch reason := nostrString(message[2]); {
				case strings.HasPrefix(reason, "rate-limited:"):
					err = conn.lane.rateLimited()
				case strings.HasPrefix(reason, "auth-required:") || strings.HasPrefix(reason, "restricted:"):
					err = ErrNostrAuthRequired
				}
				conn.mu.Lock()
				waiting := conn.pending[sub] != nil
				if !waiting {
					for _, item := range conn.subs {
						if item.has(sub) {
							conn.dropSubLocked(item)
						}
					}
				}
				conn.mu.Unlock()
				conn.settle(sub, err)
				if !waiting {
					conn.scheduleResubscribe(err)
				}
			}
		case "NOTICE":
			if len(message) == 2 && nostrIsRateLimit(message[1]) {
				// back off publishing; the subscription stays
				_ = conn.lane.rateLimited()
			}
		}
		// AUTH challenges are not answered (go-nostr answers only when its
		// user asks it to)
		if !useful && conn.useless(len(frame)) {
			return
		}
	}
}

// A topic's share of a connection: at most nostrTopicRate events a second,
// shared among their authors as a room's rate is among its senders (a new
// author first takes a newcomer's token). Applied before an event is hashed
// or decrypted, and where it can be before it is parsed: one flooded topic,
// or one flooding author within a topic, leaves the connection to the rest.
// Authors with the members' mark (and the topic key) and the others have
// shares of their own, so fresh keys from strangers never take a member's.
func (conn *nostrConn) topicSharesLocked(role nostrKeyRole, author string) *publicShares {
	shares := conn.admit[role.topic]
	if shares == nil {
		if conn.admit == nil || len(conn.admit) >= 4*nostrMaxSubscriptions*nostrSlotTopics {
			conn.admit = make(map[string]*nostrTopicShares)
		}
		shares = &nostrTopicShares{members: publicShares{rate: nostrTopicRate}, strangers: publicShares{rate: nostrTopicRate}}
		conn.admit[role.topic] = shares
	}
	var key [32]byte
	if role.client || nostrDecodeHex(key[:], author) && nostrClientMarked(role.topic, key) {
		return &shares.members
	}
	return &shares.strangers
}

type nostrTopicShares struct {
	members, strangers publicShares
}

// admitRaw decides an event's admission from its first "p" tag and its
// author as relays write them, without parsing it (checked); anything else
// is left to the full reading.
func (conn *nostrConn) admitRaw(frame []byte) (admitted, checked bool) {
	if !bytes.HasPrefix(frame, []byte(`["EVENT",`)) {
		return false, false
	}
	at := bytes.Index(frame, []byte(`["p","`))
	author := bytes.Index(frame, []byte(`"pubkey":"`))
	if at < 0 || len(frame) < at+6+64 || author < 0 || len(frame) < author+10+64 {
		return false, false
	}
	key := string(frame[at+6 : at+6+64])
	conn.mu.Lock()
	role, ok := conn.keys[key]
	var shares *publicShares
	if ok {
		shares = conn.topicSharesLocked(role, string(frame[author+10:author+10+64]))
	}
	conn.mu.Unlock()
	if !ok {
		return false, false
	}
	return shares.allow(string(frame[author+10:author+10+64]), time.Now()), true
}

func nostrString(raw json.RawMessage) string {
	var value string
	_ = json.Unmarshal(raw, &value)
	return value
}

func nostrIsRateLimit(raw json.RawMessage) bool {
	return strings.HasPrefix(nostrString(raw), "rate-limited:")
}

func (conn *nostrConn) receiveAck(message []json.RawMessage) bool {
	var accepted *bool
	if json.Unmarshal(message[2], &accepted) != nil || accepted == nil {
		return false
	}
	id := nostrString(message[1])
	conn.mu.Lock()
	ack := conn.acks[id]
	delete(conn.acks, id)
	conn.mu.Unlock()
	if ack == nil {
		return false
	}
	var err error
	if !*accepted {
		err = ErrNostrRejected
		if nostrIsRateLimit(message[3]) {
			err = conn.lane.rateLimited()
		}
	}
	ack <- err
	return true
}

// useless counts a message that was not for this connection; past
// nostrUselessBudget a minute the relay is only spending this device's
// bandwidth and CPU, and the connection ends.
func (conn *nostrConn) useless(size int) bool {
	now := time.Now()
	conn.mu.Lock()
	if now.Sub(conn.uselessFrom) > time.Minute {
		conn.uselessFrom, conn.uselessBytes = now, 0
	}
	conn.uselessBytes += size
	over := conn.uselessBytes > nostrUselessBudget
	conn.mu.Unlock()
	if over {
		conn.lane.flooded()
		conn.finish(errNostrUseless)
	}
	return over
}

// receiveEvent hands on the frame of an event for a watched topic: a request
// to the topic key (decrypted with it), or a reply from the topic key to this
// connection's client key. Neither the signature nor NIP-44 says who sent
// it: anyone who knows the topic's public key can sign a request and compute
// its conversation key (ECDH with their own key); only the room's AES-GCM,
// under the members' scope key, authenticates a frame. NIP-44's MAC tells
// only that the content was not altered and that the conversation key is
// worth keeping.
func (conn *nostrConn) receiveEvent(raw json.RawMessage, admitted bool) {
	var event nostrEvent
	if json.Unmarshal(raw, &event) != nil || event.Kind != nostrKind || event.CreatedAt <= 0 || len(event.Content) > nostrContentLimit {
		return
	}
	var author [32]byte
	var signature [64]byte
	if !nostrDecodeHex(author[:], event.PublicKey) || !nostrDecodeHex(signature[:], event.Signature) {
		return
	}
	var role nostrKeyRole
	found := false
	conn.mu.Lock()
	for _, tag := range event.Tags {
		if len(tag) >= 2 && tag[0] == "p" {
			if item, ok := conn.keys[tag[1]]; ok && conn.topics[item.topic] {
				role, found = item, true
				break
			}
		}
	}
	var secret [32]byte
	var shares *publicShares
	if found {
		if role.client {
			secret = conn.clients[role.topic][0]
		}
		if !admitted {
			shares = conn.topicSharesLocked(role, event.PublicKey)
		}
	}
	conn.mu.Unlock()
	if !found || shares != nil && !shares.allow(event.PublicKey, time.Now()) {
		return
	}
	id := event.digest()
	if event.ID != hex.EncodeToString(id[:]) {
		return
	}
	topicSecret, topicKey, err := nostrTopicKey(conn.lane.crypto, role.topic)
	if err != nil {
		return
	}
	from := ""
	if role.client {
		if author != topicKey {
			return // replies come from the topic key
		}
	} else {
		if author == topicKey {
			return
		}
		secret, from = topicSecret, event.PublicKey
	}
	budget := nostrBudgetStranger
	if role.client || nostrClientMarked(role.topic, author) {
		budget = nostrBudgetMember
		conn.mu.Lock()
		if conn.retained[role.topic] {
			// a retained lobby's name is known to its old epoch's members, a
			// removed one too: its mark and topic key say nothing current
			budget = nostrBudgetRetained
		}
		conn.mu.Unlock()
	}
	if budget == nostrBudgetRetained {
		if _, known := nostrConversations.get(conversationIndex(secret, author)); !known {
			// a new author on a retained topic waits for its turn
			parked := &nostrParked{conn: conn, role: role, secret: secret, author: author, from: from, content: event.Content}
			nostrOpenTurn(nostrRetainedTurn(role.topic, parked, time.Now()))
			return
		}
	}
	conn.open(role, secret, author, from, event.Content, budget)
}

// open decrypts an event's content (from author, under secret) and hands its
// frame on.
func (conn *nostrConn) open(role nostrKeyRole, secret, author [32]byte, from, content string, budget nostrBudget) {
	conversation, _, ok := conn.conversation(secret, author, budget, role.topic)
	if !ok {
		return
	}
	index := conversationIndex(secret, author)
	plain, err := NIP44Decrypt(content, conversation)
	if err != nil {
		nostrConversations.invalid(index)
		return
	}
	nostrConversations.valid(index, conversation)
	data, err := base64.StdEncoding.Strict().DecodeString(string(plain))
	if err != nil || len(data) > NostrPayloadLimit {
		return
	}
	select {
	case conn.inbox <- LaneMessage{Topic: role.topic, Data: data, From: from, Binding: hex.EncodeToString(author[:])}:
	default:
	}
}

// NoteCorrespondent: the room authenticated a frame from client key from on
// topic: replies to it may go from the topic key, and its conversation key
// is pinned (a member's: no flood of outsider keys evicts it).
func (conn *nostrConn) NoteCorrespondent(topic, from string) {
	var author [32]byte
	if from == "" || !nostrDecodeHex(author[:], from) {
		return
	}
	if topicSecret, _, err := nostrTopicKey(conn.lane.crypto, topic); err == nil {
		index := conversationIndex(topicSecret, author)
		if key, ok := nostrConversations.get(index); ok {
			nostrConversations.pin(index, key)
		}
	}
	conn.mu.Lock()
	defer conn.mu.Unlock()
	seen := conn.correspondents[topic]
	if seen == nil {
		if len(conn.correspondents) >= 4*nostrMaxSubscriptions*nostrSlotTopics {
			clear(conn.correspondents)
		}
		seen = make(map[string]time.Time)
		conn.correspondents[topic] = seen
	}
	if len(seen) >= 256 {
		clear(seen)
	}
	_, known := seen[from]
	now := time.Now()
	seen[from] = now
	if conn.replyDueLocked(topic, from, !known, now) {
		time.AfterFunc(200*time.Millisecond+mathrand.N(1300*time.Millisecond), func() { conn.reply(topic, from) })
	}
}

// NIP-46 replies. A bunker answers every request; one that never does is a
// pattern of its own. So a member's request gets the topic key's reply now
// and then: its first request (a new client key), then about one in eight,
// at most one per correspondent every nostrReplyGap, from the one device
// whose own client key ranks first for that requester (by a hash) among the
// client keys the room authenticated on the topic lately. Only members the
// room authenticated are answered (an outsider cannot make devices publish).
const (
	nostrReplyGap    = 30 * time.Second
	nostrReplyRecent = 5 * time.Minute
)

func (conn *nostrConn) replyDueLocked(topic, from string, first bool, now time.Time) bool {
	key := topic + "/" + from
	if now.Sub(conn.replied[key]) < nostrReplyGap || !first && mathrand.N(8) != 0 {
		return false
	}
	own, ok := conn.clients[topic]
	if !ok {
		return false
	}
	rank := func(client string) [32]byte {
		return sha256.Sum256([]byte(domain + "nip46-reply/" + client + "/" + from))
	}
	mine := rank(hex.EncodeToString(own[1][:]))
	for client, seen := range conn.correspondents[topic] {
		if client != from && now.Sub(seen) < nostrReplyRecent {
			if other := rank(client); bytes.Compare(other[:], mine[:]) < 0 {
				return false
			}
		}
	}
	if conn.replied == nil || len(conn.replied) >= 1024 {
		conn.replied = make(map[string]time.Time)
	}
	conn.replied[key] = now
	return true
}

// reply: the topic key's answer to client key to, a NIP-46 response.
func (conn *nostrConn) reply(topic, to string) {
	var peer [32]byte
	if conn.failure() != nil || !nostrDecodeHex(peer[:], to) {
		return
	}
	topicSecret, topicKey, err := nostrTopicKey(conn.lane.crypto, topic)
	if err != nil {
		return
	}
	id := make([]byte, 4+mathrand.N(13))
	rand.Read(id)
	ctx, cancel := context.WithTimeout(conn.lifetime, nostrTimeout)
	defer cancel()
	_ = conn.sendEvent(ctx, topicSecret, topicKey, peer, fmt.Appendf(nil, `{"id":"%x","result":"ack"}`, id))
}

func nostrDecodeHex(destination []byte, value string) bool {
	if len(value) != 2*len(destination) || strings.ToLower(value) != value {
		return false
	}
	_, err := hex.Decode(destination, []byte(value))
	return err == nil
}

// nostrTopicSession is a single-topic connection (NostrLane.Open).
type nostrTopicSession struct {
	conn  *nostrConn
	topic string
}

func (session *nostrTopicSession) Send(ctx context.Context, data []byte) error {
	return session.conn.Publish(ctx, session.topic, data)
}

func (session *nostrTopicSession) Recv(ctx context.Context) ([]byte, error) {
	message, err := session.conn.Recv(ctx)
	return message.Data, err
}

func (session *nostrTopicSession) Close() error { return session.conn.Close() }
