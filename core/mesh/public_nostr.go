package mesh

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/bits"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// Nostr carries rendezvous frames as ephemeral events shaped like NIP-46
// (remote signing) traffic: kind 24133, one "p" tag naming the topic (64 hex
// characters, like a public key) and content laid out and padded like a
// NIP-44 v2 payload. A device keeps one WebSocket per relay and one
// subscription on it, whose "#p" filter lists every topic it watches; a
// changed set is sent again under the same subscription id (it replaces the
// filter). Events are signed with a throwaway key per topic per connection.
const (
	nostrFrameLimit   = 16 << 10
	NostrPayloadLimit = 8 << 10
	nostrTimeout      = 10 * time.Second
	nostrKind         = 24133
	nostrMaxTopics    = 64
	nostrMaxInflight  = 32
	nostrSenderRate   = 8 // events per second from one public key
	nostrSenderBurst  = 32
	nostrSenderTrack  = 1024
)

var (
	ErrNostrRateLimited = errors.New("nostr relay rate limited")
	ErrNostrRejected    = errors.New("nostr relay rejected event")
	ErrNostrRelayClosed = errors.New("nostr relay closed subscription")
	ErrNostrFrameLimit  = errors.New("nostr frame exceeds limit")
	ErrNostrClosed      = errors.New("nostr session closed")
)

// NostrWire carries whole WebSocket text messages with one concurrent reader
// and writer. Read must enforce its limit while reading; Close interrupts both.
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
	// NewSigner must generate a fresh, non-persistent BIP340 key on every call.
	NewSigner func() (NostrSigner, error)
	Verify    func(pubkey, id [32]byte, sig [64]byte) bool
	// FetchRelayLimits enables bounded, best-effort NIP-11 discovery before dialing.
	FetchRelayLimits bool
}

type NostrLane struct {
	endpoint string
	options  NostrLaneOptions
	info     *nostrInfo
	mu       sync.Mutex
	retryAt  time.Time
	delay    time.Duration
}

var _ Lane = (*NostrLane)(nil)
var _ LaneConnector = (*NostrLane)(nil)
var _ LaneConn = (*nostrConn)(nil)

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
	if options.NewSigner == nil || options.Verify == nil {
		return nil, errors.New("nostr lane requires a BIP340 provider")
	}
	if options.Dial == nil {
		options.Dial = dialNostrWebSocket
	}
	lane := &NostrLane{endpoint: endpoint, options: options}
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
	sub, err := limits.subscribe()
	if err != nil {
		return nil, err
	}
	// a subscription for one topic must fit the relay's message limit
	if _, err := nostrOutboundFrame(limits, nostrRequest(sub, []string{strings.Repeat("0", 64)})); err != nil {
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
	lifetime, stop := context.WithCancel(context.Background())
	conn := &nostrConn{
		lane: lane, wire: wire, sub: sub, limits: limits, stop: stop, done: make(chan struct{}),
		inbox: make(chan LaneMessage, 256), writeGate: make(chan struct{}, 1),
		topics: make(map[string]bool), signers: make(map[string]NostrSigner), acks: make(map[string]chan error),
		senders: make(map[[32]byte]*rate.Limiter),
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

// nostrSubID: a short random subscription id, as common clients use.
func nostrSubID() string {
	var nonce [8]byte
	rand.Read(nonce[:])
	return hex.EncodeToString(nonce[:])
}

func nostrRequest(sub string, topics []string) []any {
	return []any{"REQ", sub, map[string]any{"kinds": []int{nostrKind}, "#p": topics, "since": time.Now().Unix()}}
}

type nostrEvent struct {
	ID        string     `json:"id"`
	PublicKey string     `json:"pubkey"`
	CreatedAt int64      `json:"created_at"`
	Kind      int        `json:"kind"`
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

// nip44PaddedLen is NIP-44's padding of a plaintext of n bytes.
func nip44PaddedLen(n int) int {
	if n <= 32 {
		return 32
	}
	next := 1 << bits.Len(uint(n-1))
	chunk := 32
	if next > 256 {
		chunk = next / 8
	}
	return chunk * ((n-1)/chunk + 1)
}

// NIP-44 v2 layout: version 2, 32-byte nonce, 2-byte length and the padded
// plaintext, 32-byte MAC. data is already sealed by the room; the length is
// masked with the nonce and the padding and MAC are random.
const nostrEnvelopeOverhead = 1 + 32 + 2 + 32

func nostrSealContent(data []byte) string {
	padded := nip44PaddedLen(len(data))
	raw := make([]byte, nostrEnvelopeOverhead+padded)
	raw[0] = 2
	rand.Read(raw[1:33])
	binary.BigEndian.PutUint16(raw[33:35], uint16(len(data))^binary.BigEndian.Uint16(raw[1:3]))
	copy(raw[35:], data)
	rand.Read(raw[35+len(data):])
	return base64.StdEncoding.EncodeToString(raw)
}

func nostrOpenContent(content string) ([]byte, bool) {
	raw, err := base64.StdEncoding.Strict().DecodeString(content)
	if err != nil || len(raw) < nostrEnvelopeOverhead+32 || raw[0] != 2 {
		return nil, false
	}
	length := int(binary.BigEndian.Uint16(raw[33:35]) ^ binary.BigEndian.Uint16(raw[1:3]))
	padded := len(raw) - nostrEnvelopeOverhead
	if length > padded || length > NostrPayloadLimit || nip44PaddedLen(length) != padded {
		return nil, false
	}
	return raw[35 : 35+length], true
}

var nostrContentLimit = base64.StdEncoding.EncodedLen(nostrEnvelopeOverhead + nip44PaddedLen(NostrPayloadLimit))

type nostrConn struct {
	lane               *NostrLane
	wire               NostrWire
	sub                string
	limits             nostrLimits
	stop               context.CancelFunc
	done               chan struct{}
	inbox              chan LaneMessage
	writeGate          chan struct{}
	once               sync.Once
	terminal, closeErr error

	mu         sync.Mutex
	topics     map[string]bool
	subscribed bool
	signers    map[string]NostrSigner
	acks       map[string]chan error
	pending    chan error // a REQ waiting for EOSE
	senders    map[[32]byte]*rate.Limiter
}

func (conn *nostrConn) finish(err error) {
	conn.once.Do(func() {
		conn.terminal = err
		close(conn.done)
		conn.stop()
		conn.closeErr = conn.wire.Close()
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
	frame, err := json.Marshal(message)
	if err != nil {
		return nil, err
	}
	if len(frame) > nostrFrameLimit {
		return nil, ErrNostrFrameLimit
	}
	if nostrExceeds(len(frame), limits.Message) {
		return nil, nostrLimitError("max_message_length")
	}
	return frame, nil
}

func (conn *nostrConn) write(ctx context.Context, frame []byte) error {
	select {
	case conn.writeGate <- struct{}{}:
		defer func() { <-conn.writeGate }()
	case <-conn.done:
		return conn.failure()
	case <-ctx.Done():
		return ctx.Err()
	}
	if err := conn.wire.Write(ctx, frame); err != nil {
		conn.finish(err)
		return err
	}
	return nil
}

func (conn *nostrConn) Watch(ctx context.Context, topics []string) error {
	if err := conn.failure(); err != nil {
		return err
	}
	if len(topics) > nostrMaxTopics {
		return errors.New("too many nostr topics")
	}
	for _, topic := range topics {
		if !nostrValidTopic(topic) {
			return errors.New("invalid nostr topic")
		}
	}
	ctx, cancel := context.WithTimeout(ctx, nostrTimeout)
	defer cancel()
	topics = slices.Sorted(slices.Values(topics))
	conn.mu.Lock()
	for topic := range conn.topics {
		if !slices.Contains(topics, topic) {
			delete(conn.topics, topic)
			delete(conn.signers, topic)
		}
	}
	for _, topic := range topics {
		conn.topics[topic] = true
	}
	subscribed := conn.subscribed
	conn.mu.Unlock()
	if len(topics) == 0 {
		if !subscribed {
			return nil
		}
		frame, err := nostrOutboundFrame(conn.limits, []any{"CLOSE", conn.sub})
		if err != nil {
			return err
		}
		conn.mu.Lock()
		conn.subscribed = false
		conn.mu.Unlock()
		return conn.write(ctx, frame)
	}
	frame, err := nostrOutboundFrame(conn.limits, nostrRequest(conn.sub, topics))
	if err != nil {
		return err
	}
	wait := make(chan error, 1)
	conn.mu.Lock()
	conn.pending = wait
	conn.mu.Unlock()
	defer func() {
		conn.mu.Lock()
		if conn.pending == wait {
			conn.pending = nil
		}
		conn.mu.Unlock()
	}()
	if err := conn.write(ctx, frame); err != nil {
		return err
	}
	select {
	case err := <-wait:
		if err != nil {
			conn.finish(err)
			return err
		}
		conn.mu.Lock()
		conn.subscribed = true
		conn.mu.Unlock()
		return nil
	case <-conn.done:
		return conn.failure()
	case <-ctx.Done():
		conn.finish(ctx.Err())
		return ctx.Err()
	}
}

func (conn *nostrConn) signer(topic string) (NostrSigner, error) {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	if signer := conn.signers[topic]; signer != nil {
		return signer, nil
	}
	signer, err := conn.lane.options.NewSigner()
	if err != nil {
		return nil, err
	}
	if signer == nil {
		return nil, errors.New("nostr signer factory returned no key")
	}
	conn.signers[topic] = signer
	return signer, nil
}

func (conn *nostrConn) Publish(ctx context.Context, topic string, data []byte) error {
	if len(data) > NostrPayloadLimit {
		return ErrNostrFrameLimit
	}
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
	content := nostrSealContent(data)
	if err := conn.limits.publish(1, len(content)); err != nil {
		return err
	}
	signer, err := conn.signer(topic)
	if err != nil {
		return err
	}
	key := signer.PublicKey()
	event := nostrEvent{
		PublicKey: hex.EncodeToString(key[:]), CreatedAt: time.Now().Unix(), Kind: nostrKind,
		Tags: [][]string{{"p", topic}}, Content: content,
	}
	id := event.digest()
	signature, err := signer.Sign(id)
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
	defer func() {
		conn.mu.Lock()
		delete(conn.acks, event.ID)
		conn.mu.Unlock()
	}()
	if err := conn.write(ctx, frame); err != nil {
		return err
	}
	select {
	case err := <-ack:
		return err
	case <-conn.done:
		return conn.failure()
	case <-ctx.Done():
		return ctx.Err()
	}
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

func (conn *nostrConn) settle(err error) {
	conn.mu.Lock()
	wait := conn.pending
	conn.pending = nil
	conn.mu.Unlock()
	if wait != nil {
		wait <- err
	}
}

func (conn *nostrConn) read(ctx context.Context) {
	for {
		frame, err := conn.wire.Read(ctx, nostrFrameLimit)
		if err != nil {
			conn.finish(err)
			return
		}
		if len(frame) > nostrFrameLimit {
			conn.finish(ErrNostrFrameLimit)
			return
		}
		var message []json.RawMessage
		if json.Unmarshal(frame, &message) != nil || len(message) < 2 {
			continue
		}
		switch nostrString(message[0]) {
		case "EOSE":
			if len(message) == 2 && nostrString(message[1]) == conn.sub {
				conn.settle(nil)
			}
		case "EVENT":
			if len(message) == 3 && nostrString(message[1]) == conn.sub {
				conn.receiveEvent(message[2])
			}
		case "OK":
			if len(message) == 4 {
				conn.receiveAck(message)
			}
		case "CLOSED":
			if len(message) == 3 && nostrString(message[1]) == conn.sub {
				err := ErrNostrRelayClosed
				if nostrIsRateLimit(message[2]) {
					err = conn.lane.rateLimited()
				}
				conn.settle(err)
				conn.finish(err)
				return
			}
		case "NOTICE":
			if len(message) == 2 && nostrIsRateLimit(message[1]) {
				// back off publishing; the subscription stays
				_ = conn.lane.rateLimited()
			}
		}
	}
}

func nostrString(raw json.RawMessage) string {
	var value string
	_ = json.Unmarshal(raw, &value)
	return value
}

func nostrIsRateLimit(raw json.RawMessage) bool {
	return strings.HasPrefix(nostrString(raw), "rate-limited:")
}

func (conn *nostrConn) receiveAck(message []json.RawMessage) {
	var accepted *bool
	if json.Unmarshal(message[2], &accepted) != nil || accepted == nil {
		return
	}
	id := nostrString(message[1])
	conn.mu.Lock()
	ack := conn.acks[id]
	delete(conn.acks, id)
	conn.mu.Unlock()
	if ack == nil {
		return
	}
	var err error
	if !*accepted {
		err = ErrNostrRejected
		if nostrIsRateLimit(message[3]) {
			err = conn.lane.rateLimited()
		}
	}
	ack <- err
}

// allowSender: a per public key budget, checked before the signature.
func (conn *nostrConn) allowSender(key [32]byte) bool {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	limiter := conn.senders[key]
	if limiter == nil {
		if len(conn.senders) >= nostrSenderTrack {
			clear(conn.senders)
		}
		limiter = rate.NewLimiter(nostrSenderRate, nostrSenderBurst)
		conn.senders[key] = limiter
	}
	return limiter.Allow()
}

func (conn *nostrConn) receiveEvent(raw json.RawMessage) {
	var event nostrEvent
	if json.Unmarshal(raw, &event) != nil || event.Kind != nostrKind || event.CreatedAt <= 0 || len(event.Content) > nostrContentLimit {
		return
	}
	topic := ""
	conn.mu.Lock()
	for _, tag := range event.Tags {
		if len(tag) >= 2 && tag[0] == "p" && conn.topics[tag[1]] {
			topic = tag[1]
			break
		}
	}
	conn.mu.Unlock()
	if topic == "" {
		return
	}
	var key [32]byte
	var signature [64]byte
	if !nostrDecodeHex(key[:], event.PublicKey) || !nostrDecodeHex(signature[:], event.Signature) || !conn.allowSender(key) {
		return
	}
	id := event.digest()
	if event.ID != hex.EncodeToString(id[:]) {
		return
	}
	data, ok := nostrOpenContent(event.Content)
	if !ok || !conn.lane.options.Verify(key, id, signature) {
		return
	}
	select {
	case conn.inbox <- LaneMessage{Topic: topic, Data: data}:
	default:
	}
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
