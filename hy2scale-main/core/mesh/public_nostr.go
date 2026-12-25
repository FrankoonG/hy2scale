package mesh

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	nostrFrameLimit   = 16 << 10
	NostrPayloadLimit = 8 << 10
	nostrTimeout      = 10 * time.Second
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
var _ LaneSession = (*nostrSession)(nil)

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

func (lane *NostrLane) Open(ctx context.Context, topic LaneTopic) (LaneSession, error) {
	if topic.Kind < 20000 || topic.Kind >= 30000 || !nostrValidTopic(topic.Name) {
		return nil, errors.New("invalid ephemeral nostr topic")
	}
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
	request, err := nostrOutboundFrame(limits, []any{"REQ", sub, map[string]any{
		"kinds": []int{topic.Kind}, "#t": []string{topic.Name}, "limit": 0,
	}})
	if err != nil {
		return nil, err
	}
	signer, err := lane.options.NewSigner()
	if err != nil {
		return nil, err
	}
	if signer == nil {
		return nil, errors.New("nostr signer factory returned no key")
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
	session := &nostrSession{
		lane: lane, wire: wire, topic: topic, signer: signer, sub: sub, limits: limits,
		stop: stop, done: make(chan struct{}), ready: make(chan struct{}),
		inbox: make(chan []byte, 32), sendGate: make(chan struct{}, 1),
	}
	if err := wire.Write(ctx, request); err != nil {
		_ = session.Close()
		return nil, err
	}
	go session.read(lifetime)
	select {
	case <-session.ready:
		if err := ctx.Err(); err != nil {
			_ = session.Close()
			return nil, err
		}
		if err := session.failure(); err != nil {
			return nil, err
		}
		return session, nil
	case <-session.done:
		return nil, session.failure()
	case <-ctx.Done():
		_ = session.Close()
		return nil, ctx.Err()
	}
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

func nostrNonce() string {
	var nonce [16]byte
	rand.Read(nonce[:])
	return hex.EncodeToString(nonce[:])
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

type nostrSession struct {
	lane               *NostrLane
	wire               NostrWire
	topic              LaneTopic
	signer             NostrSigner
	sub                string
	limits             nostrLimits
	stop               context.CancelFunc
	done, ready        chan struct{}
	inbox              chan []byte
	sendGate           chan struct{}
	once               sync.Once
	terminal, closeErr error
	mu                 sync.Mutex
	ackID              string
	ack                chan error
}

func (session *nostrSession) finish(err error) {
	session.once.Do(func() {
		session.terminal = err
		close(session.done)
		session.stop()
		session.closeErr = session.wire.Close()
	})
}

func (session *nostrSession) failure() error {
	select {
	case <-session.done:
		return session.terminal
	default:
		return nil
	}
}

func (session *nostrSession) Close() error {
	session.finish(ErrNostrClosed)
	return session.closeErr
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

func (session *nostrSession) Send(ctx context.Context, data []byte) error {
	if len(data) > NostrPayloadLimit {
		return ErrNostrFrameLimit
	}
	ctx, cancel := context.WithTimeout(ctx, nostrTimeout)
	defer cancel()
	select {
	case session.sendGate <- struct{}{}:
		defer func() { <-session.sendGate }()
	case <-session.done:
		return session.failure()
	case <-ctx.Done():
		return ctx.Err()
	}
	if err := session.failure(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := session.lane.cooldown(); err != nil {
		return err
	}
	if err := session.limits.publish(2, base64.StdEncoding.EncodedLen(len(data))); err != nil {
		return err
	}
	key := session.signer.PublicKey()
	event := nostrEvent{
		PublicKey: hex.EncodeToString(key[:]), CreatedAt: time.Now().Unix(), Kind: session.topic.Kind,
		Tags:    [][]string{{"t", session.topic.Name}, {"lane-nonce", nostrNonce()}},
		Content: base64.StdEncoding.EncodeToString(data),
	}
	id := event.digest()
	signature, err := session.signer.Sign(id)
	if err != nil {
		return err
	}
	event.ID, event.Signature = hex.EncodeToString(id[:]), hex.EncodeToString(signature[:])
	frame, err := nostrOutboundFrame(session.limits, []any{"EVENT", event})
	if err != nil {
		return err
	}
	ack := make(chan error, 1)
	session.mu.Lock()
	session.ackID, session.ack = event.ID, ack
	session.mu.Unlock()
	defer func() {
		session.mu.Lock()
		session.ackID, session.ack = "", nil
		session.mu.Unlock()
	}()
	if err := session.wire.Write(ctx, frame); err != nil {
		session.finish(err)
		return err
	}
	select {
	case err := <-ack:
		return err
	case <-session.done:
		return session.failure()
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (session *nostrSession) Recv(ctx context.Context) ([]byte, error) {
	if err := session.failure(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case data := <-session.inbox:
		return data, nil
	case <-session.done:
		return nil, session.failure()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (session *nostrSession) read(ctx context.Context) {
	var live bool
	for {
		frame, err := session.wire.Read(ctx, nostrFrameLimit)
		if err != nil {
			session.finish(err)
			return
		}
		if len(frame) > nostrFrameLimit {
			session.finish(ErrNostrFrameLimit)
			return
		}
		var message []json.RawMessage
		if json.Unmarshal(frame, &message) != nil || len(message) < 2 {
			continue
		}
		switch nostrString(message[0]) {
		case "EOSE":
			if !live && len(message) == 2 && nostrString(message[1]) == session.sub {
				live = true
				close(session.ready)
			}
		case "EVENT":
			if live && len(message) == 3 && nostrString(message[1]) == session.sub {
				session.receiveEvent(message[2])
			}
		case "OK":
			if len(message) == 4 {
				session.receiveAck(message)
			}
		case "CLOSED":
			if len(message) == 3 && nostrString(message[1]) == session.sub {
				if nostrIsRateLimit(message[2]) {
					session.finish(session.lane.rateLimited())
				} else {
					session.finish(ErrNostrRelayClosed)
				}
				return
			}
		case "NOTICE":
			if len(message) == 2 && nostrIsRateLimit(message[1]) {
				session.finish(session.lane.rateLimited())
				return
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

func (session *nostrSession) receiveAck(message []json.RawMessage) {
	var accepted *bool
	if json.Unmarshal(message[2], &accepted) != nil || accepted == nil {
		return
	}
	id := nostrString(message[1])
	session.mu.Lock()
	defer session.mu.Unlock()
	if session.ack == nil || session.ackID != id {
		return
	}
	var err error
	if !*accepted {
		err = ErrNostrRejected
		if nostrIsRateLimit(message[3]) {
			err = session.lane.rateLimited()
		}
	}
	session.ack <- err
	session.ack = nil
}

func (session *nostrSession) receiveEvent(raw json.RawMessage) {
	var event nostrEvent
	if json.Unmarshal(raw, &event) != nil || event.Kind != session.topic.Kind || event.CreatedAt <= 0 ||
		len(event.Content) > base64.StdEncoding.EncodedLen(NostrPayloadLimit) {
		return
	}
	match := false
	for _, tag := range event.Tags {
		if len(tag) >= 2 && tag[0] == "t" && tag[1] == session.topic.Name {
			match = true
			break
		}
	}
	if !match {
		return
	}
	var key [32]byte
	var signature [64]byte
	if !nostrDecodeHex(key[:], event.PublicKey) || !nostrDecodeHex(signature[:], event.Signature) {
		return
	}
	id := event.digest()
	if event.ID != hex.EncodeToString(id[:]) {
		return
	}
	data, err := base64.StdEncoding.Strict().DecodeString(event.Content)
	if err != nil || len(data) > NostrPayloadLimit || !session.lane.options.Verify(key, id, signature) {
		return
	}
	select {
	case session.inbox <- data:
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
