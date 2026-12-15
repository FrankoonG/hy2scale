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
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// Nostr carries rendezvous frames as ephemeral events (kinds 20000-29999:
// relayed to subscribers, never stored, so nothing is archived or replayed).
// Nothing imitates a known client: each topic is published under its own
// kind, taken from the topic among the ephemeral kinds no protocol assigns,
// with one "p" tag naming the topic (a valid x-only key), the frame itself as
// base64 (ciphertext of random length: no fixed bytes, no recoverable
// structure), created_at now, and a throwaway key per topic per connection.
// A device keeps one WebSocket per relay; each topic has a subscription of
// its own ({"kinds":[k],"#p":[topic],"since":now}) up to
// nostrMaxSubscriptions (or the relay's advertised limit), after which topics
// share them; a changed set is sent again under the same subscription id. A
// relay refusing one subscription (CLOSED) costs that subscription, not the
// connection; an oversized message is read and dropped.
const (
	nostrFrameLimit       = 16 << 10
	NostrPayloadLimit     = 8 << 10
	nostrTimeout          = 10 * time.Second
	nostrMaxSubscriptions = 8
	nostrSlotTopics       = 24 // topics per subscription once they must share
	nostrMaxInflight      = 32
)

var (
	ErrNostrRateLimited  = errors.New("nostr relay rate limited")
	ErrNostrRejected     = errors.New("nostr relay rejected event")
	ErrNostrRelayClosed  = errors.New("nostr relay closed subscription")
	ErrNostrAuthRequired = errors.New("nostr relay requires authentication")
	ErrNostrFrameLimit   = errors.New("nostr frame exceeds limit")
	ErrNostrClosed       = errors.New("nostr session closed")
)

// nostrAssignedKinds: ephemeral kinds protocols use (never taken for a topic).
var nostrAssignedKinds = []int{20000, 20001, 21000, 22242, 23194, 23195, 23196, 23197, 24133, 24242, 25050, 27235}

// nostrTopicKind: the ephemeral kind a topic is published under.
func nostrTopicKind(topic string) int {
	digest := sha256.Sum256([]byte(domain + "nostr-kind/" + topic))
	kind := 20000 + int(binary.BigEndian.Uint32(digest[:4])%10000)
	for slices.Contains(nostrAssignedKinds, kind) {
		kind = 20000 + (kind-20000+1)%10000
	}
	return kind
}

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
	first := &nostrSub{id: sub}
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
		lane: lane, wire: wire, limits: limits, stop: stop, done: make(chan struct{}),
		inbox: make(chan LaneMessage, 256), writeGate: make(chan struct{}, 1), subs: []*nostrSub{first},
		topics: make(map[string]bool), acks: make(map[string]chan error), signers: make(map[string]NostrSigner),
		pending: make(map[string]chan error),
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
	var kinds []int
	for _, topic := range topics {
		if kind := nostrTopicKind(topic); !slices.Contains(kinds, kind) {
			kinds = append(kinds, kind)
		}
	}
	slices.Sort(kinds)
	return []any{"REQ", sub, map[string]any{"kinds": kinds, "#p": topics, "since": time.Now().Unix()}}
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

var nostrContentLimit = base64.StdEncoding.EncodedLen(NostrPayloadLimit)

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

	mu      sync.Mutex
	topics  map[string]bool
	subs    []*nostrSub
	acks    map[string]chan error
	signers map[string]NostrSigner
	pending map[string]chan error // REQs waiting for EOSE, by subscription
}

type nostrSub struct {
	id     string
	topics []string // sorted
	open   bool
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

// nostrSlots: how many subscriptions a connection keeps (fewer when the relay
// advertises fewer). Each topic gets one of its own, as a NIP-46 client
// subscribes to its own key; past that, topics share them, up to
// nostrSlotTopics each, and the least important topics are left out.
func (conn *nostrConn) nostrSlots() int {
	slots := nostrMaxSubscriptions
	if limit := conn.limits.Subscriptions; limit != nil && *limit > 0 {
		slots = min(slots, *limit)
	}
	return slots
}

// Watch subscribes to topics, given most important first. Topics a relay
// cannot carry are left out; the connection never fails for their number.
func (conn *nostrConn) Watch(ctx context.Context, topics []string) error {
	if err := conn.failure(); err != nil {
		return err
	}
	var valid []string
	for _, topic := range topics {
		if nostrValidTopic(topic) && !slices.Contains(valid, topic) {
			valid = append(valid, topic)
		}
	}
	slots := conn.nostrSlots()
	valid = valid[:min(len(valid), slots*nostrSlotTopics)]
	ctx, cancel := context.WithTimeout(ctx, nostrTimeout)
	defer cancel()
	conn.mu.Lock()
	for len(conn.subs) < slots {
		id, err := conn.limits.subscribe()
		if err != nil {
			conn.mu.Unlock()
			return err
		}
		conn.subs = append(conn.subs, &nostrSub{id: id})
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
		frame []byte
		wait  chan error
		sub   *nostrSub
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
		if len(sub.topics) == 0 {
			if sub.open {
				if frame, err := nostrOutboundFrame(conn.limits, []any{"CLOSE", sub.id}); err == nil {
					changes = append(changes, change{frame: frame, sub: sub})
				}
				sub.open = false
			}
			continue
		}
		frame, err := nostrOutboundFrame(conn.limits, nostrRequest(sub.id, sub.topics))
		for err != nil && len(sub.topics) > 1 {
			// a relay with a small message limit carries fewer topics
			sub.topics = sub.topics[:len(sub.topics)-1]
			frame, err = nostrOutboundFrame(conn.limits, nostrRequest(sub.id, sub.topics))
		}
		if err != nil {
			conn.mu.Unlock()
			return err
		}
		wait := make(chan error, 1)
		conn.pending[sub.id] = wait
		changes = append(changes, change{frame, wait, sub})
	}
	conn.mu.Unlock()
	defer func() {
		conn.mu.Lock()
		for _, item := range changes {
			if item.wait != nil && conn.pending[item.sub.id] == item.wait {
				delete(conn.pending, item.sub.id)
			}
		}
		conn.mu.Unlock()
	}()
	for _, item := range changes {
		if err := conn.write(ctx, item.frame); err != nil {
			return err
		}
	}
	// a subscription the relay refuses (CLOSED) loses its topics; the others
	// stay. Only a connection none of whose subscriptions holds fails.
	var refused error
	held := false
	for _, item := range changes {
		if item.wait == nil {
			continue
		}
		select {
		case err := <-item.wait:
			conn.mu.Lock()
			if err != nil {
				refused = err
				conn.dropSubLocked(item.sub)
			} else {
				item.sub.open = true
				held = true
			}
			conn.mu.Unlock()
		case <-conn.done:
			return conn.failure()
		case <-ctx.Done():
			conn.finish(ctx.Err())
			return ctx.Err()
		}
	}
	if refused != nil && !held && !conn.anyOpen() {
		return refused
	}
	return nil
}

// dropSubLocked: the relay closed sub; its topics are no longer received
// (conn.mu held). A later Watch subscribes them again.
func (conn *nostrConn) dropSubLocked(sub *nostrSub) {
	sub.open = false
	for _, topic := range sub.topics {
		delete(conn.topics, topic)
	}
	sub.topics = nil
}

func (conn *nostrConn) anyOpen() bool {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	return slices.ContainsFunc(conn.subs, func(sub *nostrSub) bool { return sub.open })
}

// signer: this connection's throwaway key for topic.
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
	if len(conn.signers) >= 4*nostrMaxSubscriptions*nostrSlotTopics {
		clear(conn.signers)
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
	content := base64.StdEncoding.EncodeToString(data)
	if err := conn.limits.publish(1, len(content)); err != nil {
		return err
	}
	signer, err := conn.signer(topic)
	if err != nil {
		return err
	}
	key := signer.PublicKey()
	event := nostrEvent{
		PublicKey: hex.EncodeToString(key[:]), CreatedAt: time.Now().Unix(), Kind: nostrTopicKind(topic),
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
	return slices.ContainsFunc(conn.subs, func(item *nostrSub) bool { return item.id == sub })
}

func (conn *nostrConn) read(ctx context.Context) {
	for {
		frame, err := conn.wire.Read(ctx, nostrFrameLimit)
		if errors.Is(err, ErrNostrFrameLimit) || err == nil && len(frame) > nostrFrameLimit {
			continue // an oversized message (anyone may publish one) is dropped
		}
		if err != nil {
			conn.finish(err)
			return
		}
		var message []json.RawMessage
		if json.Unmarshal(frame, &message) != nil || len(message) < 2 {
			continue
		}
		switch nostrString(message[0]) {
		case "EOSE":
			if len(message) == 2 {
				conn.settle(nostrString(message[1]), nil)
			}
		case "EVENT":
			if len(message) == 3 && conn.ours(nostrString(message[1])) {
				conn.receiveEvent(message[2])
			}
		case "OK":
			if len(message) == 4 {
				conn.receiveAck(message)
			}
		case "CLOSED":
			if sub := nostrString(message[1]); len(message) == 3 && conn.ours(sub) {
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
						if item.id == sub {
							conn.dropSubLocked(item)
						}
					}
				}
				conn.mu.Unlock()
				conn.settle(sub, err)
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

// receiveEvent hands on the content of an event for a watched topic. The
// event's signature is not checked: a key says nothing about a sender here,
// the relay checks signatures, and the room authenticates each frame
// (AES-GCM, microseconds) and drops stale or replayed ones before anything
// else, so a forged event costs this device less than verifying it would.
func (conn *nostrConn) receiveEvent(raw json.RawMessage) {
	var event nostrEvent
	if json.Unmarshal(raw, &event) != nil || event.CreatedAt <= 0 || len(event.Content) > nostrContentLimit {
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
	if topic == "" || event.Kind != nostrTopicKind(topic) {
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
	if err != nil || len(data) > NostrPayloadLimit {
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
