package mesh

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	mqttIOTimeout   = 5 * time.Second
	mqttKeepAlive   = 60 * time.Second
	mqttMaxTopic    = 512
	mqttMaxPayload  = 4096
	mqttMaxBody     = mqttMaxTopic + mqttMaxPayload + 2
	mqttMaxSessions = 64
	mqttQueueSize   = 8
)

// MQTTLaneOptions overrides the system trust roots when using a private broker.
type MQTTLaneOptions struct {
	RootCAs *x509.CertPool
}

// MQTTLane shares one broker connection across all sessions opened on it.
// After a connection failure, callers reopen their sessions; messages are not replayed.
type MQTTLane struct {
	endpoint *url.URL
	address  string
	tls      *tls.Config
	gate     chan struct{}
	conn     *mqttConnection
	backoff  time.Duration
	retryAt  time.Time
}

var _ Lane = (*MQTTLane)(nil)
var _ LaneSession = (*mqttSession)(nil)

// NewMQTTLane accepts a TLS broker address (default port 8883) or a WSS URL.
func NewMQTTLane(endpoint string, options ...MQTTLaneOptions) (*MQTTLane, error) {
	if !strings.Contains(endpoint, "://") {
		endpoint = "mqtts://" + endpoint
	}
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Hostname() == "" || parsed.User != nil || parsed.Opaque != "" ||
		parsed.RawQuery != "" || parsed.ForceQuery || strings.Contains(endpoint, "#") || len(options) > 1 {
		return nil, errors.New("invalid MQTT broker endpoint or options")
	}
	port := parsed.Port()
	switch parsed.Scheme {
	case "mqtts", "tls":
		if parsed.Path != "" {
			return nil, errors.New("MQTT TLS endpoint cannot have a path")
		}
		if port == "" {
			port = "8883"
		}
	case "wss":
		if port == "" {
			port = "443"
		}
	default:
		return nil, errors.New("MQTT requires TLS or WSS")
	}
	if number, err := strconv.ParseUint(port, 10, 16); err != nil || number == 0 || strings.HasSuffix(parsed.Host, ":") {
		return nil, errors.New("invalid MQTT broker port")
	}
	config := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: parsed.Hostname()}
	if len(options) == 1 && options[0].RootCAs != nil {
		config.RootCAs = options[0].RootCAs.Clone()
	}
	return &MQTTLane{endpoint: parsed, address: net.JoinHostPort(parsed.Hostname(), port),
		tls: config, gate: make(chan struct{}, 1)}, nil
}

// mqttTopicWords and mqttTopicLeaves make a room's topic (64 hex digits) an
// ordinary looking MQTT topic path: place/id/leaf, as home automation and
// telemetry publish. The payloads stay binary: on a broker the traffic is
// recognisable as encrypted, not as anything in particular.
var (
	mqttTopicWords = []string{"home", "office", "garden", "kitchen", "garage", "lab", "shop", "studio",
		"room", "hall", "porch", "attic", "cellar", "yard", "barn", "shed", "dev", "node", "devices", "sensors",
		"site", "unit", "tele", "station", "farm", "boat", "car", "flat", "house", "cabin", "plant", "rack"}
	mqttTopicLeaves = []string{"status", "state", "data", "events", "telemetry", "sensor", "config", "update",
		"report", "info", "notify", "log", "metrics", "reading", "value", "feed"}
)

// mqttWireTopic: the broker topic of a lane topic.
func mqttWireTopic(name string) string {
	raw, err := hex.DecodeString(name)
	if err != nil || len(raw) != 32 {
		return name
	}
	id := strconv.FormatUint(binary.BigEndian.Uint64(raw[8:16])>>16, 36)
	return mqttTopicWords[int(raw[0])%len(mqttTopicWords)] + "/" + id + "/" + mqttTopicLeaves[int(raw[1])%len(mqttTopicLeaves)]
}

func (lane *MQTTLane) Open(ctx context.Context, topic LaneTopic) (LaneSession, error) {
	topic.Name = mqttWireTopic(topic.Name)
	if !validMQTTTopic(topic.Name) {
		return nil, errors.New("invalid MQTT topic")
	}
	ctx, cancel := context.WithTimeout(ctx, 3*mqttIOTimeout)
	defer cancel()
	if err := mqttAcquire(ctx, lane.gate); err != nil {
		return nil, err
	}
	defer func() { <-lane.gate }()
	if lane.conn != nil && lane.conn.isDone() {
		if time.Since(lane.conn.started) >= mqttKeepAlive {
			lane.backoff = 0
		}
		lane.conn = nil
		lane.recordFailure()
	}
	if lane.conn == nil {
		if err := mqttWait(ctx, time.Until(lane.retryAt)); err != nil {
			return nil, err
		}
		conn, err := lane.connect(ctx)
		if err != nil {
			lane.recordFailure()
			return nil, err
		}
		lane.conn = conn
	}
	conn := lane.conn
	session := &mqttSession{lane: lane, conn: conn, topic: topic.Name,
		queue: make(chan []byte, mqttQueueSize), done: make(chan struct{})}
	conn.mu.Lock()
	if conn.count == mqttMaxSessions {
		conn.mu.Unlock()
		return nil, errors.New("MQTT session limit reached")
	}
	first := len(conn.topics[topic.Name]) == 0
	conn.topics[topic.Name] = append(conn.topics[topic.Name], session)
	conn.count++
	conn.mu.Unlock()
	if first {
		if err := conn.subscription(ctx, topic.Name, true); err != nil {
			if !errors.Is(err, errMQTTSubscribeRejected) {
				conn.stop()
			} else {
				conn.mu.Lock()
				delete(conn.topics, topic.Name)
				conn.count--
				idle := conn.count == 0
				conn.mu.Unlock()
				if idle {
					conn.stop()
				}
			}
			return nil, err
		}
	}
	if conn.isDone() {
		return nil, io.ErrClosedPipe
	}
	return session, nil
}

func (lane *MQTTLane) recordFailure() {
	lane.backoff = min(max(250*time.Millisecond, 2*lane.backoff), 8*time.Second)
	lane.retryAt = time.Now().Add(lane.backoff + rand.N(lane.backoff/2))
}

func mqttAcquire(ctx context.Context, gate chan struct{}) error {
	select {
	case gate <- struct{}{}:
		if err := ctx.Err(); err != nil {
			<-gate
			return err
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func mqttWait(ctx context.Context, delay time.Duration) error {
	if delay <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return ctx.Err()
	case <-ctx.Done():
		return ctx.Err()
	}
}

func validMQTTTopic(topic string) bool {
	return len(topic) > 0 && len(topic) <= mqttMaxTopic && utf8.ValidString(topic) &&
		!strings.ContainsAny(topic, "\x00+#\ufeff") && !strings.HasPrefix(topic, "$share/")
}

type mqttSession struct {
	lane  *MQTTLane
	conn  *mqttConnection
	topic string
	queue chan []byte
	done  chan struct{}
	once  sync.Once
	err   error
}

func (session *mqttSession) Send(ctx context.Context, payload []byte) error {
	if len(payload) > mqttMaxPayload {
		return errors.New("MQTT payload exceeds lane limit")
	}
	if err := mqttWait(ctx, rand.N(25*time.Millisecond)); err != nil {
		return err
	}
	select {
	case <-session.done:
		return io.ErrClosedPipe
	default:
	}
	body := append(mqttString(nil, session.topic), payload...)
	return session.conn.write(ctx, mqttPacket(0x30, body))
}

func (session *mqttSession) Recv(ctx context.Context) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case <-session.done:
		return nil, io.ErrClosedPipe
	case <-session.conn.done:
		return nil, io.ErrClosedPipe
	default:
	}
	select {
	case <-session.done:
		return nil, io.ErrClosedPipe
	case <-session.conn.done:
		return nil, io.ErrClosedPipe
	case <-ctx.Done():
		return nil, ctx.Err()
	case payload := <-session.queue:
		return payload, nil
	}
}

func (session *mqttSession) Close() error {
	session.once.Do(func() {
		close(session.done)
		if session.conn.isDone() {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), mqttIOTimeout)
		defer cancel()
		lane, conn := session.lane, session.conn
		if err := mqttAcquire(ctx, lane.gate); err != nil {
			conn.stop()
			session.err = err
			return
		}
		defer func() { <-lane.gate }()
		if lane.conn != conn || conn.isDone() {
			return
		}
		conn.mu.Lock()
		subscriptions := conn.topics[session.topic]
		for index, candidate := range subscriptions {
			if candidate == session {
				subscriptions[index] = subscriptions[len(subscriptions)-1]
				subscriptions[len(subscriptions)-1] = nil
				subscriptions = subscriptions[:len(subscriptions)-1]
				break
			}
		}
		conn.count--
		last := conn.count == 0
		if len(subscriptions) == 0 {
			delete(conn.topics, session.topic)
		} else {
			conn.topics[session.topic] = subscriptions
		}
		conn.mu.Unlock()
		if last {
			session.err = conn.write(ctx, mqttPacket(0xe0, nil))
			conn.stop()
			lane.conn = nil
			lane.backoff, lane.retryAt = 0, time.Time{}
		} else if len(subscriptions) == 0 {
			session.err = conn.subscription(ctx, session.topic, false)
			if session.err != nil {
				conn.stop()
			}
		}
	})
	return session.err
}

func mqttString(dst []byte, value string) []byte {
	return append(binary.BigEndian.AppendUint16(dst, uint16(len(value))), value...)
}
