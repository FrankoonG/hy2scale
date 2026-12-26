package mesh

import (
	"bufio"
	"cmp"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

type mqttConnection struct {
	raw       net.Conn
	reader    *bufio.Reader
	writeWire func([]byte) error
	writeGate chan struct{}
	done      chan struct{}
	started   time.Time
	stopOnce  sync.Once
	pong      chan struct{}

	sentAt, receivedAt atomic.Int64 // unix nanoseconds

	mu     sync.Mutex
	topics map[string][]*mqttSession
	count  int
	nextID uint16
	ack    *mqttAck
}

type mqttAck struct {
	header byte
	id     uint16
	result chan error
}

func (lane *MQTTLane) connect(ctx context.Context) (*mqttConnection, error) {
	ctx, cancel := context.WithTimeout(ctx, mqttIOTimeout)
	defer cancel()
	host, port, err := net.SplitHostPort(lane.address)
	if err != nil {
		return nil, err
	}
	raw, err := dialPublicTCP(ctx, host, port)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	ok := false
	defer func() {
		stop()
		if !ok {
			_ = raw.Close()
		}
	}()
	deadline, _ := ctx.Deadline()
	if err := raw.SetDeadline(deadline); err != nil {
		return nil, err
	}
	secure := tls.Client(raw, lane.tls)
	if err := secure.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	conn := &mqttConnection{raw: raw, reader: bufio.NewReader(secure),
		writeWire: func(packet []byte) error { return mqttWriteFull(secure, packet) },
		writeGate: make(chan struct{}, 1), done: make(chan struct{}), pong: make(chan struct{}, 1),
		topics: make(map[string][]*mqttSession), started: time.Now()}
	if lane.endpoint.Scheme == "wss" {
		wire, err := openMQTTWebSocket(raw, secure, lane.endpoint)
		if err != nil {
			return nil, err
		}
		conn.reader = bufio.NewReader(&wsStream{ws: wire})
		conn.writeWire = func(packet []byte) error { return wire.writeMessage(context.Background(), 2, packet) }
	}
	// the CONNECT eclipse/paho.mqtt.golang sends by default: MQTT 3.1.1,
	// clean session, keepalive 30 s, an empty client id (the broker assigns
	// one), no will, no credentials
	body := mqttString(nil, "MQTT")
	body = append(body, 4, 2)
	body = binary.BigEndian.AppendUint16(body, uint16(mqttKeepAlive/time.Second))
	body = mqttString(body, "")
	if err := conn.writeWire(mqttPacket(0x10, body)); err != nil {
		return nil, err
	}
	header, reply, err := readMQTTPacket(conn.reader)
	if err != nil {
		return nil, err
	}
	if header != 0x20 || len(reply) != 2 || reply[0] != 0 || reply[1] > 5 {
		return nil, errors.New("invalid MQTT CONNACK")
	}
	if reply[1] != 0 {
		return nil, fmt.Errorf("MQTT connection rejected (code %d)", reply[1])
	}
	if !stop() || ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err := raw.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	conn.sentAt.Store(time.Now().UnixNano())
	conn.receivedAt.Store(time.Now().UnixNano())
	ok = true
	go conn.readLoop()
	go conn.keepAlive()
	return conn, nil
}

func (conn *mqttConnection) stop() {
	conn.stopOnce.Do(func() {
		_ = conn.raw.Close()
		close(conn.done)
	})
}

func (conn *mqttConnection) isDone() bool {
	select {
	case <-conn.done:
		return true
	default:
		return false
	}
}

func (conn *mqttConnection) write(ctx context.Context, packet []byte) error {
	return conn.writeBounded(ctx, func() error { return conn.writeWire(packet) })
}

// writeBounded: a packet begun is finished, also when ctx ends first (its
// sender then waits no longer): the other rooms' packets follow it on this
// connection.
func (conn *mqttConnection) writeBounded(ctx context.Context, write func() error) error {
	ctx, cancel := context.WithTimeout(ctx, mqttIOTimeout)
	defer cancel()
	if err := mqttAcquire(ctx, conn.writeGate); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil || conn.isDone() {
		<-conn.writeGate
		return cmp.Or(err, io.ErrClosedPipe)
	}
	written := make(chan error, 1)
	go func() {
		err := conn.raw.SetWriteDeadline(time.Now().Add(mqttIOTimeout))
		if err == nil {
			err = write()
		}
		if err == nil {
			conn.sentAt.Store(time.Now().UnixNano())
		} else {
			conn.stop()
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

func (conn *mqttConnection) subscription(ctx context.Context, topic string, subscribe bool) error {
	ctx, cancel := context.WithTimeout(ctx, mqttIOTimeout)
	defer cancel()
	request, reply := byte(0xa2), byte(0xb0)
	if subscribe {
		request, reply = 0x82, 0x90
	}
	conn.mu.Lock()
	conn.nextID++
	if conn.nextID == 0 {
		conn.nextID++
	}
	ack := &mqttAck{header: reply, id: conn.nextID, result: make(chan error, 1)}
	conn.ack = ack
	conn.mu.Unlock()
	body := mqttString(binary.BigEndian.AppendUint16(nil, ack.id), topic)
	if subscribe {
		body = append(body, 0)
	}
	if err := conn.write(ctx, mqttPacket(request, body)); err != nil {
		return err
	}
	select {
	case err := <-ack.result:
		return err
	case <-conn.done:
		return io.ErrClosedPipe
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (conn *mqttConnection) readLoop() {
	defer conn.stop()
	for {
		// pings answer within keepalive + check interval + ping timeout
		if err := conn.raw.SetReadDeadline(time.Now().Add(mqttKeepAlive + 5*time.Second + mqttPingTimeout)); err != nil {
			return
		}
		header, body, err := readMQTTPacket(conn.reader)
		conn.receivedAt.Store(time.Now().UnixNano())
		if errors.Is(err, errMQTTOversized) && header&0xf0 == 0x30 {
			continue
		}
		if err != nil {
			return
		}
		switch {
		case header&0xf0 == 0x30 && header&0x06 == 0: // PUBLISH, QoS 0 (what we subscribe with)
			conn.receivePublish(header, body)
			continue
		}
		switch header {
		case 0x90, 0xb0:
			if !conn.receiveAck(header, body) {
				return
			}
		case 0xd0:
			if len(body) != 0 {
				return
			}
			select {
			case conn.pong <- struct{}{}:
			default:
			}
		default:
			return
		}
	}
}

// receivePublish hands a message on to the sessions of its topic. Retained
// messages (anyone may leave one on a topic) and oversized or malformed ones
// are ignored; none of them ends the connection.
func (conn *mqttConnection) receivePublish(header byte, body []byte) bool {
	if header&0x01 != 0 || len(body) < 2 {
		return true
	}
	length := int(binary.BigEndian.Uint16(body))
	if length > len(body)-2 || len(body)-2-length > mqttMaxPayload {
		return true
	}
	topic := string(body[2 : 2+length])
	if !validMQTTTopic(topic) {
		return true
	}
	payload := body[2+length:]
	conn.mu.Lock()
	defer conn.mu.Unlock()
	for _, session := range conn.topics[topic] {
		if len(session.queue) < cap(session.queue) {
			session.queue <- append([]byte(nil), payload...)
		}
	}
	return true
}

func (conn *mqttConnection) receiveAck(header byte, body []byte) bool {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	ack := conn.ack
	if ack == nil || ack.header != header || len(body) < 2 || binary.BigEndian.Uint16(body) != ack.id {
		return false
	}
	var err error
	if header == 0x90 {
		if len(body) != 3 || (body[2] != 0 && body[2] != 0x80) {
			return false
		}
		if body[2] == 0x80 {
			err = errMQTTSubscribeRejected
		}
	} else if len(body) != 2 {
		return false
	}
	conn.ack = nil
	ack.result <- err
	return true
}

var (
	errMQTTSubscribeRejected = errors.New("MQTT subscription rejected")
	errMQTTOversized         = errors.New("MQTT message exceeds lane limit")
)

// mqttDiscardLimit: an oversized message up to this size is skipped; a
// larger one ends the connection.
const mqttDiscardLimit = 4 << 20

// keepAlive pings as eclipse/paho.mqtt.golang does: checked every 5 s, a
// PINGREQ once nothing was sent or received for the keepalive, the
// connection lost when no PINGRESP comes within 10 s.
func (conn *mqttConnection) keepAlive() {
	defer conn.stop()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	var pingSent time.Time
	for {
		select {
		case <-conn.done:
			return
		case <-ticker.C:
		}
		select {
		case <-conn.pong:
			pingSent = time.Time{}
		default:
		}
		now := time.Now()
		if !pingSent.IsZero() {
			if now.Sub(pingSent) >= mqttPingTimeout {
				return
			}
			continue
		}
		if now.Sub(conn.lastSent()) >= mqttKeepAlive || now.Sub(conn.lastReceived()) >= mqttKeepAlive {
			ctx, cancel := context.WithTimeout(context.Background(), mqttIOTimeout)
			err := conn.write(ctx, mqttPacket(0xc0, nil))
			cancel()
			if err != nil {
				return
			}
			pingSent = now
		}
	}
}

const mqttPingTimeout = 10 * time.Second

func (conn *mqttConnection) lastSent() time.Time {
	return time.Unix(0, conn.sentAt.Load())
}

func (conn *mqttConnection) lastReceived() time.Time {
	return time.Unix(0, conn.receivedAt.Load())
}

func mqttPacket(header byte, body []byte) []byte {
	packet := make([]byte, 1, 5+len(body))
	packet[0] = header
	for remaining := len(body); ; remaining /= 128 {
		digit := byte(remaining % 128)
		if remaining < 128 {
			return append(append(packet, digit), body...)
		}
		packet = append(packet, digit|0x80)
	}
}

func readMQTTPacket(reader *bufio.Reader) (byte, []byte, error) {
	header, err := reader.ReadByte()
	if err != nil {
		return 0, nil, err
	}
	var length int
	for shift := uint(0); shift < 28; shift += 7 {
		digit, err := reader.ReadByte()
		if err != nil {
			return 0, nil, err
		}
		length += int(digit&0x7f) << shift
		if length > mqttDiscardLimit {
			return 0, nil, errors.New("MQTT packet exceeds lane limit")
		}
		if digit&0x80 == 0 {
			if shift != 0 && digit == 0 {
				break
			}
			if length > mqttMaxBody {
				// anyone may publish an oversized message: skip it
				if _, err := io.CopyN(io.Discard, reader, int64(length)); err != nil {
					return 0, nil, err
				}
				return header, nil, errMQTTOversized
			}
			body := make([]byte, length)
			_, err := io.ReadFull(reader, body)
			return header, body, err
		}
	}
	return 0, nil, errors.New("invalid MQTT remaining length")
}

func mqttWriteFull(writer io.Writer, data []byte) error {
	length, err := writer.Write(data)
	if err == nil && length != len(data) {
		return io.ErrShortWrite
	}
	return err
}
