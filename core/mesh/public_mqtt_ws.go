package mesh

import (
	"bufio"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// mqttWSLimit: MQTT over WebSocket is a byte stream, so no message is dropped
// at this layer; oversized MQTT packets are skipped by the MQTT reader.
const mqttWSLimit = wsDiscardLimit

type publicWebSocket struct {
	reader  *bufio.Reader
	writer  io.Writer
	limit   int
	control func(byte, []byte) error
}

type wsUpgradeReader struct{ io.Reader }

func openPublicWebSocket(stream io.ReadWriter, endpoint *url.URL, subprotocol string, limit int) (*publicWebSocket, error) {
	var entropy [16]byte
	rand.Read(entropy[:])
	key := base64.StdEncoding.EncodeToString(entropy[:])
	// the upgrade a Go WebSocket client (gorilla/websocket's default dialer)
	// sends: Go's User-Agent, no Origin, no extensions; nothing claims a
	// browser the Go TLS handshake would contradict
	request := &http.Request{Method: "GET", URL: endpoint, Host: endpoint.Host, Header: http.Header{}}
	request.Header.Set("Connection", "Upgrade")
	request.Header.Set("Upgrade", "websocket")
	request.Header.Set("Sec-WebSocket-Version", "13")
	request.Header.Set("Sec-WebSocket-Key", key)
	if subprotocol != "" {
		request.Header.Set("Sec-WebSocket-Protocol", subprotocol)
	}
	if err := request.Write(stream); err != nil {
		return nil, err
	}
	source := &wsUpgradeReader{Reader: io.LimitReader(stream, 16<<10)}
	reader := bufio.NewReader(source)
	response, err := http.ReadResponse(reader, request)
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusSwitchingProtocols {
		return nil, fmt.Errorf("WebSocket upgrade rejected (HTTP %d)", response.StatusCode)
	}
	accept := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	if response.ProtoMajor != 1 || response.ProtoMinor != 1 ||
		!wsHasToken(response.Header.Values("Connection"), "upgrade") ||
		!wsHasToken(response.Header.Values("Upgrade"), "websocket") ||
		!wsExactHeader(response.Header.Values("Sec-WebSocket-Accept"), base64.StdEncoding.EncodeToString(accept[:])) ||
		!wsExactHeader(response.Header.Values("Sec-WebSocket-Protocol"), subprotocol) ||
		len(response.Header.Values("Sec-WebSocket-Extensions")) != 0 {
		return nil, errors.New("invalid WebSocket upgrade response")
	}
	source.Reader = stream
	return &publicWebSocket{reader: reader, writer: stream, limit: limit}, nil
}

func wsHasToken(values []string, token string) bool {
	for _, value := range values {
		for item := range strings.SplitSeq(value, ",") {
			if strings.EqualFold(strings.TrimSpace(item), token) {
				return true
			}
		}
	}
	return false
}

func wsExactHeader(values []string, value string) bool {
	if value == "" {
		return len(values) == 0
	}
	return len(values) == 1 && values[0] == value
}

func (wire *publicWebSocket) write(opcode byte, payload []byte) error {
	if len(payload) > wire.limit || len(payload) > 65535 || (opcode >= 8 && len(payload) > 125) {
		return errors.New("WebSocket frame exceeds lane limit")
	}
	frame := make([]byte, 1, 8+len(payload))
	frame[0] = 0x80 | opcode
	if len(payload) < 126 {
		frame = append(frame, 0x80|byte(len(payload)))
	} else {
		frame = binary.BigEndian.AppendUint16(append(frame, 0xfe), uint16(len(payload)))
	}
	var mask [4]byte
	rand.Read(mask[:])
	frame = append(frame, mask[:]...)
	for index, value := range payload {
		frame = append(frame, value^mask[index%4])
	}
	return mqttWriteFull(wire.writer, frame)
}

// errWSOversized: a message over the lane limit was read and dropped; the
// WebSocket stays usable. A message past wsDiscardLimit ends it.
var errWSOversized = errors.New("WebSocket message exceeds lane limit")

const wsDiscardLimit = 4 << 20

func (wire *publicWebSocket) readMessage(expected byte) ([]byte, error) {
	var message []byte
	fragmented := false
	dropped := 0 // bytes of an oversized message skipped so far
	for {
		var header [2]byte
		if _, err := io.ReadFull(wire.reader, header[:]); err != nil {
			return nil, err
		}
		final, opcode, length := header[0]&0x80 != 0, header[0]&0xf, int(header[1]&0x7f)
		if header[0]&0x70 != 0 || header[1]&0x80 != 0 {
			return nil, errors.New("invalid WebSocket frame flags")
		}
		if opcode >= 8 {
			if !final || length > 125 {
				return nil, errors.New("invalid WebSocket control frame")
			}
			var control [125]byte
			body := control[:length]
			if _, err := io.ReadFull(wire.reader, body); err != nil {
				return nil, err
			}
			switch opcode {
			case 8:
				if length == 1 {
					return nil, errors.New("invalid WebSocket close frame")
				}
				if wire.control != nil {
					_ = wire.control(8, body)
				}
				return nil, io.EOF
			case 9:
				if wire.control == nil {
					return nil, errors.New("WebSocket control writer not available")
				}
				if err := wire.control(10, body); err != nil {
					return nil, err
				}
			case 10:
			default:
				return nil, errors.New("invalid WebSocket control opcode")
			}
			continue
		}
		if (!fragmented && opcode != expected) || (fragmented && opcode != 0) {
			return nil, errors.New("unexpected WebSocket data opcode")
		}
		if length == 127 {
			var extended [8]byte
			if _, err := io.ReadFull(wire.reader, extended[:]); err != nil {
				return nil, err
			}
			size := binary.BigEndian.Uint64(extended[:])
			if size < 1<<16 || size > wsDiscardLimit {
				return nil, errors.New("WebSocket frame exceeds lane limit")
			}
			length = int(size)
		}
		if length == 126 {
			var extended [2]byte
			if _, err := io.ReadFull(wire.reader, extended[:]); err != nil {
				return nil, err
			}
			length = int(binary.BigEndian.Uint16(extended[:]))
			if length < 126 {
				return nil, errors.New("noncanonical WebSocket frame length")
			}
		}
		if dropped > 0 || length > wire.limit-len(message) {
			// anyone may publish an oversized message: skip it, keep the
			// connection (up to wsDiscardLimit)
			dropped += len(message) + length
			message = nil
			if dropped > wsDiscardLimit {
				return nil, errors.New("WebSocket message exceeds lane limit")
			}
			if _, err := io.CopyN(io.Discard, wire.reader, int64(length)); err != nil {
				return nil, err
			}
			if final {
				return nil, errWSOversized
			}
			fragmented = true
			continue
		}
		start := len(message)
		message = append(message, make([]byte, length)...)
		if _, err := io.ReadFull(wire.reader, message[start:]); err != nil {
			return nil, err
		}
		if final {
			return message, nil
		}
		fragmented = true
	}
}

type mqttWebSocketReader struct {
	wire     *publicWebSocket
	buffered []byte
}

func (stream *mqttWebSocketReader) Read(dst []byte) (int, error) {
	if len(dst) == 0 {
		return 0, nil
	}
	for len(stream.buffered) == 0 {
		message, err := stream.wire.readMessage(2)
		if err != nil {
			return 0, err
		}
		stream.buffered = message
	}
	length := copy(dst, stream.buffered)
	stream.buffered = stream.buffered[length:]
	return length, nil
}
