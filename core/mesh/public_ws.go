package mesh

import (
	"bufio"
	"bytes"
	"compress/flate"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

// wsConn is the client side of a WebSocket to a relay or broker: frames read
// as streams (nothing an oversized message declares is buffered), messages
// written the way the client it presents writes them (see the dialers), and
// optionally permessage-deflate (RFC 7692) with context takeover.
//
// A message once begun must finish in time (wsMessageTime, plus time for its
// declared size): a relay trickling one cannot hold the connection. Oversized
// messages are read and dropped, within a budget per minute (wsDiscardBudget);
// past it, or past wsDiscardLimit for one message, the connection ends.
type wsConn struct {
	raw    net.Conn // deadlines
	reader *bufio.Reader
	writer io.Writer
	closer io.Closer

	writeMu sync.Mutex

	// permessage-deflate
	deflate        bool
	clientTakeover bool
	serverTakeover bool
	compressor     *flate.Writer
	trim           *wsTrimWriter
	window         []byte // the last 32 KiB the server's messages inflated to

	pongs chan string

	discardMu   sync.Mutex
	discardFrom time.Time
	discarded   int
	inboundFrom time.Time
	inbound     int64

	// coderFraming: a compressing connection ends every message with an empty
	// final frame, as coder/websocket (go-nostr's) does
	coderFraming bool
}

const (
	wsDiscardLimit            = 4 << 20  // one message; past it the connection ends
	wsInflateLimit            = 16 << 20 // one message's inflated size
	wsDiscardBudget           = 16 << 20 // dropped bytes per minute
	wsInboundBudget           = 32 << 20 // all bytes read per minute
	wsMessageTime             = 30 * time.Second
	wsMessageRate             = 1 << 20 // bytes per second a large message may take
	wsCompressAbove           = 128     // coder/websocket's threshold with context takeover
	wsCompressAboveNoTakeover = 512     // and without
	wsInflateWindow           = 32 << 10
	wsControlTimeout          = 5 * time.Second
)

var (
	errWSOversized     = errors.New("WebSocket message exceeds lane limit")
	errWSDiscardBudget = errors.New("WebSocket relay sent too many oversized messages")
	errWSSlowMessage   = errors.New("WebSocket message not completed in time")
	errWSPingTimeout   = errors.New("WebSocket ping not answered")
)

type wsFrame struct {
	final  bool
	rsv1   bool
	opcode byte
	length int64
}

// readHeader reads one frame header (server frames are not masked).
func (ws *wsConn) readHeader() (wsFrame, error) {
	var header [2]byte
	if _, err := io.ReadFull(ws.reader, header[:]); err != nil {
		return wsFrame{}, err
	}
	frame := wsFrame{final: header[0]&0x80 != 0, rsv1: header[0]&0x40 != 0, opcode: header[0] & 0xf, length: int64(header[1] & 0x7f)}
	if header[0]&0x30 != 0 || header[1]&0x80 != 0 || frame.rsv1 && !ws.deflate {
		return frame, errors.New("invalid WebSocket frame flags")
	}
	switch frame.length {
	case 126:
		var extended [2]byte
		if _, err := io.ReadFull(ws.reader, extended[:]); err != nil {
			return frame, err
		}
		frame.length = int64(binary.BigEndian.Uint16(extended[:]))
		if frame.length < 126 {
			return frame, errors.New("noncanonical WebSocket frame length")
		}
	case 127:
		var extended [8]byte
		if _, err := io.ReadFull(ws.reader, extended[:]); err != nil {
			return frame, err
		}
		size := binary.BigEndian.Uint64(extended[:])
		if size < 1<<16 || size > wsDiscardLimit {
			return frame, errWSOversized
		}
		frame.length = int64(size)
	}
	if frame.opcode >= 8 && (!frame.final || frame.length > 125 || frame.rsv1) {
		return frame, errors.New("invalid WebSocket control frame")
	}
	return frame, nil
}

// control handles a control frame; io.EOF on close.
func (ws *wsConn) control(frame wsFrame) error {
	var buffer [125]byte
	body := buffer[:frame.length]
	if _, err := io.ReadFull(ws.reader, body); err != nil {
		return err
	}
	switch frame.opcode {
	case 8:
		if len(body) == 1 {
			return errors.New("invalid WebSocket close frame")
		}
		_ = ws.writeControl(8, body)
		return io.EOF
	case 9:
		return ws.writeControl(10, body)
	case 10:
		select {
		case ws.pongs <- string(body):
		default:
		}
		return nil
	}
	return errors.New("invalid WebSocket control opcode")
}

// nextData returns the next data frame, handling control frames before it.
func (ws *wsConn) nextData() (wsFrame, error) {
	for {
		frame, err := ws.readHeader()
		if err != nil {
			return frame, err
		}
		if frame.opcode < 8 {
			return frame, nil
		}
		if err := ws.control(frame); err != nil {
			return frame, err
		}
	}
}

// discard notes dropped bytes against the budget.
func (ws *wsConn) discard(size int) error {
	ws.discardMu.Lock()
	defer ws.discardMu.Unlock()
	now := time.Now()
	if now.Sub(ws.discardFrom) > time.Minute {
		ws.discardFrom, ws.discarded = now, 0
	}
	ws.discarded += size
	if ws.discarded > wsDiscardBudget {
		return errWSDiscardBudget
	}
	return nil
}

// receive notes every message's bytes against the inbound budget: what a
// relay may make this device read in a minute, whatever it is (a stream of
// messages under the size limit costs as much as one over it).
func (ws *wsConn) receive(size int64) error {
	ws.discardMu.Lock()
	defer ws.discardMu.Unlock()
	now := time.Now()
	if now.Sub(ws.inboundFrom) > time.Minute {
		ws.inboundFrom, ws.inbound = now, 0
	}
	ws.inbound += size
	if ws.inbound > wsInboundBudget {
		return errWSDiscardBudget
	}
	return nil
}

// wsMessage reads one data message's payload (control frames between its
// frames are handled) under the message deadline.
type wsMessage struct {
	ws        *wsConn
	frame     wsFrame
	remaining int64
	total     int64
	started   time.Time
	done      bool
}

func (message *wsMessage) extend() error {
	deadline := message.started.Add(wsMessageTime + time.Duration(message.total)*time.Second/wsMessageRate)
	if message.ws.raw == nil {
		return nil
	}
	return message.ws.raw.SetReadDeadline(deadline)
}

func (message *wsMessage) Read(dst []byte) (int, error) {
	for message.remaining == 0 {
		if message.done || message.frame.final {
			message.done = true
			return 0, io.EOF
		}
		frame, err := message.ws.nextData()
		if err != nil {
			return 0, err
		}
		if frame.opcode != 0 || frame.rsv1 {
			return 0, errors.New("unexpected WebSocket data opcode")
		}
		message.frame = frame
		message.remaining = frame.length
		message.total += frame.length
		if message.total > wsDiscardLimit {
			return 0, errWSOversized
		}
		if err := message.extend(); err != nil {
			return 0, err
		}
	}
	if int64(len(dst)) > message.remaining {
		dst = dst[:message.remaining]
	}
	count, err := message.ws.reader.Read(dst)
	message.remaining -= int64(count)
	if errors.Is(err, io.EOF) {
		err = io.ErrUnexpectedEOF
	}
	return count, err
}

// readText reads the next text message of at most limit bytes (inflated).
// An oversized one is read, dropped and reported as errWSOversized with the
// connection usable; any other error ends the connection.
func (ws *wsConn) readText(limit int) ([]byte, error) {
	var frame wsFrame
	var started time.Time
	for {
		// waiting for a message has no deadline (pings find a dead relay);
		// a frame once begun has one
		if ws.raw != nil {
			_ = ws.raw.SetReadDeadline(time.Time{})
		}
		if _, err := ws.reader.Peek(1); err != nil {
			return nil, err
		}
		started = time.Now()
		if ws.raw != nil {
			_ = ws.raw.SetReadDeadline(started.Add(wsMessageTime))
		}
		var err error
		frame, err = ws.readHeader()
		if err != nil {
			if errors.Is(err, errWSOversized) {
				return nil, err // declared past wsDiscardLimit: the connection ends
			}
			return nil, wsTimeout(err)
		}
		if frame.opcode < 8 {
			break
		}
		if err := ws.control(frame); err != nil {
			return nil, wsTimeout(err)
		}
	}
	if frame.opcode != 1 {
		return nil, errors.New("unexpected WebSocket data opcode")
	}
	message := &wsMessage{ws: ws, frame: frame, remaining: frame.length, total: frame.length, started: started}
	if err := message.extend(); err != nil {
		return nil, err
	}
	var source io.Reader = message
	var inflater io.ReadCloser
	if frame.rsv1 {
		var dictionary []byte
		if ws.serverTakeover {
			dictionary = ws.window
		}
		inflater = flate.NewReaderDict(io.MultiReader(message, bytes.NewReader([]byte{0, 0, 0xff, 0xff})), dictionary)
		source = io.LimitReader(inflater, wsInflateLimit+1)
	}
	sink := &wsSink{limit: limit, keepWindow: frame.rsv1 && ws.serverTakeover, window: ws.window}
	copied, err := io.Copy(sink, source)
	if inflater != nil {
		inflater.Close()
		if errors.Is(err, io.ErrUnexpectedEOF) && message.done {
			// a sync-flushed message ends without a final block: its end is
			// the message's (as coder/websocket reads it)
			err = nil
		}
		if err == nil && !message.done {
			// the stream ended inside the message: drain it (a valid deflate
			// stream ends where the message does)
			_, err = io.Copy(io.Discard, message)
		}
		ws.window = sink.window
	}
	if err != nil {
		return nil, wsTimeout(err)
	}
	if copied > wsInflateLimit {
		return nil, errWSOversized
	}
	if ws.raw != nil {
		_ = ws.raw.SetReadDeadline(time.Time{})
	}
	if err := ws.receive(max(message.total, copied)); err != nil {
		return nil, err
	}
	if sink.dropped > 0 {
		if err := ws.discard(int(min(max(message.total, sink.dropped), 1<<30))); err != nil {
			return nil, err
		}
		return nil, errWSOversizedDropped
	}
	return sink.data, nil
}

// errWSOversizedDropped: an oversized message was read and dropped; the
// connection stays usable.
var errWSOversizedDropped = errors.New("WebSocket message over the lane limit dropped")

func wsTimeout(err error) error {
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		return errWSSlowMessage
	}
	return err
}

// wsSink keeps a message up to limit and, inflating with context takeover,
// the last 32 KiB of everything inflated.
type wsSink struct {
	limit      int
	data       []byte
	dropped    int64
	keepWindow bool
	window     []byte
}

func (sink *wsSink) Write(chunk []byte) (int, error) {
	if sink.dropped == 0 && len(sink.data)+len(chunk) <= sink.limit {
		sink.data = append(sink.data, chunk...)
	} else {
		sink.dropped += int64(len(sink.data) + len(chunk))
		sink.data = nil
	}
	if sink.keepWindow {
		sink.window = append(sink.window, chunk...)
		if len(sink.window) > wsInflateWindow {
			sink.window = append([]byte(nil), sink.window[len(sink.window)-wsInflateWindow:]...)
		}
	}
	return len(chunk), nil
}

// writeFrame writes one masked client frame (all of it before returning).
func wsAppendFrame(out []byte, final, rsv1 bool, opcode byte, payload []byte) []byte {
	first := opcode
	if final {
		first |= 0x80
	}
	if rsv1 {
		first |= 0x40
	}
	out = append(out, first)
	switch {
	case len(payload) < 126:
		out = append(out, 0x80|byte(len(payload)))
	case len(payload) <= 0xffff:
		out = binary.BigEndian.AppendUint16(append(out, 0xfe), uint16(len(payload)))
	default:
		out = binary.BigEndian.AppendUint64(append(out, 0xff), uint64(len(payload)))
	}
	var mask [4]byte
	rand.Read(mask[:])
	out = append(out, mask[:]...)
	for index, value := range payload {
		out = append(out, value^mask[index%4])
	}
	return out
}

func (ws *wsConn) writeControl(opcode byte, payload []byte) error {
	ws.writeMu.Lock()
	defer ws.writeMu.Unlock()
	if ws.raw != nil {
		_ = ws.raw.SetWriteDeadline(time.Now().Add(wsControlTimeout))
		defer ws.raw.SetWriteDeadline(time.Time{})
	}
	return mqttWriteFull(ws.writer, wsAppendFrame(nil, true, false, opcode, payload))
}

// writeMessage writes one data message. Without compression it is one frame;
// with it, as coder/websocket writes: the payload (deflated from
// wsCompressAbove bytes, in the frames the compressor's writes make) in
// non-final frames, then an empty final frame.
func (ws *wsConn) writeMessage(ctx context.Context, opcode byte, payload []byte) error {
	ws.writeMu.Lock()
	defer ws.writeMu.Unlock()
	var out []byte
	switch {
	case !ws.coderFraming:
		// gorilla/websocket's writer: frames of its 4096-byte buffer
		for first := true; first || len(payload) > 0; first = false {
			chunk := payload[:min(len(payload), 4096)]
			payload = payload[len(chunk):]
			frameOpcode := opcode
			if !first {
				frameOpcode = 0
			}
			out = wsAppendFrame(out, len(payload) == 0, false, frameOpcode, chunk)
		}
	case !ws.deflate:
		// coder/websocket without compression: one frame
		out = wsAppendFrame(nil, true, false, opcode, payload)
	case len(payload) < wsCompressAbove || !ws.clientTakeover && len(payload) < wsCompressAboveNoTakeover:
		out = wsAppendFrame(nil, false, false, opcode, payload)
		out = wsAppendFrame(out, true, false, 0, nil)
	default:
		frames := &wsFrameWriter{opcode: opcode, rsv1: true}
		if ws.compressor == nil || !ws.clientTakeover {
			ws.trim = &wsTrimWriter{}
			ws.trim.next = frames
			ws.compressor, _ = flate.NewWriter(ws.trim, flate.BestSpeed)
		} else {
			ws.trim.next = frames
			ws.trim.tail = ws.trim.tail[:0]
		}
		if _, err := ws.compressor.Write(payload); err != nil {
			return err
		}
		if err := ws.compressor.Flush(); err != nil {
			return err
		}
		out = wsAppendFrame(frames.out, true, false, 0, nil)
	}
	if ws.raw != nil {
		deadline, ok := ctx.Deadline()
		if !ok {
			deadline = time.Now().Add(nostrTimeout)
		}
		_ = ws.raw.SetWriteDeadline(deadline)
		defer ws.raw.SetWriteDeadline(time.Time{})
	}
	stop := context.AfterFunc(ctx, func() {
		if ws.raw != nil {
			_ = ws.raw.SetWriteDeadline(time.Now())
		}
	})
	defer stop()
	return mqttWriteFull(ws.writer, out)
}

// wsFrameWriter turns each write of the compressor into a frame.
type wsFrameWriter struct {
	out    []byte
	opcode byte
	rsv1   bool
}

func (writer *wsFrameWriter) Write(chunk []byte) (int, error) {
	writer.out = wsAppendFrame(writer.out, false, writer.rsv1, writer.opcode, chunk)
	writer.opcode, writer.rsv1 = 0, false
	return len(chunk), nil
}

// wsTrimWriter holds back the last four bytes written (the 00 00 ff ff a
// sync flush ends with, which permessage-deflate leaves out).
type wsTrimWriter struct {
	next io.Writer
	tail []byte
}

func (writer *wsTrimWriter) Write(chunk []byte) (int, error) {
	extra := len(writer.tail) + len(chunk) - 4
	if extra <= 0 {
		writer.tail = append(writer.tail, chunk...)
		return len(chunk), nil
	}
	if fromTail := min(extra, len(writer.tail)); fromTail > 0 {
		if _, err := writer.next.Write(writer.tail[:fromTail]); err != nil {
			return 0, err
		}
		writer.tail = writer.tail[:copy(writer.tail, writer.tail[fromTail:])]
		extra -= fromTail
	}
	if extra > 0 {
		if _, err := writer.next.Write(chunk[:extra]); err != nil {
			return 0, err
		}
		chunk = chunk[extra:]
	}
	writer.tail = append(writer.tail, chunk...)
	return len(chunk) + extra, nil
}

// ping sends a ping carrying payload and waits for its pong.
func (ws *wsConn) ping(ctx context.Context, payload string) error {
	if err := ws.writeControl(9, []byte(payload)); err != nil {
		return err
	}
	for {
		select {
		case got := <-ws.pongs:
			if got == payload {
				return nil
			}
		case <-ctx.Done():
			return errWSPingTimeout
		}
	}
}

// close closes the connection.
func (ws *wsConn) close() error {
	// no close frame: go-nostr's connection just ends (TCP FIN), as
	// gorilla's Close does
	return ws.closer.Close()
}

// wsExtension parses the server's permessage-deflate answer as
// coder/websocket does: only its no-context-takeover parameters and
// server_max_window_bits (inflating with the full window is fine).
func (ws *wsConn) wsExtension(values []string) error {
	var extensions []string
	for _, value := range values {
		for item := range strings.SplitSeq(value, ",") {
			if item = strings.TrimSpace(item); item != "" {
				extensions = append(extensions, item)
			}
		}
	}
	if len(extensions) == 0 {
		return nil
	}
	if len(extensions) > 1 {
		return errors.New("unsupported WebSocket extensions")
	}
	parts := strings.Split(extensions[0], ";")
	if strings.TrimSpace(parts[0]) != "permessage-deflate" {
		return errors.New("unsupported WebSocket extension")
	}
	ws.deflate, ws.clientTakeover, ws.serverTakeover = true, true, true
	for _, part := range parts[1:] {
		switch part = strings.TrimSpace(part); {
		case part == "client_no_context_takeover":
			ws.clientTakeover = false
		case part == "server_no_context_takeover":
			ws.serverTakeover = false
		case strings.HasPrefix(part, "server_max_window_bits="):
		default:
			return errors.New("unsupported permessage-deflate parameter")
		}
	}
	return nil
}

// wsStream reads the payload of binary messages as one byte stream (MQTT
// over WebSocket): frames are passed through as they arrive, never buffered.
type wsStream struct {
	ws        *wsConn
	remaining int64
	started   bool // inside a fragmented message
}

func (stream *wsStream) Read(dst []byte) (int, error) {
	if len(dst) == 0 {
		return 0, nil
	}
	for stream.remaining == 0 {
		frame, err := stream.ws.nextData()
		if err != nil {
			return 0, err
		}
		if (!stream.started && frame.opcode != 2) || (stream.started && frame.opcode != 0) {
			return 0, errors.New("unexpected WebSocket data opcode")
		}
		stream.started = !frame.final
		stream.remaining = frame.length
	}
	if int64(len(dst)) > stream.remaining {
		dst = dst[:stream.remaining]
	}
	count, err := stream.ws.reader.Read(dst)
	stream.remaining -= int64(count)
	if errors.Is(err, io.EOF) {
		err = io.ErrUnexpectedEOF
	}
	return count, err
}
