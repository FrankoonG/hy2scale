package mesh

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

type nostrWebSocket struct {
	conn net.Conn
	wire *publicWebSocket
	gate chan struct{}
}

func dialNostrWebSocket(ctx context.Context, endpoint string) (NostrWire, error) {
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return nil, err
	}
	port := parsed.Port()
	if port == "" {
		port = "443"
		if parsed.Scheme == "ws" {
			port = "80"
		}
	}
	if number, err := strconv.ParseUint(port, 10, 16); err != nil || number == 0 || strings.HasSuffix(parsed.Host, ":") {
		return nil, errors.New("invalid nostr relay port")
	}
	dialer := net.Dialer{}
	raw, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(parsed.Hostname(), port))
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	succeeded := false
	defer func() {
		if !succeeded {
			_ = raw.Close()
		}
	}()
	stream := raw
	if parsed.Scheme == "wss" {
		secure := tls.Client(raw, &tls.Config{MinVersion: tls.VersionTLS12, ServerName: parsed.Hostname()})
		if err := secure.HandshakeContext(ctx); err != nil {
			return nil, err
		}
		stream = secure
	}
	wire, err := openPublicWebSocket(stream, parsed, "", nostrFrameLimit)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err.Error() == "WebSocket upgrade rejected (HTTP 429)" {
			return nil, ErrNostrRateLimited
		}
		return nil, err
	}
	if !stop() || ctx.Err() != nil {
		return nil, ctx.Err()
	}
	socket := &nostrWebSocket{conn: raw, wire: wire, gate: make(chan struct{}, 1)}
	wire.control = func(opcode byte, data []byte) error {
		controlCtx, cancel := context.WithTimeout(context.Background(), nostrTimeout)
		defer cancel()
		return socket.write(controlCtx, opcode, data)
	}
	succeeded = true
	return socket, nil
}

func (socket *nostrWebSocket) Close() error { return socket.conn.Close() }

func (socket *nostrWebSocket) Read(ctx context.Context, limit int) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	frame, err := socket.wire.readMessage(1)
	if err != nil {
		return nil, err
	}
	if len(frame) > limit {
		return nil, ErrNostrFrameLimit
	}
	if !utf8.Valid(frame) {
		return nil, errors.New("invalid UTF-8 in nostr WebSocket text")
	}
	return frame, nil
}

func (socket *nostrWebSocket) Write(ctx context.Context, frame []byte) error {
	return socket.write(ctx, 1, frame)
}

func (socket *nostrWebSocket) write(ctx context.Context, opcode byte, frame []byte) error {
	select {
	case socket.gate <- struct{}{}:
		defer func() { <-socket.gate }()
	case <-ctx.Done():
		return ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	deadline, _ := ctx.Deadline()
	if err := socket.conn.SetWriteDeadline(deadline); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = socket.Close() })
	err := socket.wire.write(opcode, frame)
	if !stop() || ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return err
	}
	return socket.conn.SetWriteDeadline(time.Time{})
}
