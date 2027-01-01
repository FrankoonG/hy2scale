package mesh

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// The relay connection go-nostr (nbd-wtf/go-nostr, the Go Nostr library;
// this is a Go TLS client) makes through coder/websocket: the upgrade request
// net/http writes for it (go-nostr's User-Agent, Go-canonical header names,
// sorted, permessage-deflate offered, TLS without ALPN as net/http does for
// an upgrade), messages as coder/websocket frames them, a ping every 29 s
// (three unanswered in a row end it), no close frame on closing.
const (
	nostrUserAgent    = "github.com/nbd-wtf/go-nostr"
	nostrPingInterval = 29 * time.Second
	nostrPingTimeout  = 10 * time.Second
	nostrPingMisses   = 3
)

type nostrWebSocket struct {
	ws      *wsConn
	stop    chan struct{}
	check   chan struct{} // see Check
	once    sync.Once
	mu      sync.Mutex
	failure error
}

func dialNostrWebSocket(ctx context.Context, endpoint string) (NostrWire, error) {
	return dialNostrWebSocketWith(ctx, endpoint, nil)
}

func dialNostrWebSocketWith(ctx context.Context, endpoint string, roots *x509.CertPool) (NostrWire, error) {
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
	var mu sync.Mutex
	var raw net.Conn
	transport := &http.Transport{
		// the request's own context does not end (see below): connecting does
		DialContext: func(_ context.Context, _, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			conn, err := dialPublicTCP(ctx, host, port)
			if err == nil {
				mu.Lock()
				raw = conn
				mu.Unlock()
			}
			return conn, err
		},
		TLSClientConfig:     &tls.Config{RootCAs: roots},
		TLSHandshakeTimeout: nostrTimeout,
	}
	defer transport.CloseIdleConnections()
	target := *parsed
	target.Scheme = map[string]string{"ws": "http", "wss": "https"}[parsed.Scheme]
	if target.Scheme == "" {
		return nil, errors.New("invalid nostr relay endpoint")
	}
	var entropy [16]byte
	rand.Read(entropy[:])
	key := base64.StdEncoding.EncodeToString(entropy[:])
	// the request outlives ctx once upgraded; ctx ends only the handshake
	request, err := http.NewRequestWithContext(context.WithoutCancel(ctx), "GET", target.String(), nil)
	if err != nil {
		return nil, err
	}
	request.Header = http.Header{"User-Agent": {nostrUserAgent}}
	request.Header.Set("Connection", "Upgrade")
	request.Header.Set("Upgrade", "websocket")
	request.Header.Set("Sec-WebSocket-Version", "13")
	request.Header.Set("Sec-WebSocket-Key", key)
	request.Header.Set("Sec-WebSocket-Extensions", "permessage-deflate")
	interrupt := context.AfterFunc(ctx, func() {
		mu.Lock()
		defer mu.Unlock()
		if raw != nil {
			_ = raw.Close()
		}
	})
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(request)
	if !interrupt() || ctx.Err() != nil {
		if err == nil {
			response.Body.Close()
		}
		mu.Lock()
		defer mu.Unlock()
		if raw == nil {
			return nil, fmt.Errorf("connecting: %w", ctx.Err())
		}
		return nil, fmt.Errorf("TLS or WebSocket handshake: %w", ctx.Err())
	}
	if err != nil {
		return nil, err
	}
	body, ok := response.Body.(io.ReadWriteCloser)
	if response.StatusCode != http.StatusSwitchingProtocols || !ok {
		response.Body.Close()
		if response.StatusCode == http.StatusTooManyRequests {
			return nil, ErrNostrRateLimited
		}
		return nil, fmt.Errorf("WebSocket upgrade rejected (HTTP %d)", response.StatusCode)
	}
	mu.Lock()
	conn := raw
	mu.Unlock()
	ws := &wsConn{raw: conn, reader: bufio.NewReader(body), writer: body, closer: body, pongs: make(chan string, 1)}
	if !wsAccepted(response, key) || len(response.Header.Values("Sec-WebSocket-Protocol")) != 0 {
		body.Close()
		return nil, errors.New("invalid WebSocket upgrade response")
	}
	if err := ws.wsExtension(response.Header.Values("Sec-WebSocket-Extensions")); err != nil {
		body.Close()
		return nil, err
	}
	ws.coderFraming = true
	socket := &nostrWebSocket{ws: ws, stop: make(chan struct{}), check: make(chan struct{}, 1)}
	go socket.pinger()
	return socket, nil
}

// Check asks at once whether the connection still works: the network under it
// changed. Without an answer it is given up, not after the third miss.
func (socket *nostrWebSocket) Check() {
	select {
	case socket.check <- struct{}{}:
	default:
	}
}

// pinger: coder/websocket's Ping as go-nostr calls it (payload a counter).
func (socket *nostrWebSocket) pinger() {
	ticker := time.NewTicker(nostrPingInterval)
	defer ticker.Stop()
	misses := 0
	for counter := 1; ; counter++ {
		allowed := nostrPingMisses
		select {
		case <-socket.stop:
			return
		case <-ticker.C:
		case <-socket.check:
			allowed = 1
		}
		ctx, cancel := context.WithTimeout(context.Background(), nostrPingTimeout)
		err := socket.ws.ping(ctx, strconv.Itoa(counter))
		cancel()
		// as go-nostr: the connection is given up after three pings in a
		// row go unanswered (a stalled message is caught by its own read
		// deadline)
		if err == nil {
			misses = 0
		} else if misses++; misses >= allowed {
			socket.fail(errWSPingTimeout)
			return
		}
	}
}

func (socket *nostrWebSocket) fail(err error) {
	socket.mu.Lock()
	if socket.failure == nil {
		socket.failure = err
	}
	socket.mu.Unlock()
	_ = socket.Close()
}

func (socket *nostrWebSocket) failed(err error) error {
	socket.mu.Lock()
	defer socket.mu.Unlock()
	if socket.failure != nil {
		return socket.failure
	}
	return err
}

func (socket *nostrWebSocket) Close() error {
	var err error
	socket.once.Do(func() {
		close(socket.stop)
		err = socket.ws.close()
	})
	return err
}

// Read: the next text message. An oversized one (anyone may publish one) is
// read and dropped as ErrNostrFrameLimit, the socket staying usable, within
// the discard budget; a stalled one, a missing pong or a message past
// wsDiscardLimit ends the socket.
func (socket *nostrWebSocket) Read(ctx context.Context, limit int) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	frame, err := socket.ws.readText(limit)
	if errors.Is(err, errWSOversizedDropped) {
		return nil, ErrNostrFrameLimit
	}
	if err != nil {
		return nil, socket.failed(err)
	}
	if !utf8.Valid(frame) {
		return nil, ErrNostrFrameLimit
	}
	return frame, nil
}

func (socket *nostrWebSocket) Write(ctx context.Context, frame []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := socket.ws.writeMessage(ctx, 1, frame); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return socket.failed(err)
	}
	return nil
}
