// Package exitdns answers DNS for flows that ask their exit to resolve with
// the exit's own upstream resolvers.
//
// A node path names the reserved target Target ("resolver.hy2scale.invalid:53")
// instead of a resolver; the path's final exit recognises it and answers the
// flow itself (Forwarder.Conn) instead of dialling it. Nodes in between pass
// the target on unchanged. The name is under .invalid, so a node that does not
// know it fails to resolve it at once instead of reaching anything else.
//
// A member exit (core/mesh) answers flows to its own member address on port
// 53 the same way.
//
// The payload is plain DNS: length-prefixed messages on a stream (DNS over
// TCP), one message per datagram on a datagram flow. Queries are passed to the
// upstreams unchanged and their answers returned unchanged.
package exitdns

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/FrankoonG/hy2scale/core/sockmark"
)

// The reserved target and the capability markers.
const (
	// Host: the reserved resolver name.
	Host = "resolver.hy2scale.invalid"
	// Port: the reserved resolver port.
	Port = 53
	// Target: the reserved resolver target a node path's exit answers.
	Target = Host + ":53"
)

// IsTarget: addr ("host:port") is the reserved resolver target.
func IsTarget(addr string) bool {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || port != strconv.Itoa(Port) {
		return false
	}
	return strings.EqualFold(strings.TrimSuffix(host, "."), Host)
}

// Defaults.
const (
	// AttemptTimeout bounds one exchange with one upstream.
	AttemptTimeout = 2500 * time.Millisecond
	// StreamIdle closes a stream that carried no query for this long.
	StreamIdle = 2 * time.Minute
	// DatagramIdle closes a datagram flow that carried no query for this long.
	DatagramIdle = time.Minute
	// maxInflight bounds the queries one flow has open at once.
	maxInflight = 64
)

// Dialer dials an upstream resolver ("ip:port", network "tcp" or "udp").
type Dialer func(ctx context.Context, network, addr string) (net.Conn, error)

// Forwarder answers queries with a set of upstream resolvers: in order,
// starting with the one that answered last; a failed upstream passes the
// query to the next. A query goes over UDP first and over TCP when the answer
// was truncated (or the query does not fit a datagram).
type Forwarder struct {
	// Upstreams: the upstream resolvers; nil or empty: the system's
	// (SystemUpstreams).
	Upstreams func() []netip.AddrPort
	// Dial: how an upstream is reached; nil: a marked system dial
	// (core/sockmark), outside this host's own capture.
	Dial Dialer
	// Timeout: one exchange with one upstream (0 = AttemptTimeout).
	Timeout time.Duration

	mu   sync.Mutex
	last netip.AddrPort // the upstream that answered last
}

// ErrNoUpstream: there is no upstream resolver to ask.
var ErrNoUpstream = errors.New("exitdns: no upstream resolver")

func (f *Forwarder) upstreams() []netip.AddrPort {
	var list []netip.AddrPort
	if f.Upstreams != nil {
		list = f.Upstreams()
	}
	if len(list) == 0 {
		list = SystemUpstreams()
	}
	f.mu.Lock()
	last := f.last
	f.mu.Unlock()
	// the one that answered last goes first
	for i, u := range list {
		if u == last && i > 0 {
			out := make([]netip.AddrPort, 0, len(list))
			out = append(out, u)
			out = append(out, list[:i]...)
			return append(out, list[i+1:]...)
		}
	}
	return list
}

func (f *Forwarder) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if f.Dial != nil {
		return f.Dial(ctx, network, addr)
	}
	return sockmark.DialContext(ctx, network, addr)
}

func (f *Forwarder) timeout() time.Duration {
	if f.Timeout > 0 {
		return f.Timeout
	}
	return AttemptTimeout
}

// Exchange sends one DNS message to the upstreams and returns the answer.
func (f *Forwarder) Exchange(ctx context.Context, query []byte) ([]byte, error) {
	if len(query) < 12 {
		return nil, errors.New("exitdns: short query")
	}
	list := f.upstreams()
	if len(list) == 0 {
		return nil, ErrNoUpstream
	}
	var lastErr error
	for _, u := range list {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		answer, err := f.exchangeOne(ctx, u, query)
		if err == nil {
			f.mu.Lock()
			f.last = u
			f.mu.Unlock()
			return answer, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func (f *Forwarder) exchangeOne(ctx context.Context, upstream netip.AddrPort, query []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, f.timeout())
	defer cancel()
	if len(query) <= 1232 {
		answer, err := f.exchangeUDP(ctx, upstream, query)
		if err == nil && !truncated(answer) {
			return answer, nil
		}
		if err != nil && ctx.Err() != nil {
			return nil, err
		}
	}
	return f.exchangeTCP(ctx, upstream, query)
}

func (f *Forwarder) exchangeUDP(ctx context.Context, upstream netip.AddrPort, query []byte) ([]byte, error) {
	c, err := f.dial(ctx, "udp", upstream.String())
	if err != nil {
		return nil, err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.SetDeadline(time.Now()) })
	defer stop()
	if d, ok := ctx.Deadline(); ok {
		c.SetDeadline(d)
	}
	if _, err := c.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return nil, err
		}
		if answers(buf[:n], query) {
			return append([]byte(nil), buf[:n]...), nil
		}
		// not the answer to this query: keep waiting
	}
}

func (f *Forwarder) exchangeTCP(ctx context.Context, upstream netip.AddrPort, query []byte) ([]byte, error) {
	c, err := f.dial(ctx, "tcp", upstream.String())
	if err != nil {
		return nil, err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.SetDeadline(time.Now()) })
	defer stop()
	if d, ok := ctx.Deadline(); ok {
		c.SetDeadline(d)
	}
	frame := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(frame, uint16(len(query)))
	copy(frame[2:], query)
	if _, err := c.Write(frame); err != nil {
		return nil, err
	}
	for {
		msg, err := readFrame(c)
		if err != nil {
			return nil, err
		}
		if answers(msg, query) {
			return msg, nil
		}
	}
}

// answers: msg is a response with query's ID.
func answers(msg, query []byte) bool {
	return len(msg) >= 12 && msg[0] == query[0] && msg[1] == query[1] && msg[2]&0x80 != 0
}

func truncated(msg []byte) bool { return len(msg) >= 12 && msg[2]&0x02 != 0 }

func readFrame(r io.Reader) ([]byte, error) {
	var head [2]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(head[:]))
	if n == 0 {
		return nil, errors.New("exitdns: empty message")
	}
	msg := make([]byte, n)
	if _, err := io.ReadFull(r, msg); err != nil {
		return nil, err
	}
	return msg, nil
}

// servfail: a SERVFAIL answer to query (nil when query is too short to
// answer).
func servfail(query []byte) []byte {
	if len(query) < 12 {
		return nil
	}
	// header only, the question kept: ID, QR=1, opcode and RD copied,
	// RA=1, RCODE=2; QDCOUNT kept, other counts 0. The question section is
	// copied when the message has exactly one question we can delimit.
	end := questionEnd(query)
	out := make([]byte, end)
	copy(out, query[:end])
	out[2] = 0x80 | query[2]&0x79 // QR, opcode, RD; AA=TC=0
	out[3] = 0x80 | 0x02          // RA, SERVFAIL
	if end == 12 {
		out[4], out[5] = 0, 0
	}
	for i := 6; i < 12; i++ {
		out[i] = 0
	}
	return out
}

// questionEnd: the end of query's single question (12 when it has none or
// it cannot be delimited).
func questionEnd(q []byte) int {
	if binary.BigEndian.Uint16(q[4:6]) != 1 {
		return 12
	}
	i := 12
	for i < len(q) {
		l := int(q[i])
		switch {
		case l == 0:
			if i+5 <= len(q) {
				return i + 5
			}
			return 12
		case l&0xC0 != 0:
			return 12
		}
		i += 1 + l
	}
	return 12
}

// Conn answers one flow to the reserved target here: network "tcp" a stream
// of DNS over TCP, "udp" a datagram flow (one message per datagram).
func (f *Forwarder) Conn(network string) (net.Conn, error) {
	client, server := net.Pipe()
	switch network {
	case "tcp", "tcp4", "tcp6":
		s := &stream{f: f, conn: server, half: make(chan struct{})}
		go s.serve()
		return &streamConn{Conn: client, s: s}, nil
	case "udp", "udp4", "udp6":
		go f.serveDatagrams(server)
		return client, nil
	}
	client.Close()
	server.Close()
	return nil, net.UnknownNetworkError(network)
}

type stream struct {
	f        *Forwarder
	conn     net.Conn
	half     chan struct{}
	halfOnce sync.Once
	writeMu  sync.Mutex
}

// streamConn: the flow's end of a stream; CloseWrite ends the queries, the
// answers still come.
type streamConn struct {
	net.Conn
	s *stream
}

func (c *streamConn) CloseWrite() error {
	c.s.halfOnce.Do(func() {
		close(c.s.half)
		c.s.conn.SetReadDeadline(time.Now())
	})
	return nil
}

func (s *stream) serve() {
	defer s.conn.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var wg sync.WaitGroup
	slots := make(chan struct{}, maxInflight)
	for {
		s.conn.SetReadDeadline(time.Now().Add(StreamIdle))
		select {
		case <-s.half: // no more queries: the read ends at once
			s.conn.SetReadDeadline(time.Now())
		default:
		}
		query, err := readFrame(s.conn)
		if err != nil {
			break
		}
		slots <- struct{}{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			answer, err := s.f.Exchange(ctx, query)
			if err != nil {
				answer = servfail(query)
			}
			if answer == nil {
				return
			}
			frame := make([]byte, 2+len(answer))
			binary.BigEndian.PutUint16(frame, uint16(len(answer)))
			copy(frame[2:], answer)
			s.writeMu.Lock()
			s.conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
			_, werr := s.conn.Write(frame)
			s.writeMu.Unlock()
			if werr != nil {
				s.conn.Close()
			}
		}()
	}
	wg.Wait()
}

func (f *Forwarder) serveDatagrams(conn net.Conn) {
	defer conn.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var writeMu sync.Mutex
	slots := make(chan struct{}, maxInflight)
	buf := make([]byte, 65535)
	for {
		conn.SetReadDeadline(time.Now().Add(DatagramIdle))
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		if n < 12 {
			continue
		}
		query := append([]byte(nil), buf[:n]...)
		select {
		case slots <- struct{}{}:
		default:
			continue // too many open: dropped, as a datagram may be
		}
		go func() {
			defer func() { <-slots }()
			answer, err := f.Exchange(ctx, query)
			if err != nil {
				answer = servfail(query)
			}
			if answer == nil {
				return
			}
			writeMu.Lock()
			conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			conn.Write(answer)
			writeMu.Unlock()
		}()
	}
}

// ParseUpstreams reads a resolver list ("1.1.1.1, [2606:4700::1111]:53",
// comma or space separated; port 53 when omitted). Entries that are not
// addresses are skipped.
func ParseUpstreams(s string) []netip.AddrPort {
	var out []netip.AddrPort
	for _, part := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' }) {
		if ap, err := netip.ParseAddrPort(part); err == nil {
			out = append(out, netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()))
			continue
		}
		if a, err := netip.ParseAddr(strings.Trim(part, "[]")); err == nil {
			out = append(out, netip.AddrPortFrom(a.Unmap(), Port))
		}
	}
	return out
}
