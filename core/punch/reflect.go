package punch

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	hyclient "github.com/apernet/hysteria/core/v2/client"
)

// ---------------------------------------------------------------- signalling

// Caller sends one request along path (the last element answers) and
// returns its reply.
type Caller func(ctx context.Context, path []string, req Msg, timeout time.Duration) (Reply, error)

// DialCaller is a Caller over a function opening the punch stream to the
// end of a path.
func DialCaller(dial func(ctx context.Context, path []string) (net.Conn, error)) Caller {
	return func(ctx context.Context, path []string, req Msg, timeout time.Duration) (Reply, error) {
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		conn, err := dial(ctx, path)
		if err != nil {
			return Reply{}, err
		}
		defer conn.Close()
		return Exchange(ctx, conn, req)
	}
}

// Exchange writes req on an open punch stream and reads the reply.
func Exchange(ctx context.Context, conn net.Conn, req Msg) (Reply, error) {
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}
	b, _ := json.Marshal(req)
	if _, err := conn.Write(append(b, '\n')); err != nil {
		return Reply{}, err
	}
	line, err := bufio.NewReader(io.LimitReader(conn, 64<<10)).ReadBytes('\n')
	if err != nil {
		return Reply{}, err
	}
	var r Reply
	if err := json.Unmarshal(line, &r); err != nil {
		return Reply{}, err
	}
	return r, nil
}

// ReadMsg reads one request from a punch stream (the serving side).
func ReadMsg(stream net.Conn) (Msg, error) {
	line, err := bufio.NewReader(io.LimitReader(stream, 64<<10)).ReadBytes('\n')
	if err != nil {
		return Msg{}, err
	}
	var m Msg
	err = json.Unmarshal(line, &m)
	return m, err
}

// WriteReply writes the reply to a request.
func WriteReply(stream net.Conn, r Reply) error {
	b, _ := json.Marshal(r)
	_, err := stream.Write(append(b, '\n'))
	return err
}

// RandToken is a random 128-bit hex token.
func RandToken() string {
	var b [16]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// ---------------------------------------------------------------- reflector

// Reflect is the reflector role: probe tokens issued over the mesh and the
// source addresses their logins came from.
type Reflect struct {
	mu     sync.Mutex
	probes map[string]*probeWait
}

type probeWait struct {
	created time.Time
	addr    chan string
}

// NewProbe issues a probe token (valid 30 s).
func (r *Reflect) NewProbe() string {
	t := RandToken()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.probes == nil {
		r.probes = map[string]*probeWait{}
	}
	now := time.Now()
	for k, p := range r.probes {
		if now.Sub(p.created) > 30*time.Second {
			delete(r.probes, k)
		}
	}
	if len(r.probes) < 1024 {
		r.probes[t] = &probeWait{created: now, addr: make(chan string, 1)}
	}
	return t
}

// Observe is called from a hy2 server's Authenticate: a probe login is
// recorded and must be refused (true = it was a probe).
func (r *Reflect) Observe(auth string, addr net.Addr) bool {
	tok, ok := strings.CutPrefix(auth, ProbeAuthPrefix)
	if !ok {
		return false
	}
	r.mu.Lock()
	p := r.probes[tok]
	r.mu.Unlock()
	if p != nil && addr != nil {
		select {
		case p.addr <- addr.String():
		default:
		}
	}
	return true
}

// Wait returns the address the token's login came from.
func (r *Reflect) Wait(tok string, d time.Duration) (string, bool) {
	r.mu.Lock()
	p := r.probes[tok]
	r.mu.Unlock()
	if p == nil {
		return "", false
	}
	defer func() {
		r.mu.Lock()
		delete(r.probes, tok)
		r.mu.Unlock()
	}()
	select {
	case a := <-p.addr:
		return a, true
	case <-time.After(d):
		return "", false
	}
}

// Serve answers the reflector's requests (probe_token, probe_result); ok =
// false: req is something else.
func (r *Reflect) Serve(req Msg) (Reply, bool) {
	switch req.Op {
	case "probe_token":
		return Reply{OK: true, Token: r.NewProbe()}, true
	case "probe_result":
		if addr, ok := r.Wait(req.Token, 8*time.Second); ok {
			return Reply{OK: true, Addr: addr}, true
		}
		return Reply{Reason: "no_probe"}, true
	}
	return Reply{}, false
}

// ---------------------------------------------------------------- probing

// Reflector is a party that tells a socket its mapping: Path reaches its
// punch handler through the mesh, Addrs are its hy2 addresses (host:port;
// the one of the probed family is used).
type Reflector struct {
	Name  string
	Path  []string
	Addrs []string
}

// addrIn is the reflector's hy2 address in family (nil: none).
func (rf Reflector) addrIn(family string) *net.UDPAddr {
	for _, a := range rf.Addrs {
		ua, err := net.ResolveUDPAddr(Network(family), a)
		if err == nil && inFamily(ua.IP, family) {
			return ua
		}
	}
	return nil
}

// ListenFunc opens the UDP socket of a family at a local port (0 = any);
// raddr hints where it will send (it may steer the source address).
type ListenFunc func(network string, raddr net.IP, port int) (net.PacketConn, error)

// probe learns the mapping of local port `port` (0 = pick one) from up to
// MaxReflectors reflectors. It returns the mappings seen and the port; err
// is ErrNoReflector without any. Every probe opens the port anew (the
// hysteria client closes its socket).
func probe(ctx context.Context, call Caller, listen ListenFunc, refl []Reflector, family string, port int, timeout time.Duration, logf func(string, ...any)) ([]string, int, error) {
	var mapped []string
	tried := 0
	for _, rf := range refl {
		if tried == MaxReflectors {
			break
		}
		raddr := rf.addrIn(family)
		if raddr == nil {
			continue
		}
		tried++
		tok, err := call(ctx, rf.Path, Msg{Op: "probe_token"}, timeout)
		if err != nil || !tok.OK {
			logf("[punch] probe token from %s: %v %s", rf.Name, err, tok.Reason)
			continue
		}
		sock, err := listen(Network(family), raddr.IP, port)
		if err != nil {
			return mapped, port, err
		}
		port = sock.LocalAddr().(*net.UDPAddr).Port
		perr := QuicProbe(sock, raddr, tok.Token, timeout)
		res, err := call(ctx, rf.Path, Msg{Op: "probe_result", Token: tok.Token}, timeout+8*time.Second)
		if err != nil || !res.OK {
			logf("[punch] probe result from %s: %v %s (login: %v)", rf.Name, err, res.Reason, perr)
			continue
		}
		if ua, err := net.ResolveUDPAddr(Network(family), res.Addr); err != nil || !inFamily(ua.IP, family) {
			logf("[punch] probe result from %s: %s is not %s", rf.Name, res.Addr, family)
			continue
		}
		mapped = append(mapped, res.Addr)
	}
	if len(mapped) == 0 {
		return nil, port, ErrNoReflector
	}
	return mapped, port, nil
}

// symmetric: the mappings seen differ in port.
func symmetric(mapped []string) bool {
	for _, a := range mapped[1:] {
		if portOf(a) != portOf(mapped[0]) {
			return true
		}
	}
	return false
}

// QuicProbe runs one hy2 login with the probe token from sock and closes
// it. The error is the login's (a reflector always refuses it).
func QuicProbe(sock net.PacketConn, raddr *net.UDPAddr, token string, timeout time.Duration) error {
	defer sock.Close()
	timeout = min(max(timeout, 4*time.Second), 120*time.Second) // quic-go's bounds
	c, _, err := hyclient.NewClient(&hyclient.Config{
		ConnFactory: OneConn{sock},
		ServerAddr:  raddr,
		Auth:        ProbeAuthPrefix + token,
		TLSConfig:   hyclient.TLSConfig{InsecureSkipVerify: true, ServerName: "hy2scale"},
		QUICConfig:  hyclient.QUICConfig{MaxIdleTimeout: timeout},
	})
	if err == nil {
		c.Close() // a reflector never accepts a probe
	}
	return err
}

// OneConn hands hysteria a socket already bound.
type OneConn struct{ C net.PacketConn }

func (o OneConn) New(net.Addr) (net.PacketConn, error) { return o.C, nil }
