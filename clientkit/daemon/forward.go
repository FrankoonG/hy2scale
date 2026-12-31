package daemon

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Forward kinds: a TCP or UDP port to one target, or an HTTP proxy
// (CONNECT and plain requests) to any, all leaving through Path.
const (
	ForwardTCP   = "tcp"
	ForwardUDP   = "udp"
	ForwardProxy = "proxy"
)

// Forward is a port this device opens on its loopback address whose
// connections leave through an exit path (a node or a member): opened by
// the user, kept in memory only.
type Forward struct {
	ID      string    `json:"id"`
	Path    string    `json:"path"`
	Kind    string    `json:"kind"`
	Target  string    `json:"target,omitempty"` // host:port (tcp, udp)
	Listen  string    `json:"listen"`           // 127.0.0.1:port
	Created time.Time `json:"created"`
	Conns   int64     `json:"conns"` // open now
	Up      int64     `json:"up"`    // bytes sent to the target
	Down    int64     `json:"down"`  // bytes received from it
	Error   string    `json:"error,omitempty"`
}

// forward is an open Forward: its listener and counters.
type forward struct {
	Forward
	conns, up, down atomic.Int64
	lastErr         atomic.Value // string
	cancel          context.CancelFunc
	closer          io.Closer
}

type forwardSet struct {
	mu sync.Mutex
	m  map[string]*forward
}

const maxForwards = 64

func (k *Control) forwardRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/forwards", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, k.forwards.list()) })
	mux.HandleFunc("POST /v1/forwards", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Path   string `json:"path"`
			Kind   string `json:"kind"`
			Target string `json:"target"`
			Port   int    `json:"port"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		f, err := k.openForward(req.Path, req.Kind, req.Target, req.Port)
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return
		}
		writeJSON(w, f.view())
	})
	mux.HandleFunc("DELETE /v1/forwards/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !k.forwards.close(r.PathValue("id")) {
			http.Error(w, "no such forward", http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
}

func (k *Control) openForward(path, kind, target string, port int) (*forward, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, errors.New("an exit path is required")
	}
	if port < 0 || port > 65535 {
		return nil, fmt.Errorf("port %d out of range", port)
	}
	switch kind {
	case ForwardTCP, ForwardUDP:
		host, p, err := net.SplitHostPort(strings.TrimSpace(target))
		if err != nil || host == "" {
			return nil, fmt.Errorf("target %q: host:port expected", target)
		}
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("target %q: bad port", target)
		}
		target = net.JoinHostPort(host, p)
	case ForwardProxy:
		target = ""
	default:
		return nil, fmt.Errorf("kind %q: tcp, udp or proxy", kind)
	}
	k.forwards.mu.Lock()
	n := len(k.forwards.m)
	k.forwards.mu.Unlock()
	if n >= maxForwards {
		return nil, fmt.Errorf("at most %d forwards are open", maxForwards)
	}
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	id := make([]byte, 6)
	rand.Read(id)
	ctx, cancel := context.WithCancel(context.Background())
	f := &forward{Forward: Forward{ID: hex.EncodeToString(id), Path: path, Kind: kind, Target: target, Created: time.Now()}, cancel: cancel}
	dial := func(ctx context.Context, network, to string) (net.Conn, error) {
		c, err := k.c.Engine().DialPath(ctx, path, network, to)
		if err != nil {
			f.lastErr.Store(err.Error())
		}
		return c, err
	}
	if kind == ForwardUDP {
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			cancel()
			return nil, err
		}
		f.Listen, f.closer = pc.LocalAddr().String(), pc
		go f.serveUDP(ctx, pc.(*net.UDPConn), dial)
	} else {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			cancel()
			return nil, err
		}
		f.Listen, f.closer = ln.Addr().String(), ln
		go f.serveTCP(ctx, ln, dial)
	}
	k.forwards.mu.Lock()
	if k.forwards.m == nil {
		k.forwards.m = map[string]*forward{}
	}
	k.forwards.m[f.ID] = f
	k.forwards.mu.Unlock()
	return f, nil
}

func (f *forward) view() Forward {
	v := f.Forward
	v.Conns, v.Up, v.Down = f.conns.Load(), f.up.Load(), f.down.Load()
	if e, ok := f.lastErr.Load().(string); ok {
		v.Error = e
	}
	return v
}

func (s *forwardSet) list() []Forward {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Forward, 0, len(s.m))
	for _, f := range s.m {
		out = append(out, f.view())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.Before(out[j].Created) })
	return out
}

func (s *forwardSet) close(id string) bool {
	s.mu.Lock()
	f := s.m[id]
	delete(s.m, id)
	s.mu.Unlock()
	if f == nil {
		return false
	}
	f.cancel()
	f.closer.Close()
	return true
}

func (s *forwardSet) closeAll() {
	s.mu.Lock()
	m := s.m
	s.m = nil
	s.mu.Unlock()
	for _, f := range m {
		f.cancel()
		f.closer.Close()
	}
}

type dialFunc func(ctx context.Context, network, to string) (net.Conn, error)

func (f *forward) serveTCP(ctx context.Context, ln net.Listener, dial dialFunc) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			f.conns.Add(1)
			defer f.conns.Add(-1)
			defer c.Close()
			if f.Kind == ForwardProxy {
				f.proxy(ctx, c, dial)
				return
			}
			dctx, cancel := context.WithTimeout(ctx, 20*time.Second)
			up, err := dial(dctx, "tcp", f.Target)
			cancel()
			if err != nil {
				return
			}
			f.splice(c, up)
		}()
	}
}

// splice joins client and up until both sides end, counting bytes as
// they pass (a page's connection can stay open for minutes).
func (f *forward) splice(client, up net.Conn) {
	defer up.Close()
	done := make(chan struct{})
	go func() {
		io.Copy(countWriter{client, &f.down}, up)
		if cw, ok := client.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		} else {
			client.Close()
		}
		close(done)
	}()
	io.Copy(countWriter{up, &f.up}, client)
	if cw, ok := up.(interface{ CloseWrite() error }); ok {
		cw.CloseWrite()
	} else {
		up.Close()
	}
	<-done
}

// proxy serves one client of an HTTP proxy: CONNECT host:port, or plain
// requests with absolute URLs (one target per connection).
func (f *forward) proxy(ctx context.Context, c net.Conn, dial dialFunc) {
	br := bufio.NewReader(c)
	c.SetReadDeadline(time.Now().Add(30 * time.Second))
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	c.SetReadDeadline(time.Time{})
	host := req.Host
	if req.Method != http.MethodConnect {
		if req.URL.Host == "" {
			io.WriteString(c, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
			return
		}
		host = req.URL.Host
	}
	if _, _, err := net.SplitHostPort(host); err != nil {
		port := "80"
		if req.URL.Scheme == "https" {
			port = "443"
		}
		host = net.JoinHostPort(strings.Trim(host, "[]"), port)
	}
	dctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	up, err := dial(dctx, "tcp", host)
	cancel()
	if err != nil {
		io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Type: text/plain\r\n\r\n"+err.Error()+"\n")
		return
	}
	if req.Method == http.MethodConnect {
		io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
	} else {
		// on to the origin in origin form; one target per connection
		req.RequestURI = ""
		req.Header.Del("Proxy-Connection")
		req.Header.Del("Proxy-Authorization")
		req.Close = true
		if err := req.Write(up); err != nil {
			up.Close()
			return
		}
	}
	// bytes the client sent after its request belong to the stream
	if n := br.Buffered(); n > 0 {
		b, _ := br.Peek(n)
		up.Write(b)
		f.up.Add(int64(n))
	}
	f.splice(c, up)
}

// serveUDP keeps one session per client address, idle ones end after a
// minute.
func (f *forward) serveUDP(ctx context.Context, pc *net.UDPConn, dial dialFunc) {
	type session struct {
		up   net.Conn
		last atomic.Int64
	}
	var mu sync.Mutex
	sessions := map[string]*session{}
	go func() {
		t := time.NewTicker(15 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				mu.Lock()
				for _, s := range sessions {
					s.up.Close()
				}
				mu.Unlock()
				return
			case <-t.C:
				cut := time.Now().Add(-time.Minute).UnixNano()
				mu.Lock()
				for k, s := range sessions {
					if s.last.Load() < cut {
						s.up.Close()
						delete(sessions, k)
					}
				}
				mu.Unlock()
			}
		}
	}()
	buf := make([]byte, 65535)
	for {
		n, from, err := pc.ReadFromUDP(buf)
		if err != nil {
			return
		}
		key := from.String()
		mu.Lock()
		s := sessions[key]
		mu.Unlock()
		if s == nil {
			dctx, cancel := context.WithTimeout(ctx, 20*time.Second)
			up, err := dial(dctx, "udp", f.Target)
			cancel()
			if err != nil {
				continue
			}
			s = &session{up: up}
			mu.Lock()
			sessions[key] = s
			mu.Unlock()
			f.conns.Add(1)
			go func(s *session, to *net.UDPAddr) {
				defer f.conns.Add(-1)
				rb := make([]byte, 65535)
				for {
					m, err := s.up.Read(rb)
					if err != nil {
						return
					}
					s.last.Store(time.Now().UnixNano())
					f.down.Add(int64(m))
					pc.WriteToUDP(rb[:m], to)
				}
			}(s, from)
		}
		s.last.Store(time.Now().UnixNano())
		if _, err := s.up.Write(buf[:n]); err == nil {
			f.up.Add(int64(n))
		}
	}
}

// countWriter adds what it writes to n as it goes.
type countWriter struct {
	w io.Writer
	n *atomic.Int64
}

func (c countWriter) Write(b []byte) (int, error) {
	k, err := c.w.Write(b)
	c.n.Add(int64(k))
	return k, err
}
