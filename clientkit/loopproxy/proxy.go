package loopproxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

type dialFunc = func(context.Context, netip.AddrPort, string, uint16) (net.Conn, error)

// Serve runs a mixed SOCKS5 and HTTP proxy on the supplied loopback listener.
// The dial callback receives the client's source address and the destination
// host (a name or bare IP) and port. It owns routing and must honor cancellation.
func Serve(ctx context.Context, ln net.Listener, dial dialFunc) error {
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	var streams sync.WaitGroup
	defer func() {
		cancel()
		stop()
		ln.Close()
		streams.Wait()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		streams.Add(1)
		go func() {
			defer streams.Done()
			serveConn(ctx, conn, dial)
		}()
	}
}

func serveConn(ctx context.Context, conn net.Conn, dial dialFunc) {
	defer conn.Close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	reader := bufio.NewReader(conn)
	first, err := reader.Peek(1)
	if err != nil {
		return
	}
	var source netip.AddrPort
	if addr := conn.RemoteAddr(); addr != nil {
		source, _ = netip.ParseAddrPort(addr.String())
		if source.IsValid() {
			source = netip.AddrPortFrom(source.Addr().Unmap(), source.Port())
		}
	}
	if first[0] == 5 {
		serveSOCKS(ctx, conn, reader, source, dial)
	} else {
		serveHTTP(ctx, conn, reader, source, dial)
	}
}

func serveSOCKS(ctx context.Context, conn net.Conn, reader *bufio.Reader, source netip.AddrPort, dial dialFunc) {
	var buf [255]byte
	if _, err := io.ReadFull(reader, buf[:2]); err != nil {
		return
	}
	methods := buf[:int(buf[1])]
	if _, err := io.ReadFull(reader, methods); err != nil {
		return
	}
	method := byte(0xff)
	for _, offered := range methods {
		if offered == 0 {
			method = 0
			break
		}
	}
	if _, err := conn.Write([]byte{5, method}); err != nil || method != 0 {
		return
	}
	if _, err := io.ReadFull(reader, buf[:4]); err != nil || buf[0] != 5 || buf[2] != 0 {
		return
	}
	if buf[1] != 1 {
		socksReply(conn, 7)
		return
	}
	var host string
	switch buf[3] {
	case 1:
		var addr [4]byte
		if _, err := io.ReadFull(reader, addr[:]); err != nil {
			return
		}
		host = netip.AddrFrom4(addr).String()
	case 4:
		var addr [16]byte
		if _, err := io.ReadFull(reader, addr[:]); err != nil {
			return
		}
		host = netip.AddrFrom16(addr).Unmap().String()
	case 3:
		length, err := reader.ReadByte()
		if err != nil {
			return
		}
		if _, err := io.ReadFull(reader, buf[:length]); err != nil {
			return
		}
		host = string(buf[:length])
	default:
		socksReply(conn, 8)
		return
	}
	if _, err := io.ReadFull(reader, buf[:2]); err != nil {
		return
	}
	port := uint16(buf[0])<<8 | uint16(buf[1])
	if !validHost(host) || port == 0 {
		socksReply(conn, 1)
		return
	}
	up, err := dial(ctx, source, host, port)
	if err != nil {
		socksReply(conn, 1)
		return
	}
	defer up.Close()
	stop := context.AfterFunc(ctx, func() { up.Close() })
	defer stop()
	if socksReply(conn, 0) == nil {
		relay(conn, reader, up)
	}
}

func socksReply(conn net.Conn, code byte) error {
	_, err := conn.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
	return err
}

func serveHTTP(ctx context.Context, conn net.Conn, reader *bufio.Reader, source netip.AddrPort, dial dialFunc) {
	req, err := http.ReadRequest(reader)
	if err != nil {
		httpError(conn, http.StatusBadRequest)
		return
	}
	if req.ProtoMajor != 1 || req.ProtoMinor > 1 {
		httpError(conn, http.StatusHTTPVersionNotSupported)
		return
	}
	if req.Method == http.MethodConnect {
		host, port, ok := splitTarget(req.RequestURI, 0)
		if !ok || req.ContentLength != 0 || len(req.TransferEncoding) != 0 {
			httpError(conn, http.StatusBadRequest)
			return
		}
		up, err := dial(ctx, source, host, port)
		if err != nil {
			httpError(conn, http.StatusBadGateway)
			return
		}
		defer up.Close()
		stop := context.AfterFunc(ctx, func() { up.Close() })
		defer stop()
		if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err == nil {
			relay(conn, reader, up)
		}
		return
	}

	host, port, ok := splitTarget(req.URL.Host, 80)
	if !ok || req.URL.Scheme != "http" || req.URL.User != nil {
		httpError(conn, http.StatusBadRequest)
		return
	}
	stripHopHeaders(req.Header)
	if expect := strings.Join(req.Header.Values("Expect"), ","); expect != "" {
		if !strings.EqualFold(strings.TrimSpace(expect), "100-continue") || req.ProtoMinor == 0 {
			httpError(conn, http.StatusExpectationFailed)
			return
		}
		if _, err := io.WriteString(conn, "HTTP/1.1 100 Continue\r\n\r\n"); err != nil {
			return
		}
	}
	req.Header.Del("Expect")
	req.RequestURI = ""
	req.Host = req.URL.Host
	req.Trailer = nil
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	transport := &http.Transport{
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			return dial(ctx, source, host, port)
		},
		DisableKeepAlives:  true,
		DisableCompression: true,
	}
	defer transport.CloseIdleConnections()
	resp, err := transport.RoundTrip(req.WithContext(ctx))
	if err != nil {
		httpError(conn, http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusSwitchingProtocols {
		httpError(conn, http.StatusBadGateway)
		return
	}
	stripHopHeaders(resp.Header)
	resp.Trailer = nil
	resp.Close = true
	resp.ProtoMajor, resp.ProtoMinor = req.ProtoMajor, req.ProtoMinor
	if req.ProtoMinor == 0 {
		resp.TransferEncoding = nil
	}
	resp.Write(conn)
}

func httpError(conn net.Conn, status int) {
	fmt.Fprintf(conn, "HTTP/1.1 %d %s\r\nConnection: close\r\nContent-Length: 0\r\n\r\n", status, http.StatusText(status))
}

func stripHopHeaders(header http.Header) {
	nominated := append(append([]string(nil), header.Values("Connection")...), header.Values("Proxy-Connection")...)
	for _, value := range nominated {
		for _, name := range strings.Split(value, ",") {
			header.Del(strings.TrimSpace(name))
		}
	}
	for _, key := range []string{
		"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
		"Proxy-Authorization", "TE", "Trailer", "Transfer-Encoding", "Upgrade",
	} {
		header.Del(key)
	}
}

func splitTarget(authority string, defaultPort uint16) (string, uint16, bool) {
	host, rawPort, err := net.SplitHostPort(authority)
	if err == nil {
		if strings.HasPrefix(authority, "[") && !validIPv6(host) {
			return "", 0, false
		}
		port, err := strconv.ParseUint(rawPort, 10, 16)
		return host, uint16(port), err == nil && port != 0 && validHost(host)
	}
	if defaultPort == 0 {
		return "", 0, false
	}
	if strings.HasPrefix(authority, "[") && strings.HasSuffix(authority, "]") {
		host = authority[1 : len(authority)-1]
		return host, defaultPort, validIPv6(host)
	}
	return authority, defaultPort, !strings.Contains(authority, ":") && validHost(authority)
}

func validIPv6(host string) bool {
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.Is6() && addr.Zone() == ""
}

func validHost(host string) bool {
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Zone() == ""
	}
	return host != "" && strings.IndexFunc(host, func(char rune) bool {
		return char <= ' ' || char == 0x7f || strings.ContainsRune(":/\\?#@[]%", char)
	}) < 0
}

func relay(client net.Conn, reader *bufio.Reader, up net.Conn) {
	const halfCloseGrace = 30 * time.Second
	var grace sync.Once
	var timer *time.Timer
	closeBoth := func() { client.Close(); up.Close() }
	copyStream := func(dst net.Conn, src io.Reader) {
		if _, err := io.Copy(dst, src); err != nil {
			closeBoth()
			return
		}
		grace.Do(func() { timer = time.AfterFunc(halfCloseGrace, closeBoth) })
		if half, ok := dst.(interface{ CloseWrite() error }); ok {
			if err := half.CloseWrite(); err != nil && !errors.Is(err, errors.ErrUnsupported) {
				closeBoth()
				return
			}
		}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		copyStream(up, reader)
	}()
	copyStream(client, up)
	<-done
	if timer != nil {
		timer.Stop()
	}
}
