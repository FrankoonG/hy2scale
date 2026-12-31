package client

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/FrankoonG/hy2scale/clientkit/loopproxy"
)

type proxyListener struct {
	net.Listener
	cancel context.CancelFunc
}

func (c *Client) installProxyLocked(listener net.Listener) {
	if c.proxy != nil {
		c.proxy.cancel()
		c.proxy.Close()
		c.proxy = nil
	}
	if listener == nil {
		return
	}
	endpoint := listener.Addr().(*net.TCPAddr).AddrPort()
	ctx, cancel := context.WithCancel(c.proxyCtx)
	c.proxy = &proxyListener{Listener: listener, cancel: cancel}
	go func() {
		err := loopproxy.Serve(ctx, listener, func(ctx context.Context, src netip.AddrPort, host string, dstPort uint16) (net.Conn, error) {
			return c.dialProxy(ctx, src, host, dstPort, endpoint)
		})
		if err != nil && ctx.Err() == nil {
			c.logf("proxy: %v", err)
		}
	}()
}

func (c *Client) dialProxy(ctx context.Context, src netip.AddrPort, host string, port uint16, endpoint netip.AddrPort) (net.Conn, error) {
	dialCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	upstream, decision, via, err := c.eng.DialProxyTCP(dialCtx, src, host, port, endpoint)
	ip, _ := netip.ParseAddr(host)
	name := host
	if ip.IsValid() {
		name = ""
	}
	info := describe("tcp", src, netip.AddrPortFrom(ip, port), name, decision)
	info.Source, info.Via = "proxy", via
	info.Dst = net.JoinHostPort(host, strconv.Itoa(int(port)))
	if err != nil {
		c.flows.ended(info, err)
		return nil, err
	}
	tracked := &proxyFlow{Conn: upstream, table: c.flows}
	tracked.flow = c.flows.add(info, func() { upstream.Close() })
	return tracked, nil
}

type proxyFlow struct {
	net.Conn
	table *flows
	flow  *flow
	once  sync.Once
}

func (c *proxyFlow) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.table.count(c.flow, false, n)
	return n, err
}

func (c *proxyFlow) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.table.count(c.flow, true, n)
	return n, err
}

func (c *proxyFlow) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { c.table.done(c.flow, nil) })
	return err
}

func (c *proxyFlow) CloseWrite() error {
	if writer, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return writer.CloseWrite()
	}
	return errors.ErrUnsupported
}
