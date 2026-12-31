package engine

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"

	"github.com/FrankoonG/hy2scale/core/policy"
)

// DialProxyTCP uses the destination supplied by the proxy client, without sniffing.
func (e *Engine) DialProxyTCP(ctx context.Context, source netip.AddrPort, host string, port uint16, listener netip.AddrPort) (net.Conn, policy.Decision, []string, error) {
	cfg := e.cfg.Load()
	ip, _ := netip.ParseAddr(host)
	conn := e.conn(Flow{Network: "tcp", Src: source, Dst: netip.AddrPortFrom(ip, port)})
	lookup := sync.OnceValues(func() ([]netip.Addr, error) {
		if ip.IsValid() {
			return []netip.Addr{ip}, nil
		}
		return e.LookupHost(ctx, host)
	})
	if !ip.IsValid() {
		conn.DstHost = host
		conn.Resolve = func(context.Context, string) (netip.Addr, error) {
			resolved, err := lookup()
			if len(resolved) > 0 {
				return resolved[0], err
			}
			return netip.Addr{}, err
		}
	}
	if cfg.Capture.Mode == CaptureGlobal && !ip.IsValid() {
		addresses, err := lookup()
		if err != nil {
			return nil, policy.Decision{}, nil, err
		}
		if len(addresses) == 0 {
			return nil, policy.Decision{}, nil, errors.New("proxy destination has no address")
		}
		conn.DstIP = addresses[0].Unmap()
		host = conn.DstIP.String()
	}
	decision := e.decide(ctx, conn, cfg)
	ctx = policy.WithDecided(ctx)
	if decision.Reason == reasonOverlay {
		upstream, err := e.dialOverlay(ctx, Flow{Network: "tcp", Src: source, Dst: netip.AddrPortFrom(conn.DstIP, port)})
		return upstream, decision, nil, err
	}
	switch decision.Terminal.Type {
	case policy.TermDeny:
		return nil, decision, nil, deny(decision)
	case policy.TermExit:
		upstream, via, err := e.dialExit(ctx, decision, "tcp", net.JoinHostPort(host, strconv.Itoa(int(port))), source.Port())
		if err != nil {
			return nil, decision, nil, err
		}
		return upstream, decision, via, nil
	case policy.TermIface:
		return nil, decision, nil, ErrIfaceUnavailable
	}
	resolved, err := lookup()
	if err != nil {
		return nil, decision, nil, err
	}
	lastErr := errors.New("proxy destination has no address")
	for _, address := range resolved {
		if conn.DstIP.IsValid() && address.Unmap() != conn.DstIP.Unmap() && cfg.Capture.Mode == CaptureGlobal {
			continue
		}
		if port == listener.Port() && address.Unmap() == listener.Addr().Unmap() {
			lastErr = errors.New("proxy destination points back to the listener")
			continue
		}
		target := netip.AddrPortFrom(address, port).String()
		var upstream net.Conn
		if address.Unmap().IsLoopback() {
			upstream, err = (&net.Dialer{}).DialContext(ctx, "tcp", target)
		} else {
			upstream, err = e.dialHere(ctx, decision.Terminal, "tcp", target)
		}
		if err == nil {
			return upstream, decision, nil, nil
		}
		lastErr = err
	}
	return nil, decision, nil, lastErr
}
