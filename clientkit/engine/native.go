package engine

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/FrankoonG/hy2scale/core/proto"
	hyclient "github.com/apernet/hysteria/core/v2/client"
	coreErrs "github.com/apernet/hysteria/core/v2/errors"
)

// errNativeLost: core dropped the native server after failed probes.
var errNativeLost = errors.New("the server stopped answering")

// attachNative follows a refused node access hello: a plain Hysteria 2
// server is used as an exit until the connection fails; a hy2scale node
// (these credentials have no node access there) is not used: its round
// trip is kept in the status, with Phase "unsupported", until it stops
// answering. The caller closes client.
func (e *Engine) attachNative(ctx context.Context, gs *gatewayState, client hyclient.Client, addr, send string) (bool, error) {
	g := gs.cfg
	isNode, rtt, err := probeServer(ctx, client)
	if err != nil {
		return false, err
	}
	if isNode {
		e.logf("gateway %s: %s is a hy2scale node without node access for this user: not used", g.Name, addr)
		e.setStatus(gs, func(s *GatewayStatus) {
			s.Phase, s.Since, s.Addr, s.LastErr, s.Native = "unsupported", time.Now(), addr, "", true
			s.LatencyMs = latencyMs(rtt)
		})
		return true, e.watchUnsupported(ctx, gs, client)
	}
	e.setStatus(gs, func(s *GatewayStatus) {
		s.Connected, s.Since, s.Addr, s.LastErr, s.Send, s.Native = true, time.Now(), addr, "", send, true
		s.Actual = ""
	})
	e.tree.Kick()
	err = e.node.AttachNative(ctx, g.Name, client)
	if ctx.Err() == nil && errors.Is(err, context.Canceled) {
		err = errNativeLost
	}
	return true, err
}

// watchUnsupported measures a hy2scale node reached as a plain server
// every 5 s; three failures in a row end the attachment.
func (e *Engine) watchUnsupported(ctx context.Context, gs *gatewayState, client hyclient.Client) error {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	fails := 0
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
		_, rtt, err := probeServer(ctx, client)
		if err != nil {
			if fails++; fails >= 3 {
				return errNativeLost
			}
			continue
		}
		fails = 0
		e.setStatus(gs, func(s *GatewayStatus) { s.LatencyMs = latencyMs(rtt) })
	}
}

func latencyMs(d time.Duration) int { return max(int(d.Milliseconds()), 1) }

// probeServer asks for hy2scale's ping stream: a hy2scale node answers it,
// or refuses it as a relay stream these credentials may not open; a plain
// server fails to dial it as a target. rtt: until the server's answer.
func probeServer(ctx context.Context, c hyclient.Client) (isNode bool, rtt time.Duration, err error) {
	type result struct {
		node bool
		rtt  time.Duration
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		start := time.Now()
		stream, err := c.TCP(proto.StreamPing)
		rtt := time.Since(start)
		if err != nil {
			var de coreErrs.DialError
			if errors.As(err, &de) {
				ch <- result{node: hy2scaleRefusal(de.Message), rtt: rtt}
				return
			}
			ch <- result{err: err}
			return
		}
		stream.Close()
		ch <- result{node: true, rtt: rtt}
	}()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case r := <-ch:
		return r.node, r.rtt, r.err
	case <-timer.C:
		return false, 0, errors.New("no answer")
	case <-ctx.Done():
		return false, 0, ctx.Err()
	}
}

// hy2scaleRefusal: the refusals a hy2scale node gives a user's relay
// stream (core/server), as opposed to a plain server's failed dial.
func hy2scaleRefusal(msg string) bool {
	return strings.Contains(msg, "relay stream not permitted") ||
		strings.Contains(msg, "not permitted for node access") ||
		strings.Contains(msg, "user streams are not served")
}
