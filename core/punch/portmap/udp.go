package portmap

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/FrankoonG/hy2scale/core/sockmark"
)

var (
	errNoServer = errors.New("no server") // ICMP unreachable: nothing listens
	errNoAnswer = errors.New("no answer") // timed out without a valid answer
	errVersion  = errors.New("unsupported version")
)

// retransmit schedule of the 5351 protocols (RFC 6886 starts at 250 ms and
// doubles; bounded here by the call's budget).
var resend = []time.Duration{0, 250 * time.Millisecond, 750 * time.Millisecond}

// exchangeTimeout bounds one request/answer of PCP or NAT-PMP.
const exchangeTimeout = 1500 * time.Millisecond

// exchange sends req from src (port 0) to dst over a connected UDP socket,
// resending on the schedule, until parse accepts an answer (ok) or returns
// an error (final). Answers parse rejects are ignored.
func exchange(ctx context.Context, src netip.Addr, dst netip.AddrPort, req []byte, parse func([]byte) (ok bool, err error)) error {
	ctx, cancel := context.WithTimeout(ctx, exchangeTimeout)
	defer cancel()
	d := sockmark.Dialer(net.Dialer{LocalAddr: &net.UDPAddr{IP: src.AsSlice(), Zone: src.Zone()}})
	c, err := d.DialContext(ctx, "udp", dst.String())
	if err != nil {
		return err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.SetReadDeadline(time.Now()) })
	defer stop()
	done := make(chan struct{})
	defer close(done)
	go func() {
		t0 := time.Now()
		for _, at := range resend {
			select {
			case <-done:
				return
			case <-ctx.Done():
				return
			case <-time.After(time.Until(t0.Add(at))):
			}
			c.Write(req)
		}
	}()
	buf := make([]byte, 1100)
	for {
		n, err := c.Read(buf)
		if err != nil {
			if ctx.Err() != nil {
				return errNoAnswer
			}
			if isRefused(err) {
				return errNoServer
			}
			return err
		}
		ok, err := parse(buf[:n])
		if err != nil {
			return err
		}
		if ok {
			return nil
		}
	}
}

func isRefused(err error) bool {
	var op *net.OpError
	if errors.As(err, &op) {
		return isRefusedErrno(op.Err)
	}
	return false
}
