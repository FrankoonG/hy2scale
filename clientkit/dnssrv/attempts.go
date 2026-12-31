package dnssrv

import (
	"context"
	"net"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	// maxAttempts bounds the upstream exchanges of one query.
	maxAttempts = 3
	// defaultHedge: how long an upstream may stay silent before the next
	// one is asked as well. Below the second after which applications ask
	// again.
	defaultHedge = 700 * time.Millisecond
)

// Attempts tells Dial which upstreams a query has been sent to, so that
// each attempt goes to another one.
type Attempts struct {
	mu     sync.Mutex
	tried  []string
	silent bool
}

type attemptsKey struct{}

// AttemptsOf returns the attempts of the query Dial is called for (nil
// when it is not called for one).
func AttemptsOf(ctx context.Context) *Attempts {
	a, _ := ctx.Value(attemptsKey{}).(*Attempts)
	return a
}

// Pick chooses the upstream of this attempt: the first of servers not
// tried yet, or the first one when all were. silent is the previous
// attempt's upstream when it did not answer ("" otherwise).
func (a *Attempts) Pick(servers []string) (server, silent string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(servers) == 0 {
		return "", ""
	}
	if a.silent && len(a.tried) > 0 {
		silent = a.tried[len(a.tried)-1]
	}
	a.silent = false
	server = servers[0]
	for _, s := range servers {
		used := false
		for _, t := range a.tried {
			used = used || t == s
		}
		if !used {
			server = s
			break
		}
	}
	a.tried = append(a.tried, server)
	return server, silent
}

func (a *Attempts) setSilent() {
	a.mu.Lock()
	a.silent = true
	a.mu.Unlock()
}

// forward sends query to an upstream over network and returns the answer.
// When the upstream stays silent, fails or answers that it cannot
// (SERVFAIL, REFUSED), the next one is asked, as the system's own resolver
// does; the first good answer wins. A bad answer is returned when no
// upstream has a good one.
func (s *Server) forward(ctx context.Context, network string, query []byte) ([]byte, error) {
	if s.Dial == nil {
		return nil, ErrNoDial
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	attempts := &Attempts{}
	ctx = context.WithValue(ctx, attemptsKey{}, attempts)
	type result struct {
		resp []byte
		err  error
	}
	results := make(chan result, maxAttempts)
	started, pending := 0, 0
	next := func() {
		started++
		pending++
		go func() {
			resp, err := s.exchangeOnce(ctx, network, query)
			results <- result{resp, err}
		}()
	}
	hedge := s.Hedge
	if hedge <= 0 {
		hedge = defaultHedge
	}
	timer := time.NewTimer(hedge)
	defer timer.Stop()
	next()
	var last result
	for {
		select {
		case <-ctx.Done():
			if last.resp != nil {
				return last.resp, nil
			}
			return nil, ctx.Err()
		case r := <-results:
			pending--
			if r.err == nil && !unable(r.resp) {
				return r.resp, nil
			}
			if last.resp == nil {
				last = r
			}
			if r.err != nil {
				attempts.setSilent()
			}
			if started < maxAttempts {
				next()
				timer.Reset(hedge)
			} else if pending == 0 {
				return last.resp, last.err
			}
		case <-timer.C:
			if started < maxAttempts {
				attempts.setSilent()
				next()
				timer.Reset(hedge)
			}
		}
	}
}

// unable reports an answer that says the upstream could not resolve.
func unable(resp []byte) bool {
	var p dnsmessage.Parser
	h, err := p.Start(resp)
	return err != nil || h.RCode == dnsmessage.RCodeServerFailure || h.RCode == dnsmessage.RCodeRefused
}

// exchangeOnce is one exchange with one upstream; it ends with ctx.
func (s *Server) exchangeOnce(ctx context.Context, network string, query []byte) ([]byte, error) {
	c, err := s.Dial(ctx, network)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	if network != "udp" {
		return exchangeTCP(c, query)
	}
	if _, err := c.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	n, err := c.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

// Resolver returns a dial function for a net.Resolver (PreferGo) whose
// queries take the server's way to the upstreams, with its attempts: the
// connection it returns is answered by the server itself.
func (s *Server) Resolver() func(ctx context.Context, network, address string) (net.Conn, error) {
	return func(ctx context.Context, _, _ string) (net.Conn, error) {
		if s.Dial == nil {
			return nil, ErrNoDial
		}
		here, there := net.Pipe()
		go s.ServeTCP(ctx, there)
		return here, nil
	}
}
