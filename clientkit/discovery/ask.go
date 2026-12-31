package discovery

import (
	"context"
	"math/rand/v2"
	"net"
	"time"
)

const (
	// askTimeout: a responder may hold an answer that others can give too
	// for up to 120 ms (RFC 6762, 6).
	askTimeout = time.Second
	// askTTL: nothing tells the members when a service ends, so what they
	// were told does not last long.
	askTTL       = 120
	maxQuestions = 16
	maxAnswer    = 1400
)

// Answer asks the system's own mDNS responder, at the loopback address
// responder, what a member's query asks, and returns the mDNS answer for
// network. For systems whose responder leaves the Tun out (macOS: every
// point-to-point interface). Asked over loopback, a responder tells only
// what this device has, and asks nobody else.
func (f *Filter) Answer(ctx context.Context, responder string, network Network, query []byte) ([]byte, bool) {
	q, err := parseMessage(query)
	if err != nil || q.flags&(flagResponse|opcodeMask) != 0 {
		return nil, false
	}
	ask := &message{id: uint16(rand.Uint32())}
	for _, one := range q.questions {
		if _, reverse := reverseAddr(one.name); reverse || len(ask.questions) == maxQuestions {
			continue
		}
		one.class &^= classQU
		ask.questions = append(ask.questions, one)
	}
	if len(ask.questions) == 0 {
		return nil, false
	}
	ctx, cancel := context.WithTimeout(ctx, askTimeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "udp", responder)
	if err != nil {
		return nil, false
	}
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	if _, err := conn.Write(ask.pack()); err != nil {
		return nil, false
	}
	buf := make([]byte, 9000)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, false
		}
		if m, err := parseMessage(buf[:n]); err == nil && m.id == ask.id && m.flags&flagResponse != 0 {
			return f.answer(network, q, m)
		}
	}
}

// answer turns the responder's unicast answer into the multicast one for
// network, without what the query knows already.
func (f *Filter) answer(network Network, q, m *message) ([]byte, bool) {
	network.loopback = true
	seen := map[string]bool{}
	for _, rec := range q.sections[0] {
		seen[rec.identity()] = true
	}
	out := &message{flags: flagResponse | 0x0400} // authoritative
	for s, to := range [...]int{0, 2, 2} {
		for _, rec := range m.sections[s] {
			if droppedTypes[rec.kind] || !f.record(network, &rec, false) || seen[rec.identity()] {
				continue
			}
			seen[rec.identity()] = true
			rec.ttl = askTTL
			out.sections[to] = append(out.sections[to], rec)
		}
	}
	if len(out.sections[0]) == 0 {
		return nil, false
	}
	b := out.pack()
	if len(b) > maxAnswer {
		out.sections[2] = nil // the asker asks for them
		b = out.pack()
	}
	return b, len(b) <= maxAnswer
}
