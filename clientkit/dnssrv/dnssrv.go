// Package dnssrv is the client's DNS server: the system's resolver while
// the client runs. It forwards each query to an upstream reached over the
// uplink, and before it returns an answer it reports the name and the
// addresses it resolved to, so that the client can record the name for
// rules and install host routes when the policy may send flows to those
// addresses anywhere but the default route. The answer leaves only after
// that report returns: the application connects after it gets the answer,
// and its first packet must already be routed.
package dnssrv

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Server answers DNS queries.
type Server struct {
	// Dial opens a connection to an upstream ("udp" or "tcp"); it chooses
	// the upstream with AttemptsOf(ctx), as a query can take several.
	Dial func(ctx context.Context, network string) (net.Conn, error)
	// OnAnswer is called with each answered name (lower case, no trailing
	// dot), its A/AAAA addresses and the smallest TTL, before the answer
	// is returned. An error turns the answer into SERVFAIL.
	OnAnswer func(name string, addrs []netip.Addr, ttl time.Duration) error
	// Network the upstreams are asked over first ("" = "udp", with "tcp"
	// for an answer that was cut).
	Network string
	// Timeout of one query (0 = 5 s).
	Timeout time.Duration
	// Hedge: how long an upstream may stay silent before the next one is
	// asked as well (0 = 700 ms).
	Hedge time.Duration
	// BlockName returns NXDOMAIN without forwarding the normalized name.
	BlockName   func(name string) bool
	LookupLocal func(name string) (addrs []netip.Addr, handled bool)
	// Services (optional) answers the queries for services in a member
	// network; false: the query is for something else.
	Services func(ctx context.Context, query []byte) (answer []byte, handled bool)
	// Families (optional) reports the address families the way out
	// carries: a query for one it does not carry gets an empty answer
	// (so the application uses the other family rather than fail), and so
	// does an HTTPS record, whose address hints would bring it back.
	Families func() (v4, v6 bool)
	// KeepAddr (optional) decides each A and AAAA record of an answer for
	// name: a false one is left out of the answer (an address the way out
	// cannot reach in its family; the application then uses the others).
	KeepAddr func(ctx context.Context, name string, addr netip.Addr) bool
}

// typeHTTPS is the HTTPS record (RFC 9460), which carries address hints.
const typeHTTPS dnsmessage.Type = 65

func (s *Server) timeout() time.Duration {
	if s.Timeout > 0 {
		return s.Timeout
	}
	return 5 * time.Second
}

// Exchange answers one query message, with no size limit (TCP).
func (s *Server) Exchange(ctx context.Context, query []byte) ([]byte, error) {
	return s.exchange(ctx, query, 0)
}

// ExchangeUDP answers one query for a UDP client: an answer larger than
// the client's limit (its EDNS payload size, else 512 bytes) is replaced
// by a truncated one, so the client asks again over TCP.
func (s *Server) ExchangeUDP(ctx context.Context, query []byte) ([]byte, error) {
	return s.exchange(ctx, query, -1)
}

// exchange: limit 0 = none, -1 = the query's UDP limit.
func (s *Server) exchange(ctx context.Context, query []byte, limit int) ([]byte, error) {
	var q dnsmessage.Message
	if err := q.Unpack(query); err != nil {
		return nil, err
	}
	if !q.Response && q.OpCode == 0 && len(q.Questions) == 1 && q.Questions[0].Class == dnsmessage.ClassINET {
		question := q.Questions[0]
		name := normalize(question.Name.String())
		if s.Services != nil {
			if resp, handled := s.Services(ctx, query); handled {
				if limit < 0 {
					limit = udpLimit(q)
				}
				var m dnsmessage.Message
				if limit > 0 && len(resp) > limit && m.Unpack(resp) == nil {
					return truncatedReply(q, m), nil
				}
				return resp, nil
			}
		}
		if s.LookupLocal != nil {
			if addrs, handled := s.LookupLocal(name); handled {
				return localAnswer(q, question, addrs)
			}
		}
		if s.BlockName != nil && s.BlockName(name) {
			return failure(q, dnsmessage.RCodeNameError), nil
		}
		if s.Families != nil {
			v4, v6 := s.Families()
			switch {
			case question.Type == dnsmessage.TypeA && !v4,
				question.Type == dnsmessage.TypeAAAA && !v6,
				question.Type == typeHTTPS && (!v4 || !v6):
				// no data, not "no such name": the other family's
				// query for the same name must still be answered
				return failure(q, dnsmessage.RCodeSuccess), nil
			}
		}
	}
	if limit < 0 {
		limit = udpLimit(q)
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout())
	defer cancel()
	network := s.Network
	if network == "" {
		network = "udp"
	}
	resp, err := s.forward(ctx, network, query)
	if err == nil && network == "udp" && truncated(resp) {
		resp, err = s.forward(ctx, "tcp", query)
	}
	if err != nil {
		return failure(q, dnsmessage.RCodeServerFailure), nil
	}
	var m dnsmessage.Message
	if err := m.Unpack(resp); err != nil || !answers(q, m) {
		return failure(q, dnsmessage.RCodeServerFailure), nil
	}
	if s.KeepAddr != nil && m.RCode == dnsmessage.RCodeSuccess {
		if kept, changed := s.keepAddrs(ctx, m); changed {
			if b, err := kept.Pack(); err == nil {
				m, resp = kept, b
			}
		}
	}
	if s.OnAnswer != nil && m.RCode == dnsmessage.RCodeSuccess {
		name := normalize(q.Questions[0].Name.String())
		addrs, ttl := addresses(m, q.Questions[0].Name)
		if len(addrs) > 0 {
			if err := s.OnAnswer(name, addrs, ttl); err != nil {
				return failure(q, dnsmessage.RCodeServerFailure), nil
			}
		}
	}
	if limit > 0 && len(resp) > limit {
		return truncatedReply(q, m), nil
	}
	return resp, nil
}

func localAnswer(query dnsmessage.Message, question dnsmessage.Question, addrs []netip.Addr) ([]byte, error) {
	if len(addrs) == 0 {
		return failure(query, dnsmessage.RCodeNameError), nil
	}
	answer := dnsmessage.Message{Header: query.Header, Questions: query.Questions}
	answer.Response, answer.Authoritative = true, true
	answer.RCode = dnsmessage.RCodeSuccess
	for _, addr := range addrs {
		record := dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: 5}}
		switch {
		case addr.Is4() && (question.Type == dnsmessage.TypeA || question.Type == dnsmessage.TypeALL):
			record.Body = &dnsmessage.AResource{A: addr.As4()}
		case addr.Is6() && (question.Type == dnsmessage.TypeAAAA || question.Type == dnsmessage.TypeALL):
			record.Body = &dnsmessage.AAAAResource{AAAA: addr.As16()}
		default:
			continue
		}
		answer.Answers = append(answer.Answers, record)
	}
	return answer.Pack()
}

// answers reports whether m is the answer to q: a response with q's ID,
// opcode and its one question.
func answers(q, m dnsmessage.Message) bool {
	if !m.Response || m.ID != q.ID || m.OpCode != q.OpCode || len(q.Questions) != 1 || len(m.Questions) != 1 {
		return false
	}
	a, b := q.Questions[0], m.Questions[0]
	return a.Type == b.Type && a.Class == b.Class && normalize(a.Name.String()) == normalize(b.Name.String())
}

// udpLimit is the UDP payload size the query's sender accepts.
func udpLimit(q dnsmessage.Message) int {
	for _, r := range q.Additionals {
		if r.Header.Type == dnsmessage.TypeOPT {
			if n := int(r.Header.Class); n > 512 {
				return n
			}
		}
	}
	return 512
}

// truncatedReply is m reduced to its header and question, with TC set.
func truncatedReply(q, m dnsmessage.Message) []byte {
	r := dnsmessage.Message{Header: m.Header, Questions: q.Questions}
	r.Truncated = true
	b, _ := r.Pack()
	return b
}

func normalize(n string) string { return strings.TrimSuffix(strings.ToLower(n), ".") }

func truncated(resp []byte) bool {
	var p dnsmessage.Parser
	h, err := p.Start(resp)
	return err == nil && h.Truncated
}

// addresses collects the A / AAAA records reachable from qname along the
// answer's CNAME chain, with the smallest TTL of the records used.
// keepAddrs leaves out of m the A and AAAA records KeepAddr refuses, each
// decided for the name asked; changed reports whether any was.
func (s *Server) keepAddrs(ctx context.Context, m dnsmessage.Message) (dnsmessage.Message, bool) {
	name := normalize(m.Questions[0].Name.String())
	var answers []dnsmessage.Resource
	changed := false
	for _, a := range m.Answers {
		var addr netip.Addr
		switch r := a.Body.(type) {
		case *dnsmessage.AResource:
			addr = netip.AddrFrom4(r.A)
		case *dnsmessage.AAAAResource:
			addr = netip.AddrFrom16(r.AAAA).Unmap()
		}
		if addr.IsValid() && !s.KeepAddr(ctx, name, addr) {
			changed = true
			continue
		}
		answers = append(answers, a)
	}
	m.Answers = answers
	return m, changed
}

func addresses(m dnsmessage.Message, qname dnsmessage.Name) ([]netip.Addr, time.Duration) {
	names := map[string]bool{normalize(qname.String()): true}
	var ttl uint32
	first := true
	use := func(t uint32) {
		if first || t < ttl {
			ttl, first = t, false
		}
	}
	for grown := true; grown; {
		grown = false
		for _, a := range m.Answers {
			if c, ok := a.Body.(*dnsmessage.CNAMEResource); ok && names[normalize(a.Header.Name.String())] {
				if t := normalize(c.CNAME.String()); !names[t] {
					names[t] = true
					use(a.Header.TTL)
					grown = true
				}
			}
		}
	}
	var out []netip.Addr
	for _, a := range m.Answers {
		if !names[normalize(a.Header.Name.String())] {
			continue
		}
		switch r := a.Body.(type) {
		case *dnsmessage.AResource:
			out = append(out, netip.AddrFrom4(r.A))
		case *dnsmessage.AAAAResource:
			out = append(out, netip.AddrFrom16(r.AAAA))
		default:
			continue
		}
		use(a.Header.TTL)
	}
	if len(out) == 0 {
		return nil, 0
	}
	return out, time.Duration(ttl) * time.Second
}

func failure(q dnsmessage.Message, rc dnsmessage.RCode) []byte {
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true, OpCode: q.OpCode,
		RecursionDesired: q.RecursionDesired, RecursionAvailable: true, RCode: rc}, Questions: q.Questions}
	b, _ := m.Pack()
	return b
}

func exchangeTCP(c net.Conn, query []byte) ([]byte, error) {
	b := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(b, uint16(len(query)))
	copy(b[2:], query)
	if _, err := c.Write(b); err != nil {
		return nil, err
	}
	var l [2]byte
	if _, err := io.ReadFull(c, l[:]); err != nil {
		return nil, err
	}
	resp := make([]byte, binary.BigEndian.Uint16(l[:]))
	_, err := io.ReadFull(c, resp)
	return resp, err
}

// ServeUDP answers the datagrams of one UDP flow (one query each) until it
// is idle for a minute or ctx ends.
func (s *Server) ServeUDP(ctx context.Context, c net.Conn) {
	defer c.Close()
	buf := make([]byte, 65535)
	for ctx.Err() == nil {
		c.SetReadDeadline(time.Now().Add(time.Minute))
		n, err := c.Read(buf)
		if err != nil {
			return
		}
		q := append([]byte(nil), buf[:n]...)
		go func() {
			if resp, err := s.ExchangeUDP(ctx, q); err == nil {
				c.Write(resp)
			}
		}()
	}
}

// ServeTCP answers the length-framed queries of one TCP connection.
func (s *Server) ServeTCP(ctx context.Context, c net.Conn) {
	defer c.Close()
	for ctx.Err() == nil {
		c.SetReadDeadline(time.Now().Add(2 * time.Minute))
		var l [2]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return
		}
		q := make([]byte, binary.BigEndian.Uint16(l[:]))
		if _, err := io.ReadFull(c, q); err != nil {
			return
		}
		resp, err := s.Exchange(ctx, q)
		if err != nil {
			return
		}
		out := make([]byte, 2+len(resp))
		binary.BigEndian.PutUint16(out, uint16(len(resp)))
		copy(out[2:], resp)
		if _, err := c.Write(out); err != nil {
			return
		}
	}
}

// ErrNoDial: the server has no upstream dialler.
var ErrNoDial = errors.New("dnssrv: no upstream")
