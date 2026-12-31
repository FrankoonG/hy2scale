package discovery

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// NamedNetwork is a network with the domain its members are found under.
type NamedNetwork struct {
	Network
	ID, Name string
}

// Browser answers DNS queries for services under a network's domain
// ("_ssh._tcp.office") by asking the members by mDNS ("_ssh._tcp.local").
// macOS asks its DNS server for the services of its search domains, and
// so finds what its own mDNS, which leaves the Tun out, does not
// (as an RFC 8766 discovery proxy).
type Browser struct {
	Networks func() []NamedNetwork
	// Send multicasts an mDNS query to a network's members.
	Send func(to NamedNetwork, query []byte)
	// Member names the member with an address ("" for none).
	Member func(in NamedNetwork, addr netip.Addr) string

	mu      sync.Mutex
	waiting map[*wait]struct{}
	cache   map[string]found
}

type wait struct {
	network string
	got     chan heard
}

type heard struct {
	from    netip.Addr
	message *message
}

type found struct {
	at                  time.Time
	answers, additional []record
}

const (
	// browseWait: members answer a shared question within 120 ms, and
	// discovery adds up to 100 ms each way.
	browseWait = 900 * time.Millisecond
	browseTTL  = 10
	maxCached  = 256
	typeSOA    = 6
	typeTXT    = 16
	typeANY    = 255
	rcodeName  = 3
)

// Heard takes a discovery datagram a member of network sent.
func (b *Browser) Heard(network string, from netip.AddrPort, payload []byte) {
	if from.Port() != portMDNS {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.waiting) == 0 {
		return
	}
	m, err := parseMessage(payload)
	if err != nil || m.flags&flagResponse == 0 {
		return
	}
	for w := range b.waiting {
		if w.network == network {
			select {
			case w.got <- heard{from.Addr(), m}:
			default:
			}
		}
	}
}

// Exchange answers a DNS query for the services of a network; false: the
// query is for something else.
func (b *Browser) Exchange(ctx context.Context, query []byte) ([]byte, bool) {
	q, err := parseMessage(query)
	if err != nil || q.flags&(flagResponse|opcodeMask) != 0 || len(q.questions) != 1 || q.questions[0].class != 1 {
		return nil, false
	}
	asked := q.questions[0]
	var network NamedNetwork
	var service name
	for _, one := range b.Networks() {
		domain := name(strings.Split(one.Name, "."))
		if at := len(asked.name) - len(domain); one.Name != "" && at > 0 && asked.name[at:].key() == domain.key() {
			network, service = one, asked.name[:at]
			break
		}
	}
	if !slices.ContainsFunc(service, func(l string) bool { return strings.HasPrefix(l, "_") }) {
		return nil, false
	}
	domain := asked.name[len(service):]
	out := &message{id: q.id, flags: flagResponse | 0x0400 | q.flags&0x0100 | 0x0080, questions: q.questions}
	if len(service) == 3 && service[1:].key() == (name{"_dns-sd", "_udp"}).key() && !strings.HasPrefix(service[0], "_") {
		// which domains to browse: this one too; none is the default one or to register in
		switch strings.ToLower(service[0]) {
		case "b", "lb":
			if asked.kind == typePTR || asked.kind == typeANY {
				out.sections[0] = []record{{name: asked.name, kind: typePTR, class: 1, ttl: askTTL, target: domain, hasTarget: true}}
			}
		default:
			out.flags |= rcodeName
		}
	} else {
		result := b.browse(ctx, network, service, domain, asked)
		out.sections[0], out.sections[2] = result.answers, result.additional
	}
	if len(out.sections[0]) == 0 {
		// how long nothing is nothing
		numbers := make([]byte, 20)
		for i := range 5 {
			numbers[4*i+3] = browseTTL
		}
		soa := append([]byte{0, 0}, numbers...) // both names the root
		out.sections[1] = []record{{name: domain, kind: typeSOA, class: 1, ttl: browseTTL, after: soa}}
	}
	return out.pack(), true
}

func (b *Browser) browse(ctx context.Context, network NamedNetwork, service, domain name, asked question) found {
	key := asked.name.key() + "\x01" + string([]byte{byte(asked.kind >> 8), byte(asked.kind)})
	w := &wait{network: network.ID, got: make(chan heard, 64)}
	b.mu.Lock()
	if hit, ok := b.cache[key]; ok && time.Since(hit.at) < browseTTL*time.Second/2 {
		b.mu.Unlock()
		return hit
	}
	if b.waiting == nil {
		b.waiting = map[*wait]struct{}{}
	}
	b.waiting[w] = struct{}{}
	b.mu.Unlock()
	defer func() { b.mu.Lock(); delete(b.waiting, w); b.mu.Unlock() }()

	local := append(slices.Clone(service), "local")
	b.Send(network, (&message{questions: []question{{name: local, kind: asked.kind, class: 1}}}).pack())
	result := found{at: time.Now()}
	seen := map[string]bool{}
	timer := time.NewTimer(browseWait)
	defer timer.Stop()
collect:
	for {
		select {
		case h := <-w.got:
			b.take(&result, seen, h, network, local, domain, asked)
			// a service of one name is one member's
			if asked.kind != typePTR && len(result.answers) > 0 {
				break collect
			}
		case <-timer.C:
			break collect
		case <-ctx.Done():
			return result
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.cache == nil || len(b.cache) >= maxCached {
		b.cache = map[string]found{}
	}
	b.cache[key] = result
	return result
}

// take adds what a member's answer says about its services, under domain.
func (b *Browser) take(result *found, seen map[string]bool, h heard, network NamedNetwork, local, domain name, asked question) {
	member := b.Member(network, h.from)
	if member == "" {
		return
	}
	under := func(n name) (name, bool) {
		if len(n) < 2 || !strings.EqualFold(n[len(n)-1], "local") {
			return nil, false
		}
		return append(slices.Clone(n[:len(n)-1]), domain...), true
	}
	for s, records := range h.message.sections {
		if s == 1 {
			continue
		}
		for _, rec := range records {
			match := rec.name.key() == local.key() && (rec.kind == asked.kind || asked.kind == typeANY)
			var ok bool
			if rec.name, ok = under(rec.name); !ok || rec.ttl == 0 {
				continue
			}
			switch rec.kind {
			case typePTR:
				rec.target, ok = under(rec.target)
			case typeSRV:
				// whatever the host calls itself, it is this member
				rec.target = append(strings.Split(member, "."), domain...)
			case typeTXT:
				if len(rec.after) == 0 {
					rec.after = []byte{0} // Windows' empty one: no string at all
				}
			default:
				ok = false // the addresses: the member's name has them
			}
			if !ok {
				continue
			}
			rec.class, rec.ttl = 1, browseTTL
			if k := rec.identity(); !seen[k] {
				seen[k] = true
				if match {
					result.answers = append(result.answers, rec)
				} else if rec.kind != typePTR {
					result.additional = append(result.additional, rec)
				}
			}
		}
	}
}
