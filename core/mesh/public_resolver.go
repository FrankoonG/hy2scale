package mesh

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	mathrand "math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// DoHResolver resolves the names of public services with DNS over HTTPS
// (RFC 8484) to resolvers addressed by IP, so neither the system resolver nor
// an on-path injector chooses the answer: the TLS certificate of the
// resolver's IP is checked. With no endpoints it uses well-known public
// resolvers. They are asked in a random order, those lately found silent
// last; the next one is asked when one fails or has not answered for 0.7 to
// 1 s, and the first answer counts: as a rule one resolver sees a name.
// Queries are padded to 128-byte blocks
// (RFC 8467), so a name's length does not show in the record sizes; answers
// are cached for their TTL. When no DoH resolver answers, resolution fails:
// a relay or STUN name is not looked up in a resolver that may be polluted.
func DoHResolver(endpoints ...string) PublicResolver {
	if len(endpoints) == 0 {
		endpoints = []string{"https://1.1.1.1/dns-query", "https://9.9.9.9/dns-query", "https://8.8.8.8/dns-query",
			"https://[2606:4700:4700::1111]/dns-query"}
	}
	client := &http.Client{
		Timeout: dohTimeout,
		Transport: &http.Transport{
			Proxy:               nil,
			DialContext:         (&net.Dialer{Control: publicControl}).DialContext,
			TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
			MaxIdleConns:        4,
			IdleConnTimeout:     time.Minute,
			TLSHandshakeTimeout: dohTimeout,
			ForceAttemptHTTP2:   true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	drop := client.CloseIdleConnections
	dropResolver.Store(&drop)
	cache := &dohCache{entries: make(map[dohKey]dohEntry), silent: make(map[string]time.Time)}
	return func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		var types []uint16
		switch network {
		case "ip4":
			types = []uint16{1}
		case "ip6":
			types = []uint16{28}
		default:
			types = []uint16{1, 28}
		}
		ordered := cache.order(endpoints, time.Now()) // one for both types: they go to the same resolver
		found := make([][]netip.Addr, len(types))
		failed := make([]error, len(types))
		var wait sync.WaitGroup
		for index, kind := range types {
			wait.Go(func() {
				found[index], failed[index] = cache.resolve(ctx, client, ordered, strings.ToLower(strings.TrimSuffix(host, ".")), kind)
			})
		}
		wait.Wait()
		addrs := slices.Concat(found...)
		errs := slices.DeleteFunc(failed, func(err error) bool { return err == nil })
		if len(addrs) != 0 {
			return addrs, nil
		}
		if len(errs) == len(types) {
			return nil, errors.Join(errs...)
		}
		return nil, errors.New("no address for " + host)
	}
}

const (
	dohTimeout = 4 * time.Second
	// no answer for dohHedge (and up to dohJitter more, so that the
	// connections keep no fixed rhythm): the next resolver is asked too. A
	// new connection to a far one takes some 3 round trips.
	dohHedge    = 700 * time.Millisecond
	dohJitter   = 300 * time.Millisecond
	dohSilent   = 10 * time.Minute // a resolver that failed or was overtaken is asked last
	dohMaxBody  = 64 << 10
	dohMinTTL   = time.Minute
	dohMaxTTL   = time.Hour
	dohMaxCache = 256
	dohBlock    = 128 // RFC 8467: queries padded to a multiple of this
)

type dohKey struct {
	host string
	kind uint16
}

type dohEntry struct {
	addrs   []netip.Addr
	expires time.Time
}

type dohCache struct {
	mu      sync.Mutex
	entries map[dohKey]dohEntry
	silent  map[string]time.Time // endpoint → until when it is asked last
}

// order: the endpoints in a random order, the silent ones last.
func (cache *dohCache) order(endpoints []string, now time.Time) []string {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	var first, last []string
	for _, index := range mathrand.Perm(len(endpoints)) {
		if endpoint := endpoints[index]; now.Before(cache.silent[endpoint]) {
			last = append(last, endpoint)
		} else {
			first = append(first, endpoint)
		}
	}
	return append(first, last...)
}

// ask asks the endpoints in their order, the next one as soon as one fails
// or none has answered for dohHedge; the first answer counts.
func (cache *dohCache) ask(ctx context.Context, client *http.Client, endpoints []string, host string, kind uint16) ([]netip.Addr, time.Duration, error) {
	type answer struct {
		endpoint string
		addrs    []netip.Addr
		ttl      time.Duration
		err      error
	}
	asking, stop := context.WithCancel(ctx)
	defer stop()
	answers := make(chan answer, len(endpoints))
	waiting := make(map[string]time.Time) // asked, no answer yet: since when
	note := func(endpoint string, silent bool) {
		cache.mu.Lock()
		defer cache.mu.Unlock()
		if silent {
			cache.silent[endpoint] = time.Now().Add(dohSilent)
		} else {
			delete(cache.silent, endpoint)
		}
	}
	hedge := time.NewTimer(time.Hour) // set with each question
	defer hedge.Stop()
	next := slices.Clone(endpoints)
	var errs []error
	for {
		if len(next) != 0 {
			endpoint := next[0]
			next = next[1:]
			waiting[endpoint] = time.Now()
			go func() {
				addrs, ttl, err := dohQuery(asking, client, endpoint, host, kind)
				answers <- answer{endpoint, addrs, ttl, err}
			}()
		}
		hedge.Reset(dohHedge + mathrand.N(dohJitter))
		for again := true; again; {
			var due <-chan time.Time
			if len(next) != 0 {
				due = hedge.C
			}
			select {
			case <-ctx.Done():
				return nil, 0, errors.Join(append(errs, ctx.Err())...)
			case <-due:
				again = false
			case got := <-answers:
				took := time.Since(waiting[got.endpoint])
				delete(waiting, got.endpoint)
				if got.err == nil {
					note(got.endpoint, false)
					for endpoint, since := range waiting {
						// overtaken; one asked for less time than the answer
						// took may only be as far away
						if time.Since(since) >= max(dohHedge, took) {
							note(endpoint, true)
						}
					}
					return got.addrs, got.ttl, nil
				}
				if ctx.Err() == nil {
					note(got.endpoint, true)
					// the next question does not wait on the same dead connection
					client.CloseIdleConnections()
				}
				errs = append(errs, got.err)
				if len(next) != 0 {
					again = false
				} else if len(waiting) == 0 {
					return nil, 0, errors.Join(errs...)
				}
			}
		}
	}
}

func (cache *dohCache) resolve(ctx context.Context, client *http.Client, endpoints []string, host string, kind uint16) ([]netip.Addr, error) {
	key := dohKey{host, kind}
	now := time.Now()
	cache.mu.Lock()
	if entry, ok := cache.entries[key]; ok && now.Before(entry.expires) {
		cache.mu.Unlock()
		return entry.addrs, nil
	}
	cache.mu.Unlock()
	addrs, ttl, err := cache.ask(ctx, client, endpoints, host, kind)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 && kind == 1 {
		ttl = dohMinTTL // one resolver's wrong "no such name" is not kept for an hour
	}
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if len(cache.entries) >= dohMaxCache {
		for item, entry := range cache.entries {
			if now.After(entry.expires) || len(cache.entries) >= dohMaxCache {
				delete(cache.entries, item)
			}
		}
	}
	cache.entries[key] = dohEntry{addrs: addrs, expires: now.Add(min(max(ttl, dohMinTTL), dohMaxTTL))}
	return addrs, nil
}

func dohQuery(ctx context.Context, client *http.Client, endpoint, host string, kind uint16) ([]netip.Addr, time.Duration, error) {
	query, err := dnsQuery(host, kind)
	if err != nil {
		return nil, 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, dohTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(query))
	if err != nil {
		return nil, 0, err
	}
	request.Header.Set("Content-Type", "application/dns-message")
	request.Header.Set("Accept", "application/dns-message")
	response, err := client.Do(request)
	if err != nil {
		return nil, 0, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, 0, errors.New("DoH status " + response.Status)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, dohMaxBody))
	if err != nil {
		return nil, 0, err
	}
	return dnsAnswers(body, kind)
}

// dnsQuery: a recursive query for host (ID 0, as RFC 8484 suggests) with an
// EDNS(0) OPT record whose Padding option fills the message to a multiple of
// dohBlock bytes.
func dnsQuery(host string, kind uint16) ([]byte, error) {
	host = strings.TrimSuffix(host, ".")
	message := []byte{0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1}
	if host == "" || len(host) > 253 {
		return nil, errors.New("invalid name")
	}
	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil, errors.New("invalid name")
		}
		message = append(append(message, byte(len(label))), label...)
	}
	message = append(message, 0)
	message = binary.BigEndian.AppendUint16(message, kind)
	message = binary.BigEndian.AppendUint16(message, 1)
	// OPT: root name, type 41, UDP size 1232, no extended flags, then the
	// Padding option (code 12)
	const optFixed = 1 + 2 + 2 + 4 + 2 + 4
	padding := (dohBlock - (len(message)+optFixed)%dohBlock) % dohBlock
	message = append(message, 0)
	message = binary.BigEndian.AppendUint16(message, 41)
	message = binary.BigEndian.AppendUint16(message, 1232)
	message = binary.BigEndian.AppendUint32(message, 0)
	message = binary.BigEndian.AppendUint16(message, uint16(4+padding))
	message = binary.BigEndian.AppendUint16(message, 12)
	message = binary.BigEndian.AppendUint16(message, uint16(padding))
	return append(message, make([]byte, padding)...), nil
}

var errDNSMessage = errors.New("invalid DNS answer")

// dnsSkipName skips a (possibly compressed) name at offset.
func dnsSkipName(message []byte, offset int) (int, error) {
	for offset < len(message) {
		size := int(message[offset])
		switch {
		case size == 0:
			return offset + 1, nil
		case size&0xc0 == 0xc0:
			return offset + 2, nil
		case size&0xc0 != 0:
			return 0, errDNSMessage
		}
		offset += 1 + size
	}
	return 0, errDNSMessage
}

// dnsAnswers: the addresses of type kind among the answers of a response,
// and the least TTL among them.
func dnsAnswers(message []byte, kind uint16) ([]netip.Addr, time.Duration, error) {
	if len(message) < 12 || message[2]&0x80 == 0 {
		return nil, 0, errDNSMessage
	}
	if code := message[3] & 0x0f; code != 0 && code != 3 {
		return nil, 0, errors.New("DNS answer code " + string(rune('0'+code)))
	}
	questions, answers := int(binary.BigEndian.Uint16(message[4:])), int(binary.BigEndian.Uint16(message[6:]))
	offset := 12
	var err error
	for range questions {
		if offset, err = dnsSkipName(message, offset); err != nil || offset+4 > len(message) {
			return nil, 0, errDNSMessage
		}
		offset += 4
	}
	var addrs []netip.Addr
	ttl := dohMaxTTL
	for range answers {
		if offset, err = dnsSkipName(message, offset); err != nil || offset+10 > len(message) {
			return nil, 0, errDNSMessage
		}
		recordType := binary.BigEndian.Uint16(message[offset:])
		recordTTL := time.Duration(binary.BigEndian.Uint32(message[offset+4:])) * time.Second
		size := int(binary.BigEndian.Uint16(message[offset+8:]))
		offset += 10
		if offset+size > len(message) {
			return nil, 0, errDNSMessage
		}
		if recordType == kind && (kind == 1 && size == 4 || kind == 28 && size == 16) {
			if addr, ok := netip.AddrFromSlice(message[offset : offset+size]); ok {
				addrs = append(addrs, addr.Unmap())
				ttl = min(ttl, recordTTL)
			}
		}
		offset += size
	}
	return addrs, ttl, nil
}

// DialPublic dials a TCP address of a public service (a list mirror, a
// relay), resolving its name with the public resolver (SetPublicResolver):
// for an http.Transport's DialContext.
func DialPublic(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	return dialPublicTCP(ctx, host, port)
}
