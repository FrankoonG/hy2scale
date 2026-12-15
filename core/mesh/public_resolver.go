package mesh

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

// DoHResolver resolves the names of public services with DNS over HTTPS
// (RFC 8484) to resolvers addressed by IP, so neither the system resolver nor
// an on-path injector chooses the answer: the TLS certificate of the
// resolver's IP is checked. With no endpoints it uses well-known public
// resolvers. When every DoH resolver fails (blocked), it falls back to the
// system resolver, as a device without DoH would; SetPublicResolver(nil)
// keeps the system resolver only.
func DoHResolver(endpoints ...string) PublicResolver {
	if len(endpoints) == 0 {
		endpoints = []string{"https://1.1.1.1/dns-query", "https://9.9.9.9/dns-query", "https://8.8.8.8/dns-query",
			"https://[2606:4700:4700::1111]/dns-query"}
	}
	client := &http.Client{
		Timeout: dohTimeout,
		Transport: &http.Transport{
			Proxy:               nil,
			TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
			MaxIdleConns:        4,
			IdleConnTimeout:     time.Minute,
			TLSHandshakeTimeout: dohTimeout,
			ForceAttemptHTTP2:   true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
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
		var errs []error
		for _, endpoint := range endpoints {
			var addrs []netip.Addr
			answered := false
			for _, kind := range types {
				found, err := dohQuery(ctx, client, endpoint, host, kind)
				if err != nil {
					errs = append(errs, err)
					continue
				}
				answered = true
				addrs = append(addrs, found...)
			}
			if answered {
				if len(addrs) == 0 {
					return nil, errors.New("no address for " + host)
				}
				return addrs, nil
			}
			if ctx.Err() != nil {
				break
			}
		}
		if ctx.Err() == nil {
			return net.DefaultResolver.LookupNetIP(ctx, network, host)
		}
		return nil, errors.Join(errs...)
	}
}

const (
	dohTimeout = 4 * time.Second
	dohMaxBody = 64 << 10
)

func dohQuery(ctx context.Context, client *http.Client, endpoint, host string, kind uint16) ([]netip.Addr, error) {
	query, err := dnsQuery(host, kind)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, dohTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(query))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/dns-message")
	request.Header.Set("Accept", "application/dns-message")
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, errors.New("DoH status " + response.Status)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, dohMaxBody))
	if err != nil {
		return nil, err
	}
	return dnsAnswers(body, kind)
}

// dnsQuery: a recursive query for host (ID 0, as RFC 8484 suggests).
func dnsQuery(host string, kind uint16) ([]byte, error) {
	host = strings.TrimSuffix(host, ".")
	message := []byte{0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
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
	return binary.BigEndian.AppendUint16(message, 1), nil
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

// dnsAnswers: the addresses of type kind among the answers of a response.
func dnsAnswers(message []byte, kind uint16) ([]netip.Addr, error) {
	if len(message) < 12 || message[2]&0x80 == 0 {
		return nil, errDNSMessage
	}
	if code := message[3] & 0x0f; code != 0 && code != 3 {
		return nil, errors.New("DNS answer code " + string(rune('0'+code)))
	}
	questions, answers := int(binary.BigEndian.Uint16(message[4:])), int(binary.BigEndian.Uint16(message[6:]))
	offset := 12
	var err error
	for range questions {
		if offset, err = dnsSkipName(message, offset); err != nil || offset+4 > len(message) {
			return nil, errDNSMessage
		}
		offset += 4
	}
	var addrs []netip.Addr
	for range answers {
		if offset, err = dnsSkipName(message, offset); err != nil || offset+10 > len(message) {
			return nil, errDNSMessage
		}
		recordType := binary.BigEndian.Uint16(message[offset:])
		size := int(binary.BigEndian.Uint16(message[offset+8:]))
		offset += 10
		if offset+size > len(message) {
			return nil, errDNSMessage
		}
		if recordType == kind && (kind == 1 && size == 4 || kind == 28 && size == 16) {
			if addr, ok := netip.AddrFromSlice(message[offset : offset+size]); ok {
				addrs = append(addrs, addr.Unmap())
			}
		}
		offset += size
	}
	return addrs, nil
}
