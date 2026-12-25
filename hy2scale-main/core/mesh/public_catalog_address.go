package mesh

import (
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

func canonicalPublicHost(host string) string {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if addr, err := netip.ParseAddr(host); err == nil && addr.Zone() == "" {
		return addr.Unmap().String()
	}
	if len(host) > 253 {
		return ""
	}
	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return ""
		}
		for _, char := range label {
			if !(char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || char == '-') {
				return ""
			}
		}
	}
	return host
}

func normalizePublicAddress(kind PublicKind, address string) (string, error) {
	address = strings.TrimSpace(address)
	if (kind != PublicNostr && kind != PublicMQTT) || len(address) == 0 || len(address) > 512 || strings.ContainsAny(address, "?#\\\r\n\t ") {
		return "", ErrPublicInvalid
	}
	if kind == PublicMQTT && !strings.Contains(address, "://") {
		address = "mqtts://" + address
	}
	parsed, err := url.Parse(address)
	if err != nil || parsed.User != nil || parsed.Opaque != "" || strings.HasSuffix(parsed.Host, ":") {
		return "", ErrPublicInvalid
	}
	host := canonicalPublicHost(parsed.Hostname())
	if host == "" || strings.HasPrefix(parsed.Host, "[") && !strings.Contains(parsed.Hostname(), ":") || !strings.HasPrefix(parsed.Host, "[") && strings.Count(parsed.Host, ":") > 1 {
		return "", ErrPublicInvalid
	}
	port := parsed.Port()
	defaultPort := "443"
	switch parsed.Scheme {
	case "wss":
		if parsed.Path == "" {
			parsed.Path = "/"
		}
	case "mqtts", "tls":
		if kind != PublicMQTT || parsed.Path != "" {
			return "", ErrPublicInvalid
		}
		parsed.Scheme, defaultPort = "mqtts", "8883"
	default:
		return "", ErrPublicInvalid
	}
	if port == "" {
		port = defaultPort
	}
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil || number == 0 {
		return "", ErrPublicInvalid
	}
	port = strconv.FormatUint(number, 10)
	parsed.Host = net.JoinHostPort(host, port)
	if parsed.Scheme == "wss" && port == defaultPort {
		parsed.Host = host
		if strings.Contains(host, ":") {
			parsed.Host = "[" + host + "]"
		}
	}
	return parsed.String(), nil
}

func publicEndpointHost(endpoint PublicEndpoint) string {
	switch endpoint.Kind {
	case PublicSTUN:
		host, _, _ := net.SplitHostPort(endpoint.Address)
		return canonicalPublicHost(host)
	case PublicMQTT, PublicNostr:
		parsed, err := url.Parse(endpoint.Address)
		if err == nil {
			return canonicalPublicHost(parsed.Hostname())
		}
	}
	return ""
}

// publicOperator approximates who runs a host: its last two labels
// (stun.l.google.com and stun1.l.google.com are one operator).
func publicOperator(host string) string {
	if _, err := netip.ParseAddr(host); err == nil {
		return host
	}
	labels := strings.Split(host, ".")
	if len(labels) > 2 {
		labels = labels[len(labels)-2:]
	}
	return strings.Join(labels, ".")
}
