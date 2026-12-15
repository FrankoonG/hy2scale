//go:build windows

package exitdns

import "net/netip"

// SystemUpstreams: none known here; the application supplies its resolvers
// (Forwarder.Upstreams).
func SystemUpstreams() []netip.AddrPort { return nil }
