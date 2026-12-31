// Package platform is the operating-system side of the client: the TUN
// device, the routes and DNS settings that send traffic into it, and the
// socket option that keeps the client's own traffic out of it.
//
// The engine describes the state it wants (Config); the platform makes the
// system match it and reports what it had to change. Kernel state can be
// changed or removed by others at any time, so Apply always compares with
// the state read back from the system, never with what it believes it
// installed, and the engine calls it again on every Event and periodically.
//
// Implementations: darwin (utun, PF_ROUTE, SystemConfiguration, pf) and
// windows (wintun, iphlpapi, WFP). Both must build with CGO_ENABLED=0.
package platform

import (
	"context"
	"errors"
	"net/netip"
	"syscall"
)

// ErrUnsupported: the operation is not available on this platform.
var ErrUnsupported = errors.New("platform: not supported")

// Tun is an L3 device owned by this process. Packets are raw IPv4 or IPv6
// datagrams without any platform header. Closing it removes the device and
// every route bound to it.
type Tun interface {
	// Name is the system interface name (utun4, "hy2scale").
	Name() string
	// Index is the system interface index.
	Index() int
	MTU() int
	// Read reads one packet into b and returns its length. It blocks until a
	// packet arrives or the device is closed (then it returns an error).
	Read(b []byte) (int, error)
	// Write sends one packet to the system.
	Write(b []byte) error
	Close() error
}

// Config is the system state the engine wants for one Tun.
type Config struct {
	// MTU of the Tun (0 = keep what OpenTun set).
	MTU int
	// Addrs: the Tun's own addresses with their prefix lengths.
	Addrs []netip.Prefix
	// Routes: destinations sent into the Tun (the capture set). Order does
	// not matter; overlapping prefixes are allowed.
	Routes []netip.Prefix
	// DNS: resolvers to install as the system's resolvers while the Tun is
	// up (empty = leave the system DNS alone).
	DNS []netip.Addr
	// DNSDomains: when set, DNS applies only to these domains (and their
	// subdomains) instead of all queries.
	DNSDomains []string
	// DNSSearch: domains the system tries for a name typed without a dot.
	DNSSearch []string
	// BlockOtherDNS: drop DNS queries (port 53, TCP and UDP) to any
	// resolver other than DNS, so that no interface's resolver bypasses
	// ours (Windows sends a query to every interface's resolver). Only
	// meaningful with DNS set and DNSDomains empty; ignored where
	// Capabilities().BlockOtherDNS is false.
	BlockOtherDNS bool
}

// Capabilities says which optional parts of Config a platform supports.
type Capabilities struct {
	BlockOtherDNS bool
}

// Report describes changes Apply made and route shadows it did not change.
type Report struct {
	AddedRoutes, RemovedRoutes []netip.Prefix
	// Shadowed lists distinct foreign route prefixes strictly inside a
	// configured capture prefix, excluding system and local-link routes.
	Shadowed                 []netip.Prefix
	AddedAddrs, RemovedAddrs []netip.Prefix
	DNSChanged               bool
	FirewallChanged          bool
	// InterfaceChanged: the Tun itself had drifted (down, MTU, metric,
	// interface options) and was restored.
	InterfaceChanged bool
	// InterfaceRecovered reports that the Wintun session was replaced since
	// the last Apply.
	InterfaceRecovered bool
}

// Empty reports whether Apply made no changes and detected no route shadows.
func (r Report) Empty() bool {
	return len(r.AddedRoutes) == 0 && len(r.RemovedRoutes) == 0 &&
		len(r.Shadowed) == 0 &&
		len(r.AddedAddrs) == 0 && len(r.RemovedAddrs) == 0 &&
		!r.DNSChanged && !r.FirewallChanged && !r.InterfaceChanged && !r.InterfaceRecovered
}

// EventKind is the kind of system change an Event reports.
type EventKind int

const (
	EventRoute     EventKind = iota // a route was added, removed or changed
	EventAddress                    // an interface address changed
	EventInterface                  // an interface appeared, went away, went up or down
	EventDNS                        // the system DNS configuration changed
	EventDefault                    // the default route's interface changed
)

// Event is one system change. Events may be coalesced and may be spurious;
// they only tell the engine to look again.
type Event struct {
	Kind   EventKind
	Detail string // free text for logs
}

// Uplink is the physical interface the default route currently uses.
type Uplink struct {
	Name  string
	Index int
	// V4, V6: whether the uplink has a default route for the family.
	V4, V6 bool
}

// Platform is one operating system's implementation.
type Platform interface {
	// OpenTun creates a Tun. name is a hint (darwin chooses utunN itself).
	OpenTun(name string, mtu int) (Tun, error)
	// Apply makes the system match c for t and reports what it changed.
	// It reads the actual state first and only changes the difference;
	// calling it again with the same c is cheap and changes nothing when
	// nothing was disturbed. It applies as much as it can: every failure
	// is returned, joined (errors.Join); the Report lists what did change.
	// A route wanted for t that exists on another interface is an error
	// for that route, not a takeover.
	Apply(t Tun, c Config) (Report, error)
	// Release removes every system change Apply made for t except what
	// closing t removes by itself (DNS, firewall). Closing t also
	// releases.
	Release(t Tun) error
	// Capabilities reports the optional parts of Config supported here.
	Capabilities() Capabilities
	// UplinkDNS reports the resolvers the system used before this client
	// installed its own (the uplink's own resolvers), as addresses.
	// Never the client's own DNS addresses.
	UplinkDNS() ([]netip.Addr, error)
	// Uplink reports the current physical default interface.
	Uplink() (Uplink, error)
	// BypassControl returns a socket Control function that binds a socket
	// to the current uplink, so its traffic never enters a Tun. It looks
	// up the uplink at each call.
	BypassControl() func(network, address string, c syscall.RawConn) error
	// Watch delivers system changes until ctx ends.
	Watch(ctx context.Context) (<-chan Event, error)
	// FlushDNSCache clears the system resolver cache.
	FlushDNSCache() error
}
