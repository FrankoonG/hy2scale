package engine

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/FrankoonG/hy2scale/core/policy"
	"github.com/FrankoonG/hy2scale/core/proto"
)

// Gateway is one node the client joins by node access (invisible access):
// it logs in with a user's credentials of that node and never registers.
type Gateway struct {
	// Name: the node's name, the first element of every path through it.
	Name string `yaml:"name" json:"name"`
	// Addrs: hy2 addresses ("host:port"). The first is dialled first; the
	// others are tried in order when it fails.
	Addrs []string `yaml:"addrs" json:"addrs"`
	// HopInterval: seconds between port hops for an address with several
	// ports ("host:5565,44000-45000"); 0 = 30, at least 5.
	HopInterval int          `yaml:"hop_interval,omitempty" json:"hop_interval,omitempty"`
	Punch       *PunchConfig `yaml:"punch,omitempty" json:"punch,omitempty"`
	// Password: the user's password on that node.
	Password string `yaml:"password" json:"password"`
	// TLS: SNI (default: the dialled host; none for an IP address),
	// Insecure (accept any certificate),
	// CA (PEM, pins the node's certificate authority).
	SNI      string `yaml:"sni,omitempty" json:"sni,omitempty"`
	Insecure bool   `yaml:"insecure,omitempty" json:"insecure,omitempty"`
	CA       string `yaml:"ca,omitempty" json:"ca,omitempty"`
	// Cert: the SHA-256 (hex) of the only certificate taken from the node,
	// checked with Insecure too ("" = any the settings above allow).
	Cert string `yaml:"cert,omitempty" json:"cert,omitempty"`
	// Contact: what the node is met with over public services when nothing
	// else leads to it; the node gives it. A secret like the password.
	Contact *proto.PunchContact `yaml:"contact,omitempty" json:"contact,omitempty"`
	// MaxTx, MaxRx: Brutal rates in bytes/s for this device's upload and
	// download on this gateway's connection. 0 (not set) sends none for
	// that direction: hysteria then uses BBR there, as on hy2scale nodes.
	MaxTx uint64 `yaml:"max_tx,omitempty" json:"max_tx,omitempty"`
	MaxRx uint64 `yaml:"max_rx,omitempty" json:"max_rx,omitempty"`
	// BBRProfile: the BBR profile of this device's upload when it is not
	// sent with Brutal ("" = the device's, Config.BBRProfile).
	BBRProfile string `yaml:"bbr_profile,omitempty" json:"bbr_profile,omitempty"`
	// Disabled: configured but not joined.
	Disabled bool `yaml:"disabled,omitempty" json:"disabled,omitempty"`
	// Obfs: the Salamander password of a plain Hysteria 2 server ("" =
	// none). Whether an entry is a hy2scale node or a plain server is
	// found out when it connects (GatewayStatus.Native).
	Obfs string `yaml:"obfs,omitempty" json:"obfs,omitempty"`
}

// ValidBBRProfile: a BBR profile name hysteria knows ("" = the default).
func ValidBBRProfile(p string) bool {
	switch p {
	case "", "standard", "conservative", "aggressive":
		return true
	}
	return false
}

// BBRProfileFor is the BBR profile g's connection sends with where it
// does not send with Brutal: the gateway's own, else this device's.
func (c *Config) BBRProfileFor(g Gateway) string {
	if g.BBRProfile != "" {
		return g.BBRProfile
	}
	return c.BBRProfile
}

// PunchConfig enables a punched connection after direct addresses fail.
type PunchConfig struct {
	// Signal lists mesh paths ending at the gateway, in fallback order.
	Signal []string `yaml:"signal" json:"signal"`
	// Family is "ipv4", "ipv6", or empty for both.
	Family    string `yaml:"family,omitempty" json:"family,omitempty"`
	NoPortMap bool   `yaml:"no_port_map,omitempty" json:"no_port_map,omitempty"`
	// NoBirthday turns off the many-socket method for a random-port NAT.
	NoBirthday bool `yaml:"no_birthday,omitempty" json:"no_birthday,omitempty"`
}

// Config is the engine's configuration.
type Config struct {
	// Name: this device's name, shown to the gateways' operators.
	Name string `yaml:"name" json:"name"`
	// Instance: a stable random id of this installation, this device's
	// identity in the node tree (the self of the nested rules). It never
	// appears in paths. (The device id a gateway counts is core's own
	// per-process instance, sent in the hello.)
	Instance string        `yaml:"instance" json:"instance"`
	Gateways []Gateway     `yaml:"gateways" json:"gateways"`
	Capture  CaptureConfig `yaml:"capture" json:"capture"`
	// Nested: no longer used. The client takes what each gateway nests
	// (every path is nested here, node.TreeConfig.NestAll); the field is
	// still read so older configurations load, and dropped when saved.
	Nested []string `yaml:"nested,omitempty" json:"nested,omitempty"`
	// PunchSeed: 32 random bytes (hex), what this device signs with towards
	// gateways met over public services (Gateway.Contact). A secret.
	PunchSeed string `yaml:"punch_seed,omitempty" json:"punch_seed,omitempty"`
	// DisabledPaths: peer paths never used.
	DisabledPaths []string `yaml:"disabled_paths,omitempty" json:"disabled_paths,omitempty"`
	// Policy: the rules, hy2scale's policy model unchanged. Its sets and
	// direct entry are the default rule group, Groups the other ones; the
	// rule mode uses one of them (Capture.Group). Its other settings
	// (system, depth) hold for every group. nil: every flow takes the
	// default route.
	Policy *policy.Config `yaml:"policy,omitempty" json:"policy,omitempty"`
	// RuleGroups: where the other rule groups were up to 1.0.0-rc.4, still
	// read: Upgrade moves them into Policy.Groups.
	RuleGroups []policy.Group `yaml:"rule_groups,omitempty" json:"rule_groups,omitempty"`
	// GeoIP: MaxMind-format databases (.mmdb: city, country, asn) for the
	// dst_geo / dst_asn conditions. None: those conditions never hold, as
	// in hy2scale without a database.
	GeoIP []string `yaml:"geoip,omitempty" json:"geoip,omitempty"`
	// DNSUpstreams: resolvers the exit engine uses for names resolved on
	// this device ("" = its defaults).
	DNSUpstreams string        `yaml:"dns_upstreams,omitempty" json:"dns_upstreams,omitempty"`
	DNS          *DNSConfig    `yaml:"dns,omitempty" json:"dns,omitempty"`
	Proxy        *ProxyConfig  `yaml:"proxy,omitempty" json:"proxy,omitempty"`
	PacketRoutes []PacketRoute `yaml:"packet_routes,omitempty" json:"packet_routes,omitempty"`
	// BBRProfile: the BBR profile this device sends with on every gateway
	// connection not sent with Brutal and without a profile of its own
	// ("" = standard).
	BBRProfile string `yaml:"bbr_profile,omitempty" json:"bbr_profile,omitempty"`
}

type PacketRoute struct {
	Prefix  netip.Prefix `yaml:"prefix" json:"prefix"`
	Gateway string       `yaml:"gateway" json:"gateway"`
	Exit    string       `yaml:"exit" json:"exit"`
}

type ProxyConfig struct {
	Listen string `yaml:"listen" json:"listen"`
}

func (c *ProxyConfig) Address() string {
	if c == nil {
		return ""
	}
	return c.Listen
}

// DNSConfig controls DNS interception while capture is on.
type DNSConfig struct {
	BlockDoH *bool `yaml:"block_doh,omitempty" json:"block_doh,omitempty"`
	// Remote: resolvers queried through the exit in the exit mode
	// ("ip[:port]", comma separated; "" = well-known public ones).
	Remote string `yaml:"remote,omitempty" json:"remote,omitempty"`
}

// BlockDoHEnabled defaults to true, including for older configurations.
func (c *DNSConfig) BlockDoHEnabled() bool {
	return c == nil || c.BlockDoH == nil || *c.BlockDoH
}

// Validate checks what the engine relies on.
func (c *Config) Validate() error {
	if err := c.Capture.Validate(); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	if listen := c.Proxy.Address(); listen != "" {
		endpoint, err := netip.ParseAddrPort(listen)
		if err != nil || endpoint.Port() == 0 || endpoint.Addr().Zone() != "" || !endpoint.Addr().Unmap().IsLoopback() {
			return errors.New("config: proxy.listen must be a loopback IP and nonzero port")
		}
	}
	if c.Instance == "" {
		return errors.New("config: instance is empty")
	}
	if !ValidBBRProfile(c.BBRProfile) {
		return fmt.Errorf("config: unknown BBR profile %q", c.BBRProfile)
	}
	seen := map[string]bool{}
	for i, g := range c.Gateways {
		switch {
		case g.Name == "":
			return fmt.Errorf("config: gateway %d: name is empty", i)
		case strings.Contains(g.Name, "/"):
			return fmt.Errorf("config: gateway %q: name contains /", g.Name)
		case seen[g.Name]:
			return fmt.Errorf("config: gateway %q: duplicate name", g.Name)
		case len(g.Addrs) == 0 && g.Punch == nil && !g.Contact.Usable():
			return fmt.Errorf("config: gateway %q: no address", g.Name)
		case g.HopInterval != 0 && g.HopInterval < 5:
			return fmt.Errorf("config: gateway %q: hop interval must be at least 5 seconds", g.Name)
		case g.Cert != "" && !validCert(g.Cert):
			return fmt.Errorf("config: gateway %q: cert must be a SHA-256 in hex", g.Name)
		case !ValidBBRProfile(g.BBRProfile):
			return fmt.Errorf("config: gateway %q: unknown BBR profile %q", g.Name, g.BBRProfile)
		case g.Obfs != "" && g.Punch != nil:
			return fmt.Errorf("config: gateway %q: an obfuscated server is not punched", g.Name)
		case g.Obfs != "" && len(g.Obfs) < SalamanderMinLen:
			return fmt.Errorf("config: gateway %q: obfs password must be at least %d bytes", g.Name, SalamanderMinLen)
		}
		seen[g.Name] = true
	}
	prefixes := map[netip.Prefix]bool{}
	for _, route := range c.PacketRoutes {
		switch {
		case !route.Prefix.IsValid() || route.Prefix != route.Prefix.Masked() || route.Prefix.Addr().Is4In6():
			return fmt.Errorf("config: packet route %s: expected a canonical IPv4 or IPv6 prefix", route.Prefix)
		case prefixes[route.Prefix]:
			return fmt.Errorf("config: packet route %s: duplicate prefix", route.Prefix)
		case !seen[route.Gateway]:
			return fmt.Errorf("config: packet route %s: unknown first-hop gateway %q", route.Prefix, route.Gateway)
		case strings.TrimSpace(route.Exit) == "" || strings.Contains(route.Exit, "/"):
			return fmt.Errorf("config: packet route %s: expected a named packet exit", route.Prefix)
		}
		prefixes[route.Prefix] = true
	}
	for _, u := range strings.Split(c.DNSUpstreams, ",") {
		if u = strings.TrimSpace(u); u == "" {
			continue
		}
		host := u
		if h, _, err := net.SplitHostPort(u); err == nil {
			host = h
		}
		// an upstream named by a host name would be resolved through the
		// client's own DNS, which forwards to the upstream: a loop
		if _, err := netip.ParseAddr(host); err != nil {
			return fmt.Errorf("config: dns upstream %q: must be an IP address", u)
		}
	}
	if c.Policy != nil {
		if err := validatePolicy(c.Policy); err != nil {
			return fmt.Errorf("config: policy: %w", err)
		}
	}
	if len(c.RuleGroups) > 0 {
		return errors.New("config: rule_groups: not upgraded (Config.Upgrade)")
	}
	if c.Capture.Group != "" && c.GroupRules(c.Capture.Group) == nil {
		return fmt.Errorf("config: capture: unknown rule group %q", c.Capture.Group)
	}
	return nil
}

func validCert(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == 32
}

func validatePolicy(p *policy.Config) error {
	if err := p.Validate(); err != nil {
		return err
	}
	for _, id := range p.GroupIDs() {
		for _, set := range p.Group(id).Policies {
			if err := validateMemberTerminals(set.Rules, set.Default); err != nil {
				return fmt.Errorf("policy %q: %w", set.ID, err)
			}
		}
	}
	return nil
}
