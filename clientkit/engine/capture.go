package engine

import (
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/FrankoonG/hy2scale/core/policy"
	"github.com/FrankoonG/hy2scale/core/proto"
	"github.com/FrankoonG/hy2scale/clientkit/overlay"
)

const (
	CaptureRule   = "rule"
	CaptureGlobal = "global"
	ScopeDynamic  = "dynamic"
	ScopeAll      = "all"
	ScopeMembers  = "members"
	LANDirect     = "direct"
	LANExit       = "exit"
)

type CaptureConfig struct {
	Mode  string   `yaml:"mode" json:"mode"`
	Scope string   `yaml:"scope" json:"scope"`
	Exit  []string `yaml:"exit,omitempty" json:"exit,omitempty"`
	LAN   string   `yaml:"lan" json:"lan"`
	// Group: the rule group the rule mode uses (Config.Policy.Groups); "" =
	// the default group, the rules at the root (Config.Policy).
	Group string `yaml:"group,omitempty" json:"group,omitempty"`
}

func (capture CaptureConfig) Defaults() CaptureConfig {
	if capture.Mode == "" {
		capture.Mode = CaptureRule
	}
	if capture.Scope == "" {
		capture.Scope = ScopeDynamic
	}
	if capture.LAN == "" {
		capture.LAN = LANDirect
	}
	return capture
}

// FullCapture reports whether every flow is captured: the global mode, or
// the full scope of the rule mode while there are rules in effect. Without
// rules the rule mode carries the member networks only, whatever its scope.
func (c *Config) FullCapture() bool {
	capture := c.Capture.Defaults()
	return capture.Mode == CaptureGlobal || capture.Scope == ScopeAll && c.RulesActive()
}

// EffectiveScope is the rule mode's scope in effect: the member networks
// only without rules, whatever the scope chosen.
func (c *Config) EffectiveScope() string {
	if !c.RulesActive() {
		return ScopeMembers
	}
	return c.Capture.Defaults().Scope
}

// MembersOnly reports whether the rule mode takes over nothing but the
// member networks: no rules in effect, or the members scope chosen while
// there are (the rules still decide what comes in, nothing more is drawn).
func (c *Config) MembersOnly() bool {
	capture := c.Capture.Defaults()
	return capture.Mode == CaptureRule && (capture.Scope == ScopeMembers || !c.RulesActive())
}

// RulesActive reports whether the rules can send a flow anywhere but the
// default route: the chosen group's primary policy set has an enabled
// rule or an end of its own.
func (c *Config) RulesActive() bool {
	p := c.ActivePolicy()
	if p == nil || p.Direct == "" {
		return false
	}
	for _, set := range p.Policies {
		if set.ID != p.Direct {
			continue
		}
		if set.Default != nil && set.Default.Type != policy.TermDefault {
			return true
		}
		for _, rule := range set.Rules {
			if rule.Enabled {
				return true
			}
		}
		return false
	}
	return false
}

func (capture CaptureConfig) Validate() error {
	capture = capture.Defaults()
	switch {
	case capture.Mode != CaptureRule && capture.Mode != CaptureGlobal:
		return fmt.Errorf("capture.mode: unknown mode %q", capture.Mode)
	case capture.Scope != ScopeDynamic && capture.Scope != ScopeAll && capture.Scope != ScopeMembers:
		return fmt.Errorf("capture.scope: unknown scope %q", capture.Scope)
	case capture.LAN != LANDirect && capture.LAN != LANExit:
		return fmt.Errorf("capture.lan: unknown mode %q", capture.LAN)
	case capture.Mode == CaptureGlobal && len(capture.Exit) == 0:
		return fmt.Errorf("capture.exit: global mode requires an exit path")
	}
	for _, path := range capture.Exit {
		if err := validateExitPath(path); err != nil {
			return fmt.Errorf("capture.exit: %w", err)
		}
	}
	return nil
}

func validateExitPath(path string) error {
	seen := map[string]bool{}
	for hop := range strings.SplitSeq(proto.StripConnHints(path), "/") {
		if hop == "" || strings.TrimSpace(hop) != hop || seen[hop] {
			return fmt.Errorf("invalid exit path %q: empty, malformed or repeated hop", path)
		}
		seen[hop] = true
	}
	if overlay.IsMemberPath(path) {
		return overlay.ValidateMemberPath(path)
	}
	return nil
}

// lanPrefixes: private (RFC 1918), shared (100.64/10), link-local,
// multicast and limited broadcast for IPv4; ULA, link-local and
// multicast for IPv6 (built from bytes).
var lanPrefixes = []netip.Prefix{
	p4(10, 0, 0, 0, 8), p4(172, 16, 0, 0, 12), p4(192, 168, 0, 0, 16), p4(100, 64, 0, 0, 10),
	p4(169, 254, 0, 0, 16), p4(224, 0, 0, 0, 4), p4(255, 255, 255, 255, 32),
	p6(0xfc, 7), p6(0xfe, 10), p6(0xff, 8),
}

func p4(a, b, c, d byte, bits int) netip.Prefix {
	return netip.PrefixFrom(netip.AddrFrom4([4]byte{a, b, c, d}), bits)
}

// p6: a prefix whose address is first followed by zeros (fe80 for fe/10).
func p6(first byte, bits int) netip.Prefix {
	var b [16]byte
	b[0] = first
	if bits == 10 {
		b[1] = 0x80
	}
	return netip.PrefixFrom(netip.AddrFrom16(b), bits).Masked()
}

func (capture CaptureConfig) LANBypass() []netip.Prefix {
	if capture.Mode == CaptureGlobal && capture.Defaults().LAN == LANDirect {
		return append([]netip.Prefix(nil), lanPrefixes...)
	}
	return nil
}

func addressMatches(addr netip.Addr, endpoint string) bool {
	host, _, err := net.SplitHostPort(endpoint)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Unmap().WithZone("") == addr
}

func (e *Engine) globalBypass(addr netip.Addr, cfg *Config) bool {
	addr = addr.Unmap().WithZone("")
	if !addr.IsValid() {
		return false
	}
	if addr.IsLoopback() || addr.IsUnspecified() {
		return true
	}
	for _, prefix := range cfg.Capture.LANBypass() {
		if prefix.Contains(addr) {
			return true
		}
	}
	for _, gateway := range cfg.Gateways {
		for _, endpoint := range gateway.Addrs {
			if addressMatches(addr, endpoint) {
				return true
			}
		}
	}
	for _, gateway := range e.Gateways() {
		if gateway.Connected && addressMatches(addr, gateway.Addr) {
			return true
		}
	}
	return false
}
