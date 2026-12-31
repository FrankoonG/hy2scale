package client

import (
	"fmt"
	"net/netip"
	"slices"

	"github.com/FrankoonG/hy2scale/clientkit/engine"
	"github.com/FrankoonG/hy2scale/clientkit/platform"
)

const (
	OnLossBlock = "block"
	OnLossOpen  = "open"
)

// NormalizeOnLoss validates the capture-loss behavior and applies its default.
func NormalizeOnLoss(mode string) (string, error) {
	switch mode {
	case "", OnLossBlock:
		return OnLossBlock, nil
	case OnLossOpen:
		return OnLossOpen, nil
	default:
		return "", fmt.Errorf("tun.on_loss must be block or open, got %q", mode)
	}
}

// CaptureGuardStatus reports the session mode and whether the last guard
// reconciliation succeeded. An error can leave some protection installed.
func (c *Client) CaptureGuardStatus() (onLoss string, installed bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.onLoss, c.guardInstalled
}

func guardSet(groups ...[]netip.Prefix) []netip.Prefix {
	seen := make(map[netip.Prefix]struct{})
	var result []netip.Prefix
	for _, group := range groups {
		for _, prefix := range group {
			prefix = prefix.Masked()
			if _, exists := seen[prefix]; !exists {
				seen[prefix] = struct{}{}
				result = append(result, prefix)
			}
		}
	}
	slices.SortFunc(result, func(left, right netip.Prefix) int {
		if order := left.Addr().Compare(right.Addr()); order != 0 {
			return order
		}
		return left.Bits() - right.Bits()
	})
	return result
}

func (c *Client) syncGuardLocked(prefixes []netip.Prefix) error {
	err := c.guard.SyncCaptureGuard(c.tun, prefixes)
	c.guardInstalled = err == nil
	if err != nil {
		return fmt.Errorf("capture guard: %w", err)
	}
	c.guarded = prefixes
	return nil
}

// linkScoped: destinations that no router forwards, so the only thing
// blocking them does is cut off what is on the link itself: IPv6
// link-local and its multicast (without which neighbour discovery, and
// so IPv6 on the LAN, stops), IPv4 link-local, the local multicast block
// (mDNS, LLMNR) and limited broadcast (DHCP). SSDP's group, which finds
// televisions and players, is of a wider scope but as a rule stays on the
// LAN too; other wide multicast is not among them.
var linkScoped = []netip.Prefix{
	netip.PrefixFrom(netip.AddrFrom16([16]byte{0xfe, 0x80}), 10),
	netip.PrefixFrom(netip.AddrFrom16([16]byte{0xff, 0x02}), 16),
	netip.PrefixFrom(netip.AddrFrom4([4]byte{169, 254}), 16),
	netip.PrefixFrom(netip.AddrFrom4([4]byte{224}), 24),
	netip.PrefixFrom(netip.AddrFrom4([4]byte{239, 255, 255, 250}), 32),
	netip.PrefixFrom(netip.AddrFrom4([4]byte{255, 255, 255, 255}), 32),
}

// guardExcludedLocked: what the guard must not block. In every mode, the
// destinations that stay on their link (linkScoped); the member networks
// and, in global mode with the LAN direct, the private ranges; and the
// networks on the host's other interfaces: their on-link routes win over
// the Tun's wider ones, so that traffic never was captured (blocking it
// would only cut the LAN off). Global mode with the LAN through the exit
// keeps them blocked rather than let them go direct.
func (c *Client) guardExcludedLocked() []netip.Prefix {
	capture := c.eng.Config().Capture
	excluded := slices.Concat(linkScoped, c.overlayPrefixes(), capture.LANBypass())
	if capture.Mode == engine.CaptureGlobal && capture.Defaults().LAN == engine.LANExit {
		return excluded
	}
	if reader, ok := c.plat.(platform.OnLinkReader); ok {
		if nets, err := reader.OnLink(); err == nil {
			excluded = append(excluded, nets...)
		}
	}
	return excluded
}

func excludeGuardPrefixes(prefixes, excluded []netip.Prefix) []netip.Prefix {
	result := guardSet(prefixes)
	for _, skip := range excluded {
		var next []netip.Prefix
		for _, prefix := range result {
			if !prefix.Overlaps(skip) {
				next = append(next, prefix)
				continue
			}
			for bits := prefix.Bits(); bits < skip.Bits(); bits++ {
				address := skip.Addr().As16()
				index := bits
				if skip.Addr().Is4() {
					index += 96
				}
				address[index/8] ^= 0x80 >> (index % 8)
				sibling := netip.AddrFrom16(address)
				if skip.Addr().Is4() {
					sibling = sibling.Unmap()
				}
				next = append(next, netip.PrefixFrom(sibling, bits+1).Masked())
			}
		}
		result = next
	}
	return guardSet(result)
}
