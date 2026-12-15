package mesh

import (
	"context"
	"net"
	"net/netip"
	"slices"

	"github.com/FrankoonG/hy2scale/core/sockmark"
)

var exitDefaults = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}

func (manager *Manager) ExitPrefixes() []netip.Prefix {
	var prefixes []netip.Prefix
	manager.mu.Lock()
	defer manager.mu.Unlock()
	for _, current := range manager.networks {
		current.mu.Lock()
		exit, enabled := current.cfg.Exit, current.cfg.Enabled
		current.mu.Unlock()
		if enabled && exit != nil && exit.Device != current.device {
			if exit.All {
				return append([]netip.Prefix(nil), exitDefaults...)
			}
			prefixes = append(prefixes, exit.Prefixes...)
		}
	}
	slices.SortFunc(prefixes, netip.Prefix.Compare)
	return slices.Compact(prefixes)
}

func (manager *Manager) SelectsExit(address netip.Addr) bool {
	current, _ := manager.exitNetwork(address)
	return current != nil
}

// usableExitTarget: an address a member may ask an exit for (the asking
// side; the exit applies ExitTargetAllowed).
func usableExitTarget(address netip.Addr) bool {
	return address.Zone() == "" && !address.Is4In6() && address.IsGlobalUnicast()
}

var (
	// exitNeverTargets: never reached as an exit, whatever the settings.
	exitNeverTargets = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),       // this network
		netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
		netip.MustParsePrefix("192.0.2.0/24"),    // documentation (TEST-NET-1)
		netip.MustParsePrefix("198.51.100.0/24"), // documentation (TEST-NET-2)
		netip.MustParsePrefix("203.0.113.0/24"),  // documentation (TEST-NET-3)
		netip.MustParsePrefix("240.0.0.0/4"),     // reserved (and broadcast)
		netip.MustParsePrefix("::/8"),            // reserved, IPv4-compatible
		netip.MustParsePrefix("100::/64"),        // discard
		netip.MustParsePrefix("fec0::/10"),       // site-local
		netip.MustParsePrefix("2001:db8::/32"),   // documentation
		netip.MustParsePrefix("3fff::/20"),       // documentation
		netip.MustParsePrefix("2001::/32"),       // Teredo (embeds addresses)
		netip.MustParsePrefix("2002::/16"),       // 6to4 (embeds an IPv4)
	}
	// exitLANTargets: the exit's own networks, reached only with
	// NetworkConfig.AllowExitLAN: private, shared (CGNAT, where cloud
	// metadata services live), benchmarking (often fake-IP DNS), ULA, the
	// Azure host's wire server.
	exitLANTargets = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("168.63.129.16/32"),
		netip.MustParsePrefix("fc00::/7"),
	}
	// NAT64: the well-known prefix (the IPv4 in the last 4 bytes) and the
	// local-use one (RFC 8215), a network of the exit's own: with the LAN
	// off it is never reached; with it, the IPv4 its /48 form embeds
	// (RFC 6052: bytes 6-7 and 9-10) decides.
	exitNAT64      = netip.MustParsePrefix("64:ff9b::/96")
	exitNAT64Local = netip.MustParsePrefix("64:ff9b:1::/48")
)

// ExitTargetAllowed reports whether an exit reaches address for a member
// flow (ExitTargetAllowedOn with this host's networks as read from the
// system; when they cannot be read, only allowLAN admits anything).
func ExitTargetAllowed(address netip.Addr, allowLAN bool) bool {
	if allowLAN {
		return ExitTargetAllowedOn(address, true, ExitHost{})
	}
	host, ok := currentExitHost()
	return ok && ExitTargetAllowedOn(address, false, host)
}

// ExitTargetAllowedOn reports whether an exit on host reaches address for a
// member flow: a global unicast address that is neither reserved nor, unless
// allowLAN, one of the exit's own networks (private, CGNAT, ULA, local
// NAT64) or the host's own: its addresses, the networks it is on, its
// gateways. Loopback, link-local, multicast and unspecified addresses are
// never reached.
func ExitTargetAllowedOn(address netip.Addr, allowLAN bool, host ExitHost) bool {
	if !usableExitTarget(address) {
		return false
	}
	if exitNAT64.Contains(address) {
		raw := address.As16()
		return ExitTargetAllowedOn(netip.AddrFrom4([4]byte(raw[12:])), allowLAN, host)
	}
	if exitNAT64Local.Contains(address) {
		raw := address.As16()
		return allowLAN && ExitTargetAllowedOn(netip.AddrFrom4([4]byte{raw[6], raw[7], raw[9], raw[10]}), true, host)
	}
	for _, prefix := range exitNeverTargets {
		if prefix.Contains(address) {
			return false
		}
	}
	if allowLAN {
		return true
	}
	for _, prefix := range exitLANTargets {
		if prefix.Contains(address) {
			return false
		}
	}
	return !host.covers(address)
}

func (manager *Manager) exitNetwork(address netip.Addr) (*network, DeviceID) {
	if !usableExitTarget(address) || manager.Covers(address) {
		return nil, ""
	}
	manager.mu.Lock()
	defer manager.mu.Unlock()
	best := -1
	var chosen *network
	var device DeviceID
	var chosenName string
	for _, current := range manager.networks {
		current.mu.Lock()
		exit, enabled, name := current.cfg.Exit, current.cfg.Enabled, current.cfg.Name
		current.mu.Unlock()
		if !enabled || exit == nil || exit.Device == current.device {
			continue
		}
		prefixes := exit.Prefixes
		if exit.All {
			prefixes = exitDefaults
		}
		for _, prefix := range prefixes {
			if prefix.Contains(address) && (prefix.Bits() > best || (prefix.Bits() == best && name < chosenName)) {
				chosen, device, best, chosenName = current, exit.Device, prefix.Bits(), name
			}
		}
	}
	return chosen, device
}

func (manager *Manager) DialConfiguredExit(ctx context.Context, protocol string, sourcePort uint16, target netip.AddrPort) (net.Conn, bool, error) {
	current, device := manager.exitNetwork(target.Addr())
	if current == nil {
		return nil, false, nil
	}
	conn, err := dialMemberExit(ctx, current, device, "", protocol, sourcePort, target)
	return conn, true, err
}

// DialMemberExit is the hook for a future policy terminal that selects a room and device.
func (manager *Manager) DialMemberExit(ctx context.Context, room RoomID, device DeviceID, protocol string, sourcePort uint16, target netip.AddrPort) (net.Conn, error) {
	manager.mu.Lock()
	current := manager.networks[room]
	manager.mu.Unlock()
	if current == nil || manager.Covers(target.Addr()) {
		return nil, ErrUnreachable
	}
	return dialMemberExit(ctx, current, device, "", protocol, sourcePort, target)
}

func dialMemberExit(ctx context.Context, current *network, device DeviceID, path, protocol string, sourcePort uint16, target netip.AddrPort) (net.Conn, error) {
	var kind byte
	switch protocol {
	case "tcp":
		kind = protocolExitTCP
	case "udp":
		kind = protocolExitUDP
	default:
		return nil, net.UnknownNetworkError(protocol)
	}
	if !usableExitTarget(target.Addr()) || target.Port() == 0 || sourcePort == 0 || device == current.device {
		return nil, ErrUnreachable
	}
	current.mu.Lock()
	var plane *relay
	var live presence
	var link *memberLink
	reachable := false
	if path != "" {
		plane, live = current.peerLocked(device, path)
	} else if member := current.linkLocked(); member != nil && member.peerAllowedLocked(device) {
		link, reachable = member, member.reachableLocked(device)
	}
	allowed := current.cfg.Enabled && (plane != nil || link != nil) && current.records[device].Exit.Value == "true"
	source := current.id.DeviceIPv6(current.device)
	current.mu.Unlock()
	if !allowed || !source.IsValid() || link != nil && !reachable && !link.warm(ctx, device) {
		return nil, ErrUnreachable
	}
	var flow *relayFlow
	var err error
	if link != nil {
		flow, err = link.open(ctx, device, kind, netip.AddrPortFrom(source, sourcePort), target)
	} else {
		flow, err = plane.open(ctx, device, live.tag, kind, netip.AddrPortFrom(source, sourcePort), target)
	}
	if err != nil {
		return nil, err
	}
	return flow, nil
}

func systemExitDial(ctx context.Context, flow Flow) (net.Conn, error) {
	return sockmark.DialContext(ctx, flow.Protocol, flow.Destination.String())
}
