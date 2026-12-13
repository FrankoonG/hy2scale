package mesh

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// Member is one entry in the per-network address and routing table. A zero
// Latency means no estimate is available. Prefixes are /32 and /128 in v1.
type Member struct {
	Device         DeviceID
	Name           string
	IPv4, IPv6     netip.Addr
	Role           MembershipRole
	Online         bool
	Path           string
	Latency        time.Duration
	RoutedPrefixes []netip.Prefix
}

// Flow describes an authenticated incoming flow, including an exit request.
// Protocol is tcp, udp, icmp, or ip:<number> (optional datagrams).
type Flow struct {
	NetworkID     RoomID
	Source        Member
	SourceAddress netip.Addr
	Destination   netip.AddrPort
	Protocol      string
}

// ACLHook may narrow, but cannot override, mesh's own authorization.
type ACLHook func(context.Context, Flow) bool

// Destination identifies the delivery mode for an advertised destination.
type Destination uint8

const (
	DestinationDrop    Destination = iota // Do not deliver.
	DestinationLocal                      // Deliver to an address on this node.
	DestinationForward                    // Deliver to a routed address behind this node.
)

// DestinationHook selects delivery within the local member's advertised
// prefixes. For forwarding, the embedder must route packets read from the link.
type DestinationHook func(context.Context, Flow) Destination

// OutboundDial dials an exit destination. The UDP variant must return a
// connected, message-oriented net.Conn, with one datagram per Read/Write.
type OutboundDial func(context.Context, Flow) (net.Conn, error)

// PacketLink is a borrowed, concurrent whole-IP packet endpoint for a network.
// The manager owns its lifetime. Packets written come from the host; packets
// read must be injected toward the host. Use one reader per link.
type PacketLink struct {
	network          *network
	ctx              context.Context
	stack            *packetStack
	output           chan []byte
	active           chan struct{}
	mu               sync.Mutex
	acl              ACLHook
	destination      DestinationHook
	exitTCP, exitUDP OutboundDial
	datagrams        bool
	hostSources      []netip.Addr
}

// PacketLink returns the network's stable link, creating it on first use. A
// pending network can be opened; its data plane stays inactive until enabled.
func (manager *Manager) PacketLink(id string) (*PacketLink, error) {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	for room, current := range manager.networks {
		if room.String() != id {
			continue
		}
		current.mu.Lock()
		defer current.mu.Unlock()
		if current.ctx.Err() != nil {
			break
		}
		if current.packetLink != nil {
			return current.packetLink, nil
		}
		link := &PacketLink{network: current, ctx: current.ctx, output: make(chan []byte, 256), active: make(chan struct{}, memberFlowLimit)}
		var err error
		link.stack, err = newPacketStack(link)
		if err != nil {
			return nil, err
		}
		current.packetLink = link
		go link.stack.pump(link)
		return link, nil
	}
	return nil, ErrUnreachable
}

// PacketLinkForAddress selects the enabled network claiming addr.
func (manager *Manager) PacketLinkForAddress(addr netip.Addr) (*PacketLink, error) {
	current := manager.route(addr)
	if current == nil {
		return nil, ErrUnreachable
	}
	return manager.PacketLink(current.id.RoomID.String())
}

// Done closes when the network is removed/replaced or the manager stops.
func (link *PacketLink) Done() <-chan struct{} { return link.ctx.Done() }

// MTU is the suggested host interface MTU, not the QUIC datagram size.
func (link *PacketLink) MTU() int { return 1280 }

// SetACL replaces the incoming-flow filter. Nil uses only mesh authorization.
func (link *PacketLink) SetACL(hook ACLHook) {
	link.mu.Lock()
	defer link.mu.Unlock()
	link.acl = hook
}

// SetDestinationHook replaces the local/forward classifier. Nil allows only
// local delivery to the member's own addresses.
func (link *PacketLink) SetDestinationHook(hook DestinationHook) {
	link.mu.Lock()
	defer link.mu.Unlock()
	link.destination = hook
}

// SetOutboundDial sets independent TCP and UDP dialers for exit flows. Nil
// selects the normal system-socket implementation for that protocol.
func (link *PacketLink) SetOutboundDial(tcp, udp OutboundDial) {
	link.mu.Lock()
	defer link.mu.Unlock()
	link.exitTCP, link.exitUDP = tcp, udp
}

// SetHostSources permits additional local adapter addresses to initiate
// connections. They are represented on the wire by this member's address.
func (link *PacketLink) SetHostSources(addrs ...netip.Addr) {
	link.mu.Lock()
	defer link.mu.Unlock()
	link.hostSources = slices.Clone(addrs)
}

// EnableDatagrams opts into raw delivery for non-TCP/UDP/ICMP IP protocols.
// Both endpoints must enable it. Packets exceeding the QUIC datagram budget
// may be dropped; no retransmission or fragmentation is provided at this layer.
func (link *PacketLink) EnableDatagrams(enabled bool) {
	link.mu.Lock()
	defer link.mu.Unlock()
	link.datagrams = enabled
}

// Members returns an independent snapshot of current members and addresses.
func (link *PacketLink) Members() []Member {
	current := link.network
	current.mu.Lock()
	defer current.mu.Unlock()
	if link.ctx.Err() != nil {
		return nil
	}
	addresses := current.id.AllocateIPv4(current.snapshotLocked())
	result := make([]Member, 0, len(current.roles))
	for device := range current.roles {
		if current.memberLocked(device) {
			result = append(result, current.packetMemberLocked(device, addresses))
		}
	}
	slices.SortFunc(result, func(left, right Member) int { return strings.Compare(left.Device, right.Device) })
	return result
}

func (current *network) packetMemberLocked(device DeviceID, addresses map[DeviceID]netip.Addr) Member {
	member := Member{Device: device, Name: current.records[device].Name.Value, IPv4: addresses[device],
		IPv6: current.id.DeviceIPv6(device), Role: current.roles[device], Path: "offline"}
	for _, addr := range [...]netip.Addr{member.IPv4, member.IPv6} {
		if addr.IsValid() {
			member.RoutedPrefixes = append(member.RoutedPrefixes, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	if device == current.device {
		member.Online, member.Path = current.cfg.Enabled, "local"
	} else if latency, direct := current.link.outboundDirect(device); current.cfg.Enabled && current.link != nil &&
		(current.link.directSeen(device) || current.link.reachableLocked(device) && current.link.peerOnlineLocked(device)) {
		member.Online, member.Path = true, "relayed"
		if direct {
			member.Path, member.Latency = "direct", latency
		}
	} else if plane, _ := current.peerLocked(device, ""); plane != nil {
		member.Online, member.Path = true, "relayed"
	}
	return member
}

// MemberByAddress resolves a member by its source address (including on
// packets read from the link). Offline members remain in the address table.
func (link *PacketLink) MemberByAddress(addr netip.Addr) (Member, bool) {
	if addr.IsValid() {
		for _, member := range link.Members() {
			if member.IPv4 == addr || member.IPv6 == addr {
				return member, true
			}
		}
	}
	return Member{}, false
}

// Subscribe returns a coalescing notification channel and an unsubscribe
// function. The initial snapshot is signaled; read Members after each signal.
// The channel closes on unsubscribe or when the link closes.
func (link *PacketLink) Subscribe() (<-chan struct{}, func()) {
	ctx, cancel := context.WithCancel(link.ctx)
	events := make(chan struct{}, 1)
	events <- struct{}{}
	go func() {
		defer close(events)
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		previous := link.Members()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				current := link.Members()
				if !reflect.DeepEqual(previous, current) {
					previous = current
					select {
					case events <- struct{}{}:
					default:
					}
				}
			}
		}
	}()
	return events, cancel
}

// ReadPacket waits for a whole IP packet. A short buffer drops that packet and
// returns io.ErrShortBuffer; cancellation does not close the link itself.
func (link *PacketLink) ReadPacket(ctx context.Context, buf []byte) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if link.ctx.Err() != nil {
		return 0, net.ErrClosed
	}
	select {
	case <-ctx.Done():
		return 0, ctx.Err()
	case <-link.ctx.Done():
		return 0, net.ErrClosed
	case packet := <-link.output:
		if len(packet) > len(buf) {
			return 0, io.ErrShortBuffer
		}
		return copy(buf, packet), nil
	}
}

var errPacket = errors.New("mesh: invalid or unsupported IP packet")

// WritePacket submits a complete IPv4 or IPv6 packet. The caller may reuse the
// buffer on return. Delivery is best effort; success does not imply reachability.
func (link *PacketLink) WritePacket(packet []byte) error {
	if link.ctx.Err() != nil {
		return net.ErrClosed
	}
	source, target, family, protocol := packetEndpoints(packet)
	if family == 0 {
		return errPacket
	}
	current := link.network
	current.mu.Lock()
	ready := current.routesLocked(target) && current.memberLocked(current.device)
	current.mu.Unlock()
	if !ready {
		return ErrUnreachable
	}
	switch protocol {
	case uint8(header.TCPProtocolNumber), uint8(header.UDPProtocolNumber):
		link.stack.inject(packet, family)
	case uint8(header.ICMPv4ProtocolNumber), uint8(header.ICMPv6ProtocolNumber):
		echo := parseEcho(packet)
		wireSource := link.wireSource(source, target)
		if echo != nil && wireSource.IsValid() && link.reserve() {
			go func() {
				defer link.release()
				flow, err := openMemberFlow(link.ctx, link.network, protocolEcho, netip.AddrPortFrom(wireSource, 0), netip.AddrPortFrom(target, 0))
				if err == nil {
					flow.Close()
					link.emit(buildEchoReply(echo, echo.Data))
				}
			}()
		}
	default:
		return link.sendDatagram(source, target, protocol, packet)
	}
	return nil
}

func packetEndpoints(packet []byte) (source, target netip.Addr, family tcpip.NetworkProtocolNumber, protocol uint8) {
	if len(packet) == 0 {
		return
	}
	switch packet[0] >> 4 {
	case 4:
		if len(packet) < 20 || int(packet[0]&15)*4 < 20 || int(packet[0]&15)*4 > len(packet) || int(binary.BigEndian.Uint16(packet[2:4])) != len(packet) {
			return
		}
		return netip.AddrFrom4([4]byte(packet[12:16])), netip.AddrFrom4([4]byte(packet[16:20])), header.IPv4ProtocolNumber, packet[9]
	case 6:
		if len(packet) < 40 || 40+int(binary.BigEndian.Uint16(packet[4:6])) != len(packet) {
			return
		}
		return netip.AddrFrom16([16]byte(packet[8:24])), netip.AddrFrom16([16]byte(packet[24:40])), header.IPv6ProtocolNumber, packet[6]
	}
	return
}

func (link *PacketLink) emit(packet []byte) {
	if link.ctx.Err() != nil || len(link.output) == cap(link.output) {
		return
	}
	select {
	case link.output <- slices.Clone(packet):
	default:
	}
}

func (link *PacketLink) reserve() bool {
	select {
	case link.active <- struct{}{}:
		return true
	default:
		return false
	}
}
func (link *PacketLink) release() { <-link.active }

func (link *PacketLink) canOpen(source, target netip.Addr) bool {
	return link.wireSource(source, target).IsValid()
}

func (link *PacketLink) admit(ctx context.Context, flow Flow, exit bool) bool {
	link.mu.Lock()
	acl, destination := link.acl, link.destination
	link.mu.Unlock()
	if ctx.Err() != nil || (acl != nil && !acl(ctx, flow)) {
		return false
	}
	if exit || destination == nil {
		return ctx.Err() == nil
	}
	switch destination(ctx, flow) {
	case DestinationLocal, DestinationForward:
		return ctx.Err() == nil
	default:
		return false
	}
}

func (link *PacketLink) dialExit(ctx context.Context, flow Flow) (net.Conn, error) {
	link.mu.Lock()
	dial := link.exitTCP
	if flow.Protocol == "udp" {
		dial = link.exitUDP
	}
	link.mu.Unlock()
	if dial != nil {
		return dial(ctx, flow)
	}
	return systemExitDial(ctx, flow)
}

func (link *PacketLink) wireSource(source, target netip.Addr) netip.Addr {
	link.mu.Lock()
	alias := slices.Contains(link.hostSources, source)
	link.mu.Unlock()
	current := link.network
	current.mu.Lock()
	defer current.mu.Unlock()
	if source == target || !current.routesLocked(target) || !current.memberLocked(current.device) {
		return netip.Addr{}
	}
	local := current.id.DeviceIPv6(current.device)
	if source.Is4() {
		local = current.id.AllocateIPv4(current.snapshotLocked())[current.device]
	}
	if local == source || alias {
		return local
	}
	return netip.Addr{}
}

func (link *PacketLink) bridge(protocol string, source, target netip.AddrPort, local net.Conn, reset func()) {
	defer local.Close()
	kind := byte(protocolTCP)
	if protocol == "udp" {
		kind = protocolUDP
	}
	wireSource := link.wireSource(source.Addr(), target.Addr())
	if !wireSource.IsValid() {
		reset()
		return
	}
	remote, err := openMemberFlow(link.ctx, link.network, kind, netip.AddrPortFrom(wireSource, source.Port()), target)
	if err != nil {
		reset()
		return
	}
	Bridge(link.ctx, local, remote, protocol == "udp")
}
