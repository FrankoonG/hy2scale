package mesh

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	routeGateway = 0x0002
	routeReject  = 0x0200
)

// readHostRoutes adds every routing table's routes (netlink: main, local and
// the policy tables a VPN or Tailscale keeps, e.g. table 52), else those of
// /proc/net/route and /proc/net/ipv6_route (the main table): each route's
// network, whether reached directly or through a gateway, on any interface
// (a site-to-site VPN's networks are the host's too), and each gateway.
// Default routes and the catch-alls a VPN or proxy uses in their place stay
// out (addPrefix).
func readHostRoutes(host *ExitHost) error {
	if readNetlinkRoutes(host) {
		return nil
	}
	if data, err := os.ReadFile("/proc/net/route"); err == nil {
		parseRoutes4(host, data)
	} else if !os.IsNotExist(err) {
		return err
	}
	if data, err := os.ReadFile("/proc/net/ipv6_route"); err == nil {
		parseRoutes6(host, data)
	} else if !os.IsNotExist(err) {
		return err
	}
	return nil
}

// readNetlinkRoutes: false when netlink cannot be read (then /proc).
func readNetlinkRoutes(host *ExitHost) bool {
	read := false
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		data, err := syscall.NetlinkRIB(unix.RTM_GETROUTE, family)
		if err != nil {
			continue
		}
		messages, err := syscall.ParseNetlinkMessage(data)
		if err != nil {
			continue
		}
		read = true
		for index := range messages {
			message := &messages[index]
			if message.Header.Type != unix.RTM_NEWROUTE || len(message.Data) < unix.SizeofRtMsg {
				continue
			}
			rt := (*unix.RtMsg)(unsafe.Pointer(&message.Data[0]))
			attrs, err := syscall.ParseNetlinkRouteAttr(message)
			if err != nil {
				continue
			}
			var destination netip.Addr
			var gateways []netip.Addr
			for _, attr := range attrs {
				switch attr.Attr.Type {
				case unix.RTA_DST:
					destination, _ = netip.AddrFromSlice(attr.Value)
				case unix.RTA_GATEWAY:
					if gateway, ok := netip.AddrFromSlice(attr.Value); ok {
						gateways = append(gateways, gateway)
					}
				case unix.RTA_MULTIPATH:
					gateways = append(gateways, multipathGateways(attr.Value)...)
				}
			}
			if !destination.IsValid() {
				destination = netip.IPv4Unspecified()
				if family == unix.AF_INET6 {
					destination = netip.IPv6Unspecified()
				}
			}
			switch rt.Type {
			case unix.RTN_UNICAST:
				for _, gateway := range gateways {
					host.addGateway(gateway)
				}
				if destination.Unmap().IsGlobalUnicast() {
					host.addPrefix(netip.PrefixFrom(destination, int(rt.Dst_len)))
				}
			case unix.RTN_UNREACHABLE, unix.RTN_BLACKHOLE, unix.RTN_PROHIBIT:
				// a router's delegated prefix: its networks lie inside
				if destination.Unmap().IsGlobalUnicast() {
					host.addPrefix(netip.PrefixFrom(destination, int(rt.Dst_len)))
				}
			case unix.RTN_LOCAL:
				if rt.Dst_len == uint8(destination.BitLen()) {
					host.addAddr(destination)
				}
			}
		}
	}
	return read
}

// multipathGateways: the gateways of an RTA_MULTIPATH attribute (a list of
// rtnexthop, each followed by its attributes).
func multipathGateways(value []byte) []netip.Addr {
	var gateways []netip.Addr
	for len(value) >= unix.SizeofRtNexthop {
		length := int(binary.NativeEndian.Uint16(value))
		if length < unix.SizeofRtNexthop || length > len(value) {
			break
		}
		attrs := value[unix.SizeofRtNexthop:length]
		for len(attrs) >= 4 {
			attrLength := int(binary.NativeEndian.Uint16(attrs))
			attrType := binary.NativeEndian.Uint16(attrs[2:])
			if attrLength < 4 || attrLength > len(attrs) {
				break
			}
			if attrType == unix.RTA_GATEWAY {
				if gateway, ok := netip.AddrFromSlice(attrs[4:attrLength]); ok {
					gateways = append(gateways, gateway)
				}
			}
			attrs = attrs[min(len(attrs), (attrLength+3)&^3):]
		}
		value = value[min(len(value), (length+3)&^3):]
	}
	return gateways
}

func addRoute(host *ExitHost, prefix netip.Prefix, gateway netip.Addr, flags uint64) {
	if flags&routeReject != 0 {
		return
	}
	if flags&routeGateway != 0 {
		host.addGateway(gateway)
	}
	if prefix.Addr().IsGlobalUnicast() {
		host.addPrefix(prefix)
	}
}

// /proc/net/route: Iface Destination Gateway Flags RefCnt Use Metric Mask ...,
// addresses as hex words in host byte order.
func parseRoutes4(host *ExitHost, data []byte) {
	word := func(text string) (netip.Addr, bool) {
		value, err := strconv.ParseUint(text, 16, 32)
		if err != nil {
			return netip.Addr{}, false
		}
		var raw [4]byte
		binary.NativeEndian.PutUint32(raw[:], uint32(value))
		return netip.AddrFrom4(raw), true
	}
	lines := bufio.NewScanner(bytes.NewReader(data))
	lines.Scan() // header
	for lines.Scan() {
		fields := strings.Fields(lines.Text())
		if len(fields) < 8 {
			continue
		}
		destination, ok1 := word(fields[1])
		gateway, ok2 := word(fields[2])
		mask, ok3 := word(fields[7])
		flags, err := strconv.ParseUint(fields[3], 16, 32)
		if !ok1 || !ok2 || !ok3 || err != nil {
			continue
		}
		raw := mask.As4()
		bits, _ := net.IPMask(raw[:]).Size()
		addRoute(host, netip.PrefixFrom(destination, bits), gateway, flags)
	}
}

// /proc/net/ipv6_route: destination, its length, source, its length, next
// hop, metric, refcount, use, flags, interface (hex, network order).
func parseRoutes6(host *ExitHost, data []byte) {
	address := func(text string) (netip.Addr, bool) {
		raw, err := hex.DecodeString(text)
		if err != nil || len(raw) != 16 {
			return netip.Addr{}, false
		}
		return netip.AddrFrom16([16]byte(raw)), true
	}
	lines := bufio.NewScanner(bytes.NewReader(data))
	for lines.Scan() {
		fields := strings.Fields(lines.Text())
		if len(fields) < 10 {
			continue
		}
		destination, ok1 := address(fields[0])
		next, ok2 := address(fields[4])
		bits, err1 := strconv.ParseUint(fields[1], 16, 8)
		flags, err2 := strconv.ParseUint(fields[8], 16, 32)
		if !ok1 || !ok2 || err1 != nil || err2 != nil || bits > 128 {
			continue
		}
		if !next.IsUnspecified() {
			flags |= routeGateway
		}
		addRoute(host, netip.PrefixFrom(destination, int(bits)), next, flags)
	}
}
