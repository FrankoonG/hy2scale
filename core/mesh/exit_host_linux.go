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
)

const (
	routeGateway = 0x0002
	routeReject  = 0x0200
)

// readHostRoutes adds the routes of /proc/net/route and /proc/net/ipv6_route:
// a route without a gateway is a network the host is on (a wider one only on
// an interface with a hardware address: tun devices carry a proxy's or VPN's
// split routes), a gateway is a router beside it. A missing file (no IPv6)
// is no error.
func readHostRoutes(host *ExitHost) error {
	hardware := map[string]bool{}
	if interfaces, err := net.Interfaces(); err == nil {
		for _, iface := range interfaces {
			hardware[iface.Name] = len(iface.HardwareAddr) != 0
		}
	}
	if data, err := os.ReadFile("/proc/net/route"); err == nil {
		parseRoutes4(host, data, hardware)
	} else if !os.IsNotExist(err) {
		return err
	}
	if data, err := os.ReadFile("/proc/net/ipv6_route"); err == nil {
		parseRoutes6(host, data, hardware)
	} else if !os.IsNotExist(err) {
		return err
	}
	return nil
}

func addRoute(host *ExitHost, iface string, prefix netip.Prefix, gateway netip.Addr, flags uint64, hardware map[string]bool) {
	if flags&routeReject != 0 {
		return
	}
	if flags&routeGateway != 0 {
		host.addGateway(gateway)
		return
	}
	if !prefix.Addr().IsGlobalUnicast() {
		return
	}
	if prefix.IsSingleIP() || hardware[iface] {
		host.addPrefix(prefix)
	}
}

// /proc/net/route: Iface Destination Gateway Flags RefCnt Use Metric Mask ...,
// addresses as hex words in host byte order.
func parseRoutes4(host *ExitHost, data []byte, hardware map[string]bool) {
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
		addRoute(host, fields[0], netip.PrefixFrom(destination, bits), gateway, flags, hardware)
	}
}

// /proc/net/ipv6_route: destination, its length, source, its length, next
// hop, metric, refcount, use, flags, interface (hex, network order).
func parseRoutes6(host *ExitHost, data []byte, hardware map[string]bool) {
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
		addRoute(host, fields[9], netip.PrefixFrom(destination, int(bits)), next, flags, hardware)
	}
}
