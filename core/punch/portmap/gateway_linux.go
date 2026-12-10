//go:build linux

package portmap

import (
	"bufio"
	"encoding/hex"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

// defaultGateway4 reads the IPv4 default route from /proc/net/route.
func defaultGateway4() (netip.Addr, error) {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return netip.Addr{}, err
	}
	defer f.Close()
	var rs []gwRoute
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		// Iface Destination Gateway Flags RefCnt Use Metric Mask ...
		fs := strings.Fields(sc.Text())
		if len(fs) < 8 || fs[1] != "00000000" || fs[7] != "00000000" {
			continue
		}
		flags, _ := strconv.ParseUint(fs[3], 16, 32)
		if flags&0x3 != 0x3 { // RTF_UP|RTF_GATEWAY
			continue
		}
		b, err := hex.DecodeString(fs[2])
		if err != nil || len(b) != 4 {
			continue
		}
		metric, _ := strconv.ParseUint(fs[6], 10, 32)
		// little-endian in the file
		rs = append(rs, gwRoute{netip.AddrFrom4([4]byte{b[3], b[2], b[1], b[0]}), uint32(metric)})
	}
	return pickGateway(rs)
}

// defaultGateway6 reads the IPv6 default route from /proc/net/ipv6_route; a
// link-local gateway gets its interface as the zone.
func defaultGateway6() (netip.Addr, error) {
	f, err := os.Open("/proc/net/ipv6_route")
	if err != nil {
		return netip.Addr{}, err
	}
	defer f.Close()
	var rs []gwRoute
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		// dst plen src plen nexthop metric refcnt use flags iface
		fs := strings.Fields(sc.Text())
		if len(fs) < 10 || fs[0] != strings.Repeat("0", 32) || fs[1] != "00" {
			continue
		}
		flags, _ := strconv.ParseUint(fs[8], 16, 32)
		if flags&0x3 != 0x3 || flags&0x200 != 0 { // UP|GATEWAY, not REJECT
			continue
		}
		b, err := hex.DecodeString(fs[4])
		if err != nil || len(b) != 16 {
			continue
		}
		gw := netip.AddrFrom16([16]byte(b))
		if gw.IsLinkLocalUnicast() {
			gw = gw.WithZone(fs[9])
		}
		metric, _ := strconv.ParseUint(fs[5], 16, 32)
		rs = append(rs, gwRoute{gw, uint32(metric)})
	}
	return pickGateway(rs)
}
