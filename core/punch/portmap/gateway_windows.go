//go:build windows

package portmap

import (
	"encoding/binary"
	"net/netip"
	"strconv"
	"unsafe"

	"golang.org/x/sys/windows"
)

func defaultGateway4() (netip.Addr, error) { return tableGateway(windows.AF_INET) }
func defaultGateway6() (netip.Addr, error) { return tableGateway(windows.AF_INET6) }

// tableGateway picks the default route with a next hop and the lowest
// metric from GetIpForwardTable2. On-link defaults (a TUN adapter's) have no
// next hop and are skipped.
func tableGateway(af uint16) (netip.Addr, error) {
	var t *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(af, &t); err != nil {
		return netip.Addr{}, err
	}
	defer windows.FreeMibTable(unsafe.Pointer(t))
	var rs []gwRoute
	for _, r := range t.Rows() {
		if r.DestinationPrefix.PrefixLength != 0 || r.Loopback != 0 {
			continue
		}
		gw := sockaddrAddr(&r.NextHop)
		if gw.IsLinkLocalUnicast() && gw.Is6() {
			gw = gw.WithZone(strconv.Itoa(int(r.InterfaceIndex)))
		}
		rs = append(rs, gwRoute{gw, r.Metric})
	}
	return pickGateway(rs)
}

func sockaddrAddr(sa *windows.RawSockaddrInet) netip.Addr {
	b := (*[28]byte)(unsafe.Pointer(sa))
	switch binary.LittleEndian.Uint16(b[0:2]) {
	case windows.AF_INET:
		return netip.AddrFrom4([4]byte(b[4:8]))
	case windows.AF_INET6:
		return netip.AddrFrom16([16]byte(b[8:24]))
	}
	return netip.Addr{}
}
