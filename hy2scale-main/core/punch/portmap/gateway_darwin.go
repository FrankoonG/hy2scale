//go:build darwin

package portmap

import (
	"net"
	"net/netip"
	"strconv"
	"syscall"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

func defaultGateway4() (netip.Addr, error) { return ribGateway(syscall.AF_INET) }
func defaultGateway6() (netip.Addr, error) { return ribGateway(syscall.AF_INET6) }

// ribGateway finds the default route in the routing table (sysctl RIB).
// Interface-scoped defaults (RTF_IFSCOPE) only count when there is no
// unscoped one.
func ribGateway(af int) (netip.Addr, error) {
	raw, err := route.FetchRIB(af, route.RIBTypeRoute, 0)
	if err != nil {
		return netip.Addr{}, err
	}
	msgs, err := route.ParseRIB(route.RIBTypeRoute, raw)
	if err != nil {
		return netip.Addr{}, err
	}
	var rs []gwRoute
	for _, m := range msgs {
		rm, ok := m.(*route.RouteMessage)
		if !ok || rm.Flags&(unix.RTF_UP|unix.RTF_GATEWAY) != unix.RTF_UP|unix.RTF_GATEWAY || len(rm.Addrs) <= unix.RTAX_GATEWAY {
			continue
		}
		if !isZero(rm.Addrs[unix.RTAX_DST]) {
			continue
		}
		if len(rm.Addrs) > unix.RTAX_NETMASK && rm.Addrs[unix.RTAX_NETMASK] != nil && !isZero(rm.Addrs[unix.RTAX_NETMASK]) {
			continue
		}
		var gw netip.Addr
		switch a := rm.Addrs[unix.RTAX_GATEWAY].(type) {
		case *route.Inet4Addr:
			gw = netip.AddrFrom4(a.IP)
		case *route.Inet6Addr:
			gw = netip.AddrFrom16(a.IP)
			if gw.IsLinkLocalUnicast() && a.ZoneID != 0 {
				if ifi, err := net.InterfaceByIndex(a.ZoneID); err == nil {
					gw = gw.WithZone(ifi.Name)
				} else {
					gw = gw.WithZone(strconv.Itoa(a.ZoneID))
				}
			}
		default:
			continue
		}
		var metric uint32
		if rm.Flags&unix.RTF_IFSCOPE != 0 {
			metric = 1
		}
		rs = append(rs, gwRoute{gw, metric})
	}
	return pickGateway(rs)
}

func isZero(a route.Addr) bool {
	switch a := a.(type) {
	case nil:
		return true
	case *route.Inet4Addr:
		return a.IP == [4]byte{}
	case *route.Inet6Addr:
		return a.IP == [16]byte{}
	case *route.DefaultAddr:
		return true
	}
	return false
}
