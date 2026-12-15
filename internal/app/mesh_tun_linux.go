//go:build linux

package app

import (
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/FrankoonG/hy2scale/core/mesh"
)

// openMeshTUN creates the network's TUN (one whole IP packet per read and
// write, no packet information or offloads), puts this member's addresses on
// it and routes the network's ranges to it. Closing it removes the
// interface, and with it its addresses and routes.
//
// Every start of a network's data plane comes here (a node starting up, the
// network enabled, its ranges changed: the run restarts and the previous
// TUN, its routes with it, is gone first). Before anything is installed the
// ranges are checked against the host: one overlapping an address or route
// the host already has (other than this TUN's) is refused with a
// *MeshRangeConflict and nothing is created; so is one covering an address
// the host depends on through any route, its default ones included
// (protect: its resolvers, its peers, its default gateways). Routes and
// addresses are added, never replaced: an existing one is never taken over.
func openMeshTUN(name string, mtu int, v mesh.NetworkView, protect []netip.Prefix) (*os.File, error) {
	if err := checkMeshHost(name, v, protect); err != nil {
		return nil, err
	}
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	var ifr [unix.IFNAMSIZ + 64]byte
	copy(ifr[:unix.IFNAMSIZ-1], name)
	*(*uint16)(unsafe.Pointer(&ifr[unix.IFNAMSIZ])) = unix.IFF_TUN | unix.IFF_NO_PI
	if _, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(unix.TUNSETIFF), uintptr(unsafe.Pointer(&ifr[0]))); e != 0 {
		unix.Close(fd)
		return nil, e
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "/dev/net/tun")
	cmds := [][]string{{"link", "set", "dev", name, "mtu", strconv.Itoa(mtu), "up"}}
	if v.IPv4.IsValid() {
		cmds = append(cmds, []string{"addr", "add", v.IPv4.String() + "/32", "dev", name})
		if v.IPv4Prefix.IsValid() {
			cmds = append(cmds, []string{"route", "add", v.IPv4Prefix.Masked().String(), "dev", name, "src", v.IPv4.String()})
		}
	}
	if v.IPv6.IsValid() {
		cmds = append(cmds, []string{"-6", "addr", "add", v.IPv6.String() + "/128", "dev", name, "nodad"})
		if v.IPv6Prefix.IsValid() {
			cmds = append(cmds, []string{"-6", "route", "add", v.IPv6Prefix.Masked().String(), "dev", name, "src", v.IPv6.String()})
		}
	}
	for _, c := range cmds {
		if out, err := exec.Command("ip", c...).CombinedOutput(); err != nil {
			f.Close()
			return nil, fmt.Errorf("ip %s: %v: %s", strings.Join(c, " "), err, strings.TrimSpace(string(out)))
		}
	}
	return f, nil
}

// checkMeshHost: a *MeshRangeConflict when the network's ranges overlap the
// host's addresses, routes (the TUN name's own left out), default gateways
// or protect.
func checkMeshHost(name string, v mesh.NetworkView, protect []netip.Prefix) error {
	host, err := hostPrefixes(name)
	if err != nil {
		return err
	}
	return MeshHostConflict(meshWantPrefixes(v), append(host, protect...))
}

// hostPrefixes: the host's interface addresses, the destinations of its
// routes in every table (IPv4 and IPv6) and their default gateways (one
// address each), default routes and the TUN own left out.
func hostPrefixes(own string) ([]netip.Prefix, error) {
	out := interfacePrefixes(own)
	for _, family := range []string{"-4", "-6"} {
		b, err := exec.Command("ip", family, "route", "show", "table", "all").Output()
		if err != nil {
			if family == "-6" {
				continue // no IPv6 on the host
			}
			return nil, fmt.Errorf("reading the host's routes: %v", err)
		}
		out = append(out, ParseIPRoutes(string(b), own)...)
		for _, gw := range ParseDefaultGateways(string(b), own) {
			out = append(out, netip.PrefixFrom(gw, gw.BitLen()))
		}
	}
	return out, nil
}
