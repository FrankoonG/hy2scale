//go:build linux

package app

import (
	"fmt"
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
func openMeshTUN(name string, mtu int, v mesh.NetworkView) (*os.File, error) {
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
		cmds = append(cmds, []string{"addr", "replace", v.IPv4.String() + "/32", "dev", name})
		if v.IPv4Prefix.IsValid() {
			cmds = append(cmds, []string{"route", "replace", v.IPv4Prefix.Masked().String(), "dev", name, "src", v.IPv4.String()})
		}
	}
	if v.IPv6.IsValid() {
		cmds = append(cmds, []string{"-6", "addr", "replace", v.IPv6.String() + "/128", "dev", name, "nodad"})
		if v.IPv6Prefix.IsValid() {
			cmds = append(cmds, []string{"-6", "route", "replace", v.IPv6Prefix.Masked().String(), "dev", name, "src", v.IPv6.String()})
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
