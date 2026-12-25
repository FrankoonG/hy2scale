package iface

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// pingSocket opens an unprivileged ICMP datagram socket (the kernel sets
// the echo ID and hands it only its own replies), runs ctl on it before
// binding to laddr (invalid = any).
func pingSocket(v6 bool, laddr netip.Addr, ctl func(string, string, syscall.RawConn) error) (net.PacketConn, error) {
	fam, prot, nw := unix.AF_INET, unix.IPPROTO_ICMP, "udp4"
	if v6 {
		fam, prot, nw = unix.AF_INET6, unix.IPPROTO_ICMPV6, "udp6"
	}
	fd, err := unix.Socket(fam, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, prot)
	if err != nil {
		return nil, os.NewSyscallError("socket", err)
	}
	if ctl != nil {
		if err := ctl(nw, "", rawFD(fd)); err != nil {
			unix.Close(fd)
			return nil, err
		}
	}
	var sa unix.Sockaddr = &unix.SockaddrInet4{}
	if v6 {
		sa = &unix.SockaddrInet6{}
	}
	if laddr.IsValid() {
		if v6 {
			sa = &unix.SockaddrInet6{Addr: laddr.As16()}
		} else {
			sa = &unix.SockaddrInet4{Addr: laddr.As4()}
		}
	}
	if err := unix.Bind(fd, sa); err != nil {
		unix.Close(fd)
		return nil, os.NewSyscallError("bind", err)
	}
	f := os.NewFile(uintptr(fd), "icmp-echo")
	pc, err := net.FilePacketConn(f)
	f.Close()
	return pc, err
}

// rawFD gives a socket not yet wrapped by net to a Control hook.
type rawFD int

func (r rawFD) Control(f func(fd uintptr)) error { f(uintptr(r)); return nil }
func (rawFD) Read(func(fd uintptr) bool) error   { return errors.ErrUnsupported }
func (rawFD) Write(func(fd uintptr) bool) error  { return errors.ErrUnsupported }
