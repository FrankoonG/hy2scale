//go:build !linux

package iface

import (
	"errors"
	"net"
	"net/netip"
	"syscall"
)

// pingSocket: unprivileged ping sockets are used on Linux only; elsewhere
// echo flows take a raw socket.
func pingSocket(v6 bool, laddr netip.Addr, ctl func(string, string, syscall.RawConn) error) (net.PacketConn, error) {
	return nil, errors.ErrUnsupported
}
