//go:build windows

package portmap

import (
	"errors"
	"syscall"

	"golang.org/x/sys/windows"
)

// Windows reports ICMP port unreachable on a connected UDP socket as
// WSAECONNRESET.
func isRefusedErrno(err error) bool {
	return errors.Is(err, windows.WSAECONNRESET) || errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, windows.WSAECONNREFUSED)
}
