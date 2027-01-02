//go:build !windows

package engine

import "syscall"

// isNoRoute: no route to the destination, or no own address to reach it from.
func isNoRoute(e syscall.Errno) bool {
	return e == syscall.ENETUNREACH || e == syscall.EADDRNOTAVAIL
}
