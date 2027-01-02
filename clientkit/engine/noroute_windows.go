package engine

import "syscall"

// isNoRoute: no route to the destination, or no own address to reach it
// from (WSAENETUNREACH, WSAEADDRNOTAVAIL: syscall's constants of these
// names are not what Windows returns).
func isNoRoute(e syscall.Errno) bool { return e == 10051 || e == 10049 }
