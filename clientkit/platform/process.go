package platform

import "net/netip"

// Process identifies the program that owned a socket when it was looked up.
// Fields may be empty when the OS does not allow a complete lookup.
type Process struct {
	PID        int
	Name, Path string
	// App, AppPath: the app the program belongs to, itself when it is one
	// (macOS: the app bundle; Windows: the app's main program).
	App, AppPath string
	// AppRoot: set for a background service, the folder its app is
	// installed in (nothing else ties a service to its app).
	AppRoot string
}

// ProcessFinder is an optional platform capability for attributing captured
// TCP and UDP sockets. TCP matches both endpoints; UDP matches the local
// endpoint and may be unable to identify a unique owner.
type ProcessFinder interface {
	FindProcess(network string, local, remote netip.AddrPort) (Process, bool)
}
