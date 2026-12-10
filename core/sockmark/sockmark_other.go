//go:build !linux

package sockmark

import (
	"context"
	"net"
	"net/http"
	"sync"
	"syscall"
	"time"
)

// Other platforms have no socket marks: only the application's hook runs.

func mark(_, _ string, _ syscall.RawConn) error { return nil }

func markConn(any) {}

// Available: never (no SO_MARK).
func Available() bool { return false }

var installOnce sync.Once

// Install routes the process-wide defaults (net.DefaultResolver with the
// pure-Go resolver, http.DefaultTransport) through the helpers once an
// application hook is installed; without one it does nothing.
func Install() {
	if !hooked() {
		return
	}
	installOnce.Do(func() {
		net.DefaultResolver.PreferGo = true
		net.DefaultResolver.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			return Dialer(net.Dialer{}).DialContext(ctx, network, address)
		}
		if t, ok := http.DefaultTransport.(*http.Transport); ok {
			t.DialContext = Dialer(net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext
		}
	})
}
