package client

import (
	"context"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/FrankoonG/hy2scale/core/policy"
)

// This device's own connections to public services (the relays members and
// gateways are met on, resolvers over HTTPS, the DHT) are captured like any
// program's and leave by the exit the rules give them. While that exit is
// down they would be down with it, and with them the way to get it back:
// they go out by the uplink then, until the exit has been back for a while.
// An exit met over public services only is gone around as soon as it is down.

const (
	publicOutAfter  = 10 * time.Second // an exit down this long is gone around
	publicBackAfter = 60 * time.Second // and used again when up this long
)

// exitState is what publicWay asks of the engine.
type exitState interface {
	ExitUsable(paths []string) bool
	MetOnly(paths []string) bool
}

// publicWay follows the exits public services were found to use.
type publicWay struct {
	mu    sync.Mutex
	exits map[string]*publicExit // by their paths
}

type publicExit struct {
	paths []string
	up    bool
	since time.Time // of up
	out   bool      // gone around
}

// around reports whether the exit with these paths is gone around, and
// follows it from now on. state is asked for one not followed yet.
func (w *publicWay) around(paths []string, state exitState, now time.Time) bool {
	key := strings.Join(paths, "\n")
	w.mu.Lock()
	defer w.mu.Unlock()
	exit := w.exits[key]
	if exit == nil {
		if w.exits == nil {
			w.exits = map[string]*publicExit{}
		}
		exit = &publicExit{paths: paths, up: state.ExitUsable(paths), since: now}
		exit.out = !exit.up && state.MetOnly(paths)
		w.exits[key] = exit
	}
	return exit.out
}

// step takes the exits' state as of now; it reports whether one is gone
// around that was not, or the other way round.
func (w *publicWay) step(state exitState, now time.Time) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	changed := false
	for _, exit := range w.exits {
		if up := state.ExitUsable(exit.paths); up != exit.up {
			exit.up, exit.since = up, now
		}
		held := now.Sub(exit.since)
		switch {
		case !exit.up && !exit.out && (held >= publicOutAfter || state.MetOnly(exit.paths)):
			exit.out, changed = true, true
		case exit.up && exit.out && held >= publicBackAfter:
			exit.out, changed = false, true
		}
	}
	return changed
}

// forget drops what is known; it reports whether an exit was gone around.
func (w *publicWay) forget() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := false
	for _, exit := range w.exits {
		out = out || exit.out
	}
	w.exits = nil
	return out
}

// publicControl prepares a socket for a public service at address
// (mesh.SetPublicControl).
func (c *Client) publicControl(network, address string, conn syscall.RawConn) error {
	if c.rules.Load() == nil {
		return nil // not captured
	}
	dst, _ := netip.ParseAddrPort(address)
	addr := dst.Addr().Unmap()
	if addr.IsUnspecified() {
		addr = netip.Addr{} // the DHT's socket speaks to many: the default exit
	}
	d := c.eng.Explain(context.Background(), strings.TrimRight(network, "46"), "", addr, dst.Port())
	if d.Terminal.Type != policy.TermExit || len(d.Terminal.Paths) == 0 {
		return nil
	}
	if !c.public.around(d.Terminal.Paths, c.eng, time.Now()) {
		return nil
	}
	if bypass := c.plat.BypassControl(); bypass != nil {
		return bypass(network, address, conn)
	}
	return nil
}

// watchPublic moves the connections to public services when they are to
// leave by another way.
func (c *Client) watchPublic(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			var changed bool
			if c.rules.Load() == nil {
				changed = c.public.forget()
			} else {
				changed = c.public.step(c.eng, now)
			}
			if manager := c.overlay.Load(); changed && manager != nil {
				c.logf("public services: the exit went down or came back, connecting again")
				manager.RedialPublic()
			}
		}
	}
}
