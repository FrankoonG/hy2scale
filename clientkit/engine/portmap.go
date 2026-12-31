package engine

import (
	"context"
	"crypto/rand"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/FrankoonG/hy2scale/core/punch/portmap"
)

// PunchAllowLoopback lets punching take a target's loopback candidates. For
// tests on one host only: a real punch never uses them.
var PunchAllowLoopback bool

// portmapCleanEvery: how often permanent UPnP mappings an earlier run left
// are looked for (the node's pace).
const portmapCleanEvery = 30 * time.Minute

// PortmapDescription is this install's description for its UPnP mappings:
// a random word-like name with nothing fixed in it, kept in
// <dir>/portmap.desc so it stays across restarts (a new one each run when
// dir is empty or cannot be written). Two installs on one LAN address then
// never share one, and a cleanup removes only this install's own.
func PortmapDescription(dir string) string {
	file := ""
	if dir != "" {
		file = filepath.Join(dir, "portmap.desc")
		if b, err := os.ReadFile(file); err == nil {
			if s := strings.TrimSpace(string(b)); s != "" && len(s) <= 32 {
				return s
			}
		}
	}
	desc := randomName()
	if file != "" {
		_ = os.WriteFile(file, []byte(desc+"\n"), 0o600)
	}
	return desc
}

// randomName: two to four random syllables, sometimes a number after.
func randomName() string {
	const cons, vows = "bdfgklmnprstvz", "aeiou"
	n := func(max int) int {
		var b [1]byte
		_, _ = rand.Read(b[:])
		return int(b[0]) % max
	}
	var s strings.Builder
	for i := 2 + n(3); i > 0; i-- {
		s.WriteByte(cons[n(len(cons))])
		s.WriteByte(vows[n(len(vows))])
	}
	if n(3) == 0 {
		s.WriteString(" " + strconv.Itoa(2+n(98)))
	}
	return s.String()
}

func newPortmap(opts Options) *portmap.Client {
	return portmap.New(portmap.Options{Logf: opts.Logf, Description: opts.PortmapDescription, Gateway: opts.Gateway, Gateway6: opts.Gateway6})
}

// portmapInUse: some enabled gateway punches with port mapping on.
func (e *Engine) portmapInUse() bool {
	for _, g := range e.Config().Gateways {
		if g.Punch != nil && !g.Disabled && !g.Punch.NoPortMap {
			return true
		}
	}
	return false
}

// cleanPortmaps removes the permanent UPnP mappings earlier runs of this
// install left (routers that take only permanent leases keep them when a
// run ends without deleting them): at start, then every half hour, while
// port mapping is in use.
func (e *Engine) cleanPortmaps(ctx context.Context) {
	for {
		if e.portmapInUse() {
			n, err := e.portmap.CleanupStale(ctx)
			if n > 0 {
				e.logf("punch: removed %d stale port mapping(s)", n)
			}
			_ = err // most routers have no UPnP
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(portmapCleanEvery):
		}
	}
}
