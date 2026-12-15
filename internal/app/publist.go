package app

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/FrankoonG/hy2scale/core/mesh"
	"github.com/FrankoonG/hy2scale/core/publist"
	"github.com/FrankoonG/hy2scale/internal/pubip"
)

// publistHooks receive every accepted list (OnPublicList).
var publistHooks struct {
	sync.Mutex
	fns []func(*publist.List)
}

// OnPublicList calls fn with every accepted public-services list, at once
// with the current one if there is one.
func (a *App) OnPublicList(fn func(*publist.List)) {
	publistHooks.Lock()
	publistHooks.fns = append(publistHooks.fns, fn)
	publistHooks.Unlock()
	if u := a.publist; u != nil {
		if l := u.List(); l != nil {
			fn(l)
		}
	}
}

func (a *App) applyPublicList(l *publist.List) {
	// public-IP lookups: the list's servers (a configured list still wins)
	pubip.SetDefaults(l.IPLookups())
	if a.ifaces != nil && a.ifaces.pub != nil {
		a.ifaces.pub.Kick("")
	}
	publistHooks.Lock()
	fns := append([]func(*publist.List){}, publistHooks.fns...)
	publistHooks.Unlock()
	for _, fn := range fns {
		fn(l)
	}
}

// The public-services list (core/publist): GitHub addresses for lists and
// releases, the rendezvous services for member networks, public-IP lookups
// and GeoIP downloads. In use, in order: the user's own
// <data>/public-services.local.txt (unsigned), the last accepted signed list
// (kept in <data>/public-services.txt and .sig), the built-in copy.

// LocalListFile is the user's own list in the data directory.
const LocalListFile = "public-services.local.txt"

func (a *App) startPublicList(ctx context.Context, apply func(*publist.List), active func() bool) {
	path := ""
	if a.dataDir != "" {
		path = filepath.Join(a.dataDir, publist.FileName)
	}
	u := &publist.Updater{
		// fetched like any Go program would, with names resolved by the
		// public resolver (DoH), not the system's
		UserAgent: "Go-http-client/1.1",
		Client:    &http.Client{Transport: &http.Transport{DialContext: mesh.DialPublic, ForceAttemptHTTP2: true, TLSHandshakeTimeout: 10 * time.Second}},
		Apply: func(l *publist.List) {
			apply(l)
			a.applyPublicList(l)
		},
		Active: active,
		Local: func() ([]byte, error) {
			if a.dataDir == "" {
				return nil, nil
			}
			return os.ReadFile(filepath.Join(a.dataDir, LocalListFile))
		},
		Load: func() ([]byte, []byte, error) {
			if path == "" {
				return nil, nil, nil
			}
			text, err := os.ReadFile(path)
			if err != nil {
				return nil, nil, nil
			}
			sig, err := os.ReadFile(path + ".sig")
			return text, sig, err
		},
		Save: func(text, sig []byte) error {
			if path == "" {
				return nil
			}
			if err := writeFileAtomic(path+".sig", sig); err != nil {
				return err
			}
			return writeFileAtomic(path, text)
		},
	}
	u.Restore()
	a.publist = u
	go u.Run(ctx)
}

// PublicList keeps the public-services list (nil before Run).
func (a *App) PublicList() *publist.Updater { return a.publist }

func writeFileAtomic(path string, b []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
