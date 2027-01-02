package geostore

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime/debug"
	"sync"
	"time"

	core "github.com/FrankoonG/hy2scale/core/geoip"
)

// The places of the city database (GET /v1/geoip/places), for choosing a
// dst_geo value step by step. Making the list reads the whole database, so
// it is made in the background when it is first asked for and kept beside
// the database (places.bin) for as long as that is the same. In memory
// there is only the list as stored, dropped when nobody asks for a while.

// Place is one entry of a list of places.
type Place = core.Place

// States of the places.
const (
	PlacesNone     = "none" // no city database, or none that can be read
	PlacesBuilding = "building"
	PlacesReady    = "ready"
)

// PlacesAnswer is GET /v1/geoip/places.
type PlacesAnswer struct {
	State string  `json:"state"`
	Items []Place `json:"items"`
}

// PlacesIdle: how long the list stays in memory after it was last asked
// for, and how long a failed one is not tried again (a variable for tests).
var PlacesIdle = 5 * time.Minute

type placesState struct {
	mu     sync.Mutex
	list   *core.Places
	idle   *time.Timer // drops list
	hold   int         // the city database is being replaced: no build may start
	cancel context.CancelFunc
	done   chan struct{} // of the running build; nil = none runs
	failed core.Info     // the database the last build failed for
	retry  time.Time     // when that may be tried again
	closed bool
}

func (s *Store) placesPath() string { return filepath.Join(s.dir, "places.bin") }

// cityInfo describes the loaded city database.
func (s *Store) cityInfo() (core.Info, bool) {
	for _, in := range s.set.Infos() {
		if in.Kind == KindCity {
			return in, true
		}
	}
	return core.Info{}, false
}

// Places is one level of the places of the city database: the countries
// (country ""), a country's regions (region ""), or a region's cities,
// named in lang (en, zh, ko) and sorted by that name. The first call for
// a database starts making the list.
func (s *Store) Places(country, region, lang string) PlacesAnswer {
	list, state := s.places.get(s)
	if list == nil {
		return PlacesAnswer{State: state, Items: []Place{}}
	}
	return PlacesAnswer{State: state, Items: list.List(country, region, lang)}
}

// get is the list, or why there is none now.
func (p *placesState) get(s *Store) (*core.Places, string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.hold > 0 {
		return nil, PlacesBuilding
	}
	in, ok := s.cityInfo()
	if !ok || p.closed {
		return nil, PlacesNone
	}
	if p.list == nil && p.done == nil {
		if b, err := os.ReadFile(s.placesPath()); err == nil {
			if l, err := core.ParsePlaces(b); err == nil && l.Of(in) {
				p.list = l
			}
		}
	}
	switch {
	case p.list != nil:
		p.keep()
		return p.list, PlacesReady
	case p.done != nil:
		return nil, PlacesBuilding
	case p.failed.Type == in.Type && p.failed.Build == in.Build && time.Now().Before(p.retry):
		return nil, PlacesNone
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	p.cancel, p.done = cancel, done
	go func() {
		defer close(done)
		defer cancel()
		t0 := time.Now()
		l, err := s.buildPlaces(ctx, in)
		p.mu.Lock()
		p.cancel, p.done = nil, nil
		switch {
		case err == nil:
			p.list = l
			p.keep()
			log.Printf("[geostore] list of places made in %s (%d KB)", time.Since(t0).Round(100*time.Millisecond), len(l.Bytes())>>10)
		case !errors.Is(err, context.Canceled):
			p.failed, p.retry = in, time.Now().Add(PlacesIdle)
			log.Printf("[geostore] list of places: %v", err)
		}
		p.mu.Unlock()
		debug.FreeOSMemory() // the build's; a node may have little
	}()
	return nil, PlacesBuilding
}

// keep restarts the time the list stays in memory; p.mu is held.
func (p *placesState) keep() {
	if p.idle != nil {
		p.idle.Stop()
	}
	l := p.list
	p.idle = time.AfterFunc(PlacesIdle, func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.list == l {
			p.list = nil
		}
	})
}

// buildPlaces makes the list from the city database's file, opened on its
// own so that lookups and the loaded database do not wait for it, and
// writes it beside the database.
func (s *Store) buildPlaces(ctx context.Context, in core.Info) (*core.Places, error) {
	path := s.Path(s.activeID(KindCity))
	d, err := core.Open(path)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	l, err := d.Places(ctx)
	if err != nil {
		return nil, err
	}
	if !l.Of(in) {
		return nil, fmt.Errorf("%s is not the database loaded (%s, built %s)", path, in.Type, in.Build)
	}
	if err := s.writePlaces(l.Bytes()); err != nil {
		log.Printf("[geostore] list of places not kept: %v", err) // made again next time
	}
	return l, nil
}

func (s *Store) writePlaces(b []byte) error {
	f, err := os.CreateTemp(s.dir, ".upload-places-*")
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(f.Name(), s.placesPath())
	}
	if err != nil {
		os.Remove(f.Name())
	}
	return err
}

// dropPlaces forgets the places before the city database changes: a
// running build is stopped and has closed the file when this returns (a
// mapped file cannot be replaced on Windows). None starts until resume.
func (s *Store) dropPlaces() (resume func()) {
	p := &s.places
	p.mu.Lock()
	p.hold++
	p.mu.Unlock()
	p.stop()
	// after the build, which may have ended by itself just now
	p.mu.Lock()
	p.list, p.retry = nil, time.Time{}
	p.mu.Unlock()
	os.Remove(s.placesPath())
	return func() {
		p.mu.Lock()
		p.hold--
		p.mu.Unlock()
	}
}

// stop ends a running build and waits for it.
func (p *placesState) stop() {
	p.mu.Lock()
	cancel, done := p.cancel, p.done
	p.mu.Unlock()
	if done != nil {
		cancel()
		<-done
	}
}

// closePlaces ends the places with the store.
func (s *Store) closePlaces() {
	p := &s.places
	p.mu.Lock()
	p.closed = true
	p.mu.Unlock()
	p.stop()
	p.mu.Lock()
	defer p.mu.Unlock()
	p.list = nil
	if p.idle != nil {
		p.idle.Stop()
	}
}
