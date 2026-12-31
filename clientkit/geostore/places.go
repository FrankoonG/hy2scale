package geostore

import (
	"context"
	"errors"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	core "github.com/FrankoonG/hy2scale/core/geoip"
)

// The places of the city database (countries, their first-level regions,
// the cities of each), for choosing a place in a rule: core makes the
// list, which reads the whole database (seconds). It is made once per
// database build, in the background, and kept beside the database.

// Place is one entry of a list: Key is what a rule stores (a country code,
// or an English name), Name is shown.
type Place = core.Place

// PlacesAnswer is GET /v1/geoip/places: State none (no city database),
// building, or ready with the list asked for.
type PlacesAnswer struct {
	State string  `json:"state"`
	Items []Place `json:"items"`
}

// PlaceStates.
const (
	PlacesNone     = "none"
	PlacesBuilding = "building"
	PlacesReady    = "ready"
)

type placesState struct {
	mu      sync.Mutex
	list    *core.Places
	cancel  context.CancelFunc
	done    chan struct{}
	pending bool // the list is being made
}

func (s *Store) placesPath() string { return filepath.Join(s.dir, "places.bin") }

// stopPlaces stops making the list and waits until the database file is
// closed (Windows cannot replace a mapped file).
func (s *Store) stopPlaces() {
	p := &s.places
	p.mu.Lock()
	cancel, done := p.cancel, p.done
	p.cancel, p.done = nil, nil
	p.mu.Unlock()
	if cancel != nil {
		cancel()
		<-done
	}
}

// refreshPlaces follows the city database: its list from the kept file
// when that is of this database, else made anew in the background; none
// without the database.
func (s *Store) refreshPlaces() {
	s.stopPlaces()
	os.Remove(filepath.Join(s.dir, "places.json.gz")) // up to 1.0.0-rc.4
	p := &s.places
	in, ok := s.cityInfo()
	var list *core.Places
	if ok {
		list = s.readPlaces(in)
	}
	if !ok || list != nil {
		p.mu.Lock()
		p.list, p.pending = list, false
		p.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	p.mu.Lock()
	p.list, p.pending, p.cancel, p.done = nil, true, cancel, done
	p.mu.Unlock()
	go func() {
		defer close(done)
		defer cancel()
		t0 := time.Now()
		list, err := makePlaces(ctx, s.Path(KindCity))
		p.mu.Lock()
		defer p.mu.Unlock()
		if err != nil {
			if !errors.Is(err, context.Canceled) {
				log.Printf("[geostore] places: %v", err)
				p.pending = false
			}
			return
		}
		p.list, p.pending = list, false
		log.Printf("[geostore] places: %d countries in %s", len(list.List("", "", "en")), time.Since(t0).Round(time.Second))
		s.writePlaces(list)
	}()
}

func (s *Store) cityInfo() (core.Info, bool) {
	for _, in := range s.set.Infos() {
		if in.Kind == KindCity {
			return in, true
		}
	}
	return core.Info{}, false
}

// makePlaces reads the database at path, opened for this alone: the one in
// use may be replaced meanwhile.
func makePlaces(ctx context.Context, path string) (*core.Places, error) {
	db, err := core.Open(path)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	return db.Places(ctx)
}

// readPlaces is the kept list when it is of the database in describes.
func (s *Store) readPlaces(in core.Info) *core.Places {
	b, err := os.ReadFile(s.placesPath())
	if err != nil {
		return nil
	}
	if list, err := core.ParsePlaces(b); err == nil && list.Of(in) {
		return list
	}
	return nil
}

func (s *Store) writePlaces(list *core.Places) {
	tmp := s.placesPath() + ".tmp"
	err := os.WriteFile(tmp, list.Bytes(), 0o600)
	if err == nil {
		err = os.Rename(tmp, s.placesPath())
	}
	if err != nil {
		os.Remove(tmp)
		log.Printf("[geostore] places: not kept: %v", err)
	}
}

// Places lists the countries (country empty), a country's regions (region
// empty) or a region's cities, named in lang and sorted by that name.
func (s *Store) Places(country, region, lang string) PlacesAnswer {
	p := &s.places
	p.mu.Lock()
	list, pending := p.list, p.pending
	p.mu.Unlock()
	switch {
	case list != nil:
		return PlacesAnswer{State: PlacesReady, Items: list.List(country, region, lang)}
	case pending:
		return PlacesAnswer{State: PlacesBuilding, Items: []Place{}}
	}
	return PlacesAnswer{State: PlacesNone, Items: []Place{}}
}
