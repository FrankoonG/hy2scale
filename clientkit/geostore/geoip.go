// Package geostore keeps the client's GeoIP databases (after hy2scale's
// node store): local MaxMind-format databases (.mmdb) that the user installs
// or that automatic updates fetch from the publishers the public-services
// list names. Reading and lookups are core/geoip; this package adds the files,
// uploads, automatic updates and their metadata. Nothing is bundled:
// without a database there is simply no geo information.
//
// Databases live in one directory, each under its entry's id (entries.go):
// uploads as city.mmdb, country.mmdb and asn.mmdb, downloads as
// <source>-<kind>.mmdb. One per kind is loaded. A city database also
// answers country questions; every loaded database contributes what it
// knows to a lookup (city, then country, then asn). Databases are swapped
// in place while lookups run.
package geostore

import (
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sync"

	core "github.com/FrankoonG/hy2scale/core/geoip"
)

// Database kinds, in lookup order.
const (
	KindCity    = core.KindCity
	KindCountry = core.KindCountry
	KindASN     = core.KindASN
)

// Kinds lists every kind in lookup order.
var Kinds = core.Kinds

// ValidKind says whether k is a database kind.
func ValidKind(k string) bool { return core.ValidKind(k) }

// KindOfType is the kind a database_type names ("" = not recognised).
func KindOfType(t string) string { return core.KindOfType(t) }

// ErrInvalid wraps every reason an uploaded file is not accepted.
var ErrInvalid = core.ErrInvalid

// Result is what is known about one address.
type Result = core.Result

// IsPrivate says whether ip is never looked up.
func IsPrivate(ip netip.Addr) bool { return core.IsPrivate(ip) }

// DBLang is the database language used for an API language.
func DBLang(lang string) string { return core.DBLang(lang) }

// Database sources (DBInfo.Source).
const (
	SourceUpload   = "upload"
	SourceDBIP     = "dbip"
	SourceIPLocate = "iplocate"
)

// DBInfo describes one loaded database (GET /v1/geoip/status).
type DBInfo struct {
	Kind      string   `json:"kind"`
	Type      string   `json:"type"`
	Source    string   `json:"source"`          // upload | dbip | iplocate
	Build     string   `json:"build,omitempty"` // RFC 3339, UTC
	Size      int64    `json:"size"`
	Languages []string `json:"languages"`
	IPVersion int      `json:"ip_version"`
	Nodes     int      `json:"nodes"`
}

// Status is GET /v1/geoip/status.
type Status struct {
	Available bool       `json:"available"`
	Mode      string     `json:"mode"`      // manual | auto
	Databases []DBInfo   `json:"databases"` // the loaded ones
	Auto      AutoStatus `json:"auto"`
	Entries   []Entry    `json:"entries"`
}

// Store holds the databases of one directory.
type Store struct {
	// UserAgent of the downloads; set before Load.
	UserAgent string

	dir string
	set *core.Set

	srcMu  sync.Mutex
	active map[string]string    // kind → entry of the loaded database
	files  map[string]core.Info // entry → its file, loaded or not

	changeMu sync.Mutex // one change of what is on at a time
	install  sync.Mutex // one change of the files or of what is loaded at a time

	metaMu sync.Mutex // meta (meta.json)
	meta   meta

	auto autoState // automatic updates (auto.go)

	places placesState // places of the city database (places.go)
}

// New is the store of dir (created when needed); Load opens what is there.
func New(dir string) *Store {
	s := &Store{dir: dir, set: core.NewSet(), active: map[string]string{}, files: map[string]core.Info{}}
	s.auto.init()
	return s
}

// Dir is the store's directory.
func (s *Store) Dir() string { return s.dir }

// Path is the file of an entry (an upload's id is its kind).
func (s *Store) Path(id string) string { return filepath.Join(s.dir, id+".mmdb") }

// Load opens the databases found in the directory, those of the automatic
// entries that are on and the installed ones, and removes leftovers of
// interrupted uploads. A file that does not open is logged and skipped.
func (s *Store) Load() {
	s.install.Lock()
	defer s.install.Unlock()
	s.loadMeta()
	s.auto.enable(s.storedAuto())
	os.Remove(filepath.Join(s.dir, "places.json.gz")) // up to 1.0.0-rc.4
	if m, _ := filepath.Glob(filepath.Join(s.dir, ".upload-*")); len(m) > 0 {
		for _, f := range m {
			os.Remove(f)
		}
	}
	for _, id := range append(AutoIDs(), Kinds...) {
		p, k := s.Path(id), kindOf(id)
		if _, err := os.Stat(p); err != nil {
			continue
		}
		d, err := core.Open(p)
		if err != nil {
			log.Printf("[geostore] %s: %v", p, err)
			continue
		}
		in := d.Info()
		d.Close()
		if in.Kind != k {
			log.Printf("[geostore] %s holds a %s database; ignored", p, in.Kind)
			continue
		}
		s.setFile(id, &in)
	}
	s.adopt()
	for _, k := range Kinds {
		s.activate(k, false)
	}
}

// Close closes every database.
func (s *Store) Close() {
	s.closePlaces()
	s.set.Close()
}

// Available says whether any database is loaded.
func (s *Store) Available() bool { return s.set.Available() }

// Lookup answers what the loaded databases know about ip, names in lang
// (an API language: en, zh, ko …).
func (s *Store) Lookup(ip netip.Addr, lang string) Result { return s.set.Lookup(ip, lang) }

// LookupString is Lookup of a textual address ("[v6]" accepted).
func (s *Store) LookupString(ip, lang string) Result { return s.set.LookupString(ip, lang) }

// PolicyGeoIP is the dst_geo / dst_asn hook of the policy rules.
func (s *Store) PolicyGeoIP(ip netip.Addr) (country string, asn uint) { return s.set.PolicyGeoIP(ip) }

// PolicyPlace is PolicyGeoIP with the region and city (dst_geo places).
func (s *Store) PolicyPlace(ip netip.Addr) (country, region, city string, asn uint) {
	return s.set.PolicyPlace(ip)
}

// Status lists the loaded databases and the state of automatic updates.
func (s *Store) Status() Status {
	st := Status{Databases: []DBInfo{}}
	for _, in := range s.set.Infos() {
		st.Databases = append(st.Databases, dbInfo(in, s.fileMeta(s.activeID(in.Kind)).source()))
	}
	st.Available = len(st.Databases) > 0
	st.Mode, st.Auto = s.autoStatus()
	st.Entries = s.entries()
	return st
}

// swap loads d as kind, the file of entry id (nil = none), and closes the
// one it replaces once no lookup uses it.
func (s *Store) swap(kind, id string, d *core.DB) {
	s.srcMu.Lock()
	defer s.srcMu.Unlock()
	if d != nil {
		s.active[kind] = id
		s.set.Put(d)
	} else {
		delete(s.active, kind)
		s.set.Remove(kind)
	}
}

// Remove deletes the file of an entry: an upload (id = its kind), or what
// an automatic one downloaded.
func (s *Store) Remove(id string) error {
	if !ValidKind(id) && !ValidAuto(id) {
		return fmt.Errorf("unknown database %q", id)
	}
	s.install.Lock()
	defer s.install.Unlock()
	kind := kindOf(id)
	if s.activeID(kind) == id {
		if kind == KindCity {
			defer s.dropPlaces()()
		}
		s.swap(kind, "", nil)
	}
	err := os.Remove(s.Path(id))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		s.activate(kind, false)
		return err
	}
	s.setFile(id, nil)
	s.setFileMeta(id, nil)
	s.activate(kind, false)
	return nil
}

// InstallFile installs the database at path (any of Install's forms) as an
// upload; the file itself is read, never moved or changed.
func (s *Store) InstallFile(path string) (DBInfo, error) {
	f, err := os.Open(path)
	if err != nil {
		return DBInfo{}, err
	}
	defer f.Close()
	return s.Install(&capped{r: f, n: MaxUpload})
}

// Set is the live set of databases: whatever changes them does it in
// place, so a user of it never needs a new one.
func (s *Store) Set() *core.Set { return s.set }

// installTemp keeps tmp as the file of the automatic entry id, whose kind it
// must be, with that kind's data for well-known addresses ("" = an upload,
// of any kind).
func (s *Store) installTemp(tmp, id string, fm fileMeta) (DBInfo, error) {
	defer os.Remove(tmp)
	d, err := core.Open(tmp)
	if err != nil {
		return DBInfo{}, err
	}
	in, hasData := d.Info(), d.HasData(d.Info().Kind)
	d.Close()
	if id == "" {
		id = in.Kind
	} else if want := kindOf(id); in.Kind != want {
		return DBInfo{}, fmt.Errorf("%w: a %s database (%s), expected %s", ErrInvalid, in.Kind, in.Type, want)
	} else if !hasData {
		return DBInfo{}, fmt.Errorf("%w: no %s data for well-known addresses", ErrInvalid, in.Kind)
	}

	s.install.Lock()
	defer s.install.Unlock()
	inUse := s.activeID(in.Kind) == id
	if inUse && in.Kind == KindCity {
		defer s.dropPlaces()()
	}
	if inUse && runtime.GOOS == "windows" {
		s.swap(in.Kind, "", nil) // a mapped file cannot be replaced there
	}
	dst := s.Path(id)
	if err := os.Rename(tmp, dst); err != nil {
		s.activate(in.Kind, false)
		return DBInfo{}, err
	}
	s.setFileMeta(id, &fm)
	s.setFile(id, &in)
	log.Printf("[geostore] installed %s (%s from %s, built %s)", dst, in.Type, fm.Source, in.Build)
	s.activate(in.Kind, inUse)
	return dbInfo(in, fm.Source), nil
}

func dbInfo(in core.Info, source string) DBInfo {
	return DBInfo{Kind: in.Kind, Type: in.Type, Source: source, Build: in.Build, Size: in.Size,
		Languages: in.Languages, IPVersion: in.IPVersion, Nodes: in.Nodes}
}
