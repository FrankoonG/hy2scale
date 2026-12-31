// Package geostore keeps the client's GeoIP databases (after hy2scale's
// node store): local MaxMind-format databases (.mmdb) that the user installs
// or that automatic updates fetch from the publishers the public-services
// list names. Reading and lookups are core/geoip; this package adds the files,
// uploads, automatic updates and their metadata. Nothing is bundled:
// without a database there is simply no geo information.
//
// Databases live in one directory as city.mmdb, country.mmdb and asn.mmdb
// (one per kind). A city database also answers country questions; every
// loaded database contributes what it knows to a lookup (city, then
// country, then asn). Databases are swapped in place while lookups run.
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

// DBInfo describes one loaded database.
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
	Mode      string     `json:"mode"` // manual | auto
	Databases []DBInfo   `json:"databases"`
	Auto      AutoStatus `json:"auto"`
}

// Store holds the databases of one directory.
type Store struct {
	// UserAgent of the downloads; set before Load.
	UserAgent string

	dir string
	set *core.Set

	srcMu sync.Mutex
	src   map[string]string // kind → source of the loaded database

	install sync.Mutex // one upload / removal at a time

	metaMu sync.Mutex // meta (meta.json)
	meta   meta

	auto autoState // automatic updates (auto.go)

	places placesState // the city database's places (places.go)
}

// New is the store of dir (created when needed); Load opens what is there.
func New(dir string) *Store {
	s := &Store{dir: dir, set: core.NewSet(), src: map[string]string{}}
	s.auto.init()
	return s
}

// Dir is the store's directory.
func (s *Store) Dir() string { return s.dir }

// Path is the file of a kind.
func (s *Store) Path(kind string) string { return filepath.Join(s.dir, kind+".mmdb") }

// Load opens the databases found in the directory and removes leftovers of
// interrupted uploads. A file that does not open is logged and skipped.
func (s *Store) Load() {
	s.install.Lock()
	defer s.install.Unlock()
	s.loadMeta()
	if m, _ := filepath.Glob(filepath.Join(s.dir, ".upload-*")); len(m) > 0 {
		for _, f := range m {
			os.Remove(f)
		}
	}
	for _, k := range Kinds {
		p := s.Path(k)
		if _, err := os.Stat(p); err != nil {
			continue
		}
		d, err := core.Open(p)
		if err != nil {
			log.Printf("[geostore] %s: %v", p, err)
			continue
		}
		in := d.Info()
		if in.Kind != k {
			log.Printf("[geostore] %s holds a %s database; ignored", p, in.Kind)
			d.Close()
			continue
		}
		src := s.fileMeta(k).source()
		s.swap(k, d, src)
		log.Printf("[geostore] loaded %s (%s from %s, built %s)", p, in.Type, src, in.Build)
	}
}

// Close closes every database.
func (s *Store) Close() { s.stopPlaces(); s.set.Close() }

// Available says whether any database is loaded.
func (s *Store) Available() bool { return s.set.Available() }

// Lookup answers what the loaded databases know about ip, names in lang
// (an API language: en, zh, ko …).
func (s *Store) Lookup(ip netip.Addr, lang string) Result { return s.set.Lookup(ip, lang) }

// LookupString is Lookup of a textual address ("[v6]" accepted).
func (s *Store) LookupString(ip, lang string) Result { return s.set.LookupString(ip, lang) }

// PolicyGeoIP is the dst_geo / dst_asn hook of the policy rules.
func (s *Store) PolicyGeoIP(ip netip.Addr) (country string, asn uint) { return s.set.PolicyGeoIP(ip) }

// Status lists the loaded databases and the state of automatic updates.
func (s *Store) Status() Status {
	st := Status{Databases: []DBInfo{}}
	s.srcMu.Lock()
	for _, in := range s.set.Infos() {
		st.Databases = append(st.Databases, dbInfo(in, s.src[in.Kind]))
	}
	s.srcMu.Unlock()
	st.Available = len(st.Databases) > 0
	st.Mode, st.Auto = s.autoStatus()
	return st
}

// loaded says whether a database of kind is loaded.
func (s *Store) loaded(kind string) bool { return s.set.Loaded(kind) }

// swap installs d as kind (nil = remove), from source, and closes the one
// it replaces once no lookup uses it.
func (s *Store) swap(kind string, d *core.DB, source string) {
	if kind == KindCity {
		// the places build reads the file: stopped before it is replaced
		s.stopPlaces()
		defer s.refreshPlaces()
	}
	s.srcMu.Lock()
	defer s.srcMu.Unlock()
	if d != nil {
		s.src[kind] = source
		s.set.Put(d)
	} else {
		delete(s.src, kind)
		s.set.Remove(kind)
	}
}

// Remove deletes the database of kind.
func (s *Store) Remove(kind string) error {
	if !ValidKind(kind) {
		return fmt.Errorf("unknown kind %q", kind)
	}
	s.install.Lock()
	defer s.install.Unlock()
	s.swap(kind, nil, "")
	if err := os.Remove(s.Path(kind)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	s.setFileMeta(kind, nil)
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

// Set is the live set of databases: an install or a removal changes it in
// place, so a user of it never needs a new one.
func (s *Store) Set() *core.Set { return s.set }

// installTemp installs tmp; want = the kind it must be ("" = any; else it
// must also have that kind's data for well-known addresses).
func (s *Store) installTemp(tmp, want string, fm fileMeta) (DBInfo, error) {
	defer os.Remove(tmp)
	d, err := core.Open(tmp)
	if err != nil {
		return DBInfo{}, err
	}
	kind, typ, hasData := d.Info().Kind, d.Info().Type, d.HasData(d.Info().Kind)
	d.Close()
	if want != "" {
		if kind != want {
			return DBInfo{}, fmt.Errorf("%w: a %s database (%s), expected %s", ErrInvalid, kind, typ, want)
		}
		if !hasData {
			return DBInfo{}, fmt.Errorf("%w: no %s data for well-known addresses", ErrInvalid, kind)
		}
	}

	s.install.Lock()
	defer s.install.Unlock()
	dst := s.Path(kind)
	if runtime.GOOS == "windows" {
		// a mapped file cannot be replaced there
		s.swap(kind, nil, "")
	}
	if err := os.Rename(tmp, dst); err != nil {
		return DBInfo{}, err
	}
	nd, err := core.Open(dst)
	if err != nil {
		return DBInfo{}, err
	}
	if fm.Source == "" {
		fm.Source = SourceUpload
	}
	s.setFileMeta(kind, &fm)
	s.swap(kind, nd, fm.Source)
	in := nd.Info()
	log.Printf("[geostore] installed %s (%s from %s, built %s)", dst, in.Type, fm.Source, in.Build)
	return dbInfo(in, fm.Source), nil
}

func dbInfo(in core.Info, source string) DBInfo {
	return DBInfo{Kind: in.Kind, Type: in.Type, Source: source, Build: in.Build, Size: in.Size,
		Languages: in.Languages, IPVersion: in.IPVersion, Nodes: in.Nodes}
}
