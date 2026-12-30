// Package geoip answers geo questions about IP addresses from local
// MaxMind-format databases (.mmdb). Nothing is downloaded and nothing is
// bundled: the program using it brings the files; without a database there
// is simply no geo information.
//
// A Set holds at most one database per kind (city, country, asn). A city
// database also answers country questions; every loaded database
// contributes what it knows to a lookup (city, then country, then asn).
// Databases are swapped in place while lookups run.
//
// DB.Places lists the places of a city database (country, region, city),
// for choosing a dst_geo value; its keys are what lookups answer.
//
// hy2scale's own store (uploads, automatic updates) is built on this
// package, so a lookup here gives the same answer as on a node, and
// Set.PolicyGeoIP is the dst_geo / dst_asn hook of core/policy.
package geoip

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	maxminddb "github.com/oschwald/maxminddb-golang/v2"
)

// Database kinds, in lookup order.
const (
	KindCity    = "city"
	KindCountry = "country"
	KindASN     = "asn"
)

// Kinds lists every kind in lookup order.
var Kinds = []string{KindCity, KindCountry, KindASN}

// ValidKind says whether k is a database kind.
func ValidKind(k string) bool { return k == KindCity || k == KindCountry || k == KindASN }

// ErrInvalid wraps every reason a file is not accepted as a database.
var ErrInvalid = errors.New("invalid database")

// Info describes one opened database.
type Info struct {
	Kind      string   `json:"kind"`
	Type      string   `json:"type"`            // database_type of the metadata
	Build     string   `json:"build,omitempty"` // RFC 3339, UTC
	Size      int64    `json:"size"`
	Languages []string `json:"languages"`
	IPVersion int      `json:"ip_version"`
	Nodes     int      `json:"nodes"`
}

// DB is one opened database.
type DB struct {
	r     *maxminddb.Reader
	info  Info
	probe fields // what the test lookups found
}

// Open opens and checks one database file: a MaxMind DB whose kind is
// told by its database_type or, for other schemas, by what its records
// hold (GeoIP2 / GeoLite2, DB-IP, IPLocate, ipinfo lite, ip-location-db).
// Errors wrap ErrInvalid when the file is not a usable database.
func Open(path string) (*DB, error) {
	r, err := maxminddb.Open(path)
	if err != nil {
		return nil, fmt.Errorf("%w: not a MaxMind DB file (%v)", ErrInvalid, err)
	}
	kind, probe, err := detect(r)
	if err != nil {
		r.Close()
		return nil, err
	}
	md := r.Metadata
	info := Info{Kind: kind, Type: md.DatabaseType, Languages: append([]string{}, md.Languages...),
		IPVersion: int(md.IPVersion), Nodes: int(md.NodeCount)}
	if md.BuildEpoch > 0 {
		info.Build = time.Unix(int64(md.BuildEpoch), 0).UTC().Format(time.RFC3339)
	}
	if fi, err := os.Stat(path); err == nil {
		info.Size = fi.Size()
	}
	return &DB{r: r, info: info, probe: probe}, nil
}

// Info describes the database.
func (d *DB) Info() Info { return d.info }

// HasData says whether the database has the data of kind for well-known
// addresses (the test lookups of Open).
func (d *DB) HasData(kind string) bool { return d.probe.has(kind) }

// Close closes the database (not one installed in a Set: the Set does).
func (d *DB) Close() error { return d.r.Close() }

// Set holds the databases lookups use, at most one per kind.
type Set struct {
	mu    sync.RWMutex // dbs; held (read) for the whole of a lookup
	dbs   map[string]*DB
	cache *lru
}

// NewSet is an empty set.
func NewSet() *Set { return &Set{dbs: map[string]*DB{}, cache: newLRU(4096)} }

// Add opens the database at path and installs it as the kind it is,
// replacing the one of that kind.
func (s *Set) Add(path string) (Info, error) {
	d, err := Open(path)
	if err != nil {
		return Info{}, err
	}
	s.Put(d)
	return d.info, nil
}

// Put installs d as its kind and closes the one it replaces once no lookup
// uses it. The set owns d afterwards.
func (s *Set) Put(d *DB) { s.swap(d.info.Kind, d) }

// Remove removes (and closes) the database of kind.
func (s *Set) Remove(kind string) { s.swap(kind, nil) }

// swap installs d as kind (nil = remove).
func (s *Set) swap(kind string, d *DB) {
	s.mu.Lock()
	old := s.dbs[kind]
	if d != nil {
		s.dbs[kind] = d
	} else {
		delete(s.dbs, kind)
	}
	s.cache.clear()
	s.mu.Unlock()
	if old != nil && old != d {
		old.r.Close() // no reader holds s.mu, so nothing uses old any more
	}
}

// Close closes every database.
func (s *Set) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, d := range s.dbs {
		d.r.Close()
		delete(s.dbs, k)
	}
	s.cache.clear()
}

// Available says whether any database is loaded.
func (s *Set) Available() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.dbs) > 0
}

// Loaded says whether a database of kind is loaded.
func (s *Set) Loaded(kind string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.dbs[kind] != nil
}

// Infos describes the loaded databases, in lookup order.
func (s *Set) Infos() []Info {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []Info{}
	for _, k := range Kinds {
		if d := s.dbs[k]; d != nil {
			out = append(out, d.info)
		}
	}
	return out
}

// KindOfType is the kind a database_type names ("" = not recognised).
func KindOfType(t string) string {
	l := strings.ToLower(t)
	switch {
	case strings.Contains(l, "city"):
		return KindCity
	case strings.Contains(l, "country"):
		return KindCountry
	case strings.Contains(l, "asn"):
		return KindASN
	}
	return ""
}

// probeIPs: addresses every real database (and MaxMind's test databases)
// has a record for.
var probeIPs = []string{
	"8.8.8.8", "1.1.1.1", "9.9.9.9", "208.67.222.222", "81.2.69.142", "216.160.83.56", "89.160.20.112",
	"2.125.160.216", "2001:4860:4860::8888", "2606:4700:4700::1111", "2001:218::", "2a02:cf40::",
}

// detect finds the kind of an open database: by its database_type, or for
// other schemas by what its records hold. The test lookups also prove that
// the data section decodes.
func detect(r *maxminddb.Reader) (string, fields, error) {
	byType := KindOfType(r.Metadata.DatabaseType)
	var seen fields
	found := false
	for _, s := range probeIPs {
		ip := netip.MustParseAddr(s)
		if ip.Is6() && r.Metadata.IPVersion == 4 {
			continue
		}
		var m map[string]any
		res := r.Lookup(ip)
		if err := res.Err(); err != nil {
			return "", seen, fmt.Errorf("%w: lookup failed (%v)", ErrInvalid, err)
		}
		if !res.Found() {
			continue
		}
		if err := res.Decode(&m); err != nil {
			return "", seen, fmt.Errorf("%w: record does not decode (%v)", ErrInvalid, err)
		}
		found = true
		seen.add(decodeRecord(m, append([]string{"en"}, r.Metadata.Languages...)))
	}
	if byType != "" {
		return byType, seen, nil
	}
	if !found {
		return "", seen, fmt.Errorf("%w: unsupported database type %q", ErrInvalid, r.Metadata.DatabaseType)
	}
	switch {
	case seen.city:
		return KindCity, seen, nil
	case seen.asn && !(seen.country && seen.continent):
		// ASN records often carry the AS's registration country too
		return KindASN, seen, nil
	case seen.country:
		return KindCountry, seen, nil
	}
	return "", seen, fmt.Errorf("%w: database type %q has no city, country or ASN data", ErrInvalid, r.Metadata.DatabaseType)
}

type fields struct{ city, country, continent, asn bool }

func (f *fields) add(r Result) {
	f.city = f.city || r.City != "" || r.Lat != nil
	f.country = f.country || r.Country != ""
	f.continent = f.continent || r.Continent != ""
	f.asn = f.asn || r.ASN != 0
}

// has says whether the probes found the data of kind.
func (f fields) has(kind string) bool {
	switch kind {
	case KindCity, KindCountry:
		return f.country
	case KindASN:
		return f.asn
	}
	return false
}
