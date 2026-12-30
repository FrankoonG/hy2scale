package geoip

import (
	"bufio"
	"bytes"
	"compress/flate"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"hash/maphash"
	"io"
	"math"
	"net/netip"
	"sort"
	"strings"
)

// Place is one entry of a list of places. Key is what a dst_geo value of
// core/policy is made of: a country's two-letter code, or the English name
// of a region or a city, as PolicyPlace answers them ("CC", "CC/Region",
// "CC/Region/City"). Name is for showing.
type Place struct {
	Key  string `json:"key"`
	Name string `json:"name"`
}

// Places are the places a city database knows: countries, their
// first-level regions, the cities of each. They are kept compressed (one
// to two megabytes for the whole world), and List unpacks only the
// country asked for, so holding one costs little; Bytes and ParsePlaces
// store it, as making it reads the whole database. It never changes and
// may be used from several goroutines.
//
// A place a rule cannot name is left out: one without an English name, a
// city without a region, and names with a "/", which separates the parts
// of a rule's value.
type Places struct {
	b         []byte
	typ       string
	build     string
	countries []placeCountry
}

type placeCountry struct {
	code     string
	names    placeNames
	from, to int // its regions and cities in Places.b, compressed
}

// placeLangs are the languages names are kept in (the first is the key's);
// a name missing in one is the English one.
var placeLangs = [...]string{"en", "zh-CN", "ko"}

type placeNames [len(placeLangs)]string

// in is the name in a database language ("" = no name at all).
func (n placeNames) in(dbLang string) string {
	for i, l := range placeLangs {
		if l == dbLang && n[i] != "" {
			return n[i]
		}
	}
	return n[0]
}

// placeKey is how names compare in a rule's value (core/policy: trimmed,
// without case).
func placeKey(name string) string { return strings.ToLower(strings.TrimSpace(name)) }

// Places reads the places of the whole database: every record once, which
// takes seconds to minutes and a few megabytes of memory. It ends early
// with ctx's error. The database must stay open until it returns; a host
// that replaces the file meanwhile opens its own DB for this and, on
// Windows, first cancels and waits (a mapped file cannot be replaced there).
func (d *DB) Places(ctx context.Context) (*Places, error) {
	b := &placesBuilder{countries: map[string]*countryBuild{}, cities: map[uint64]struct{}{}, seed: maphash.MakeSeed()}
	var seen offsetSet // networks share records
	n := 0
	for res := range d.r.Networks() {
		if n++; n%1024 == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		if err := res.Err(); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
		}
		off := res.Offset()
		if seen.has(off) || privateNet(res.Prefix()) {
			continue
		}
		seen.add(off)
		var f placeFields
		if res.Decode(&f) == nil {
			b.add(&f)
		}
	}
	return b.finish(ctx, d.info.Type, d.info.Build)
}

// Of says whether p was made from the database in describes: one of the
// same type and build.
func (p *Places) Of(in Info) bool { return p.typ == in.Type && p.build == in.Build }

// List is one level of the places, sorted by the names shown: the
// countries (country ""), the regions of a country (region ""), or the
// cities of a region. lang is an API language (en, zh, ko); names missing
// in it are English. An unknown country or region has an empty list.
func (p *Places) List(country, region, lang string) []Place {
	want := DBLang(lang)
	out := []Place{}
	put := func(key string, n placeNames) {
		name := n.in(want)
		if name == "" {
			name = key
		}
		out = append(out, Place{Key: key, Name: name})
	}
	cc, rk := strings.ToUpper(strings.TrimSpace(country)), placeKey(region)
	if cc == "" {
		for _, c := range p.countries {
			put(c.code, c.names)
		}
	} else if i := sort.Search(len(p.countries), func(i int) bool { return p.countries[i].code >= cc }); i < len(p.countries) && p.countries[i].code == cc {
		c := p.countries[i]
		r := placeReader{r: bufio.NewReader(flate.NewReader(bytes.NewReader(p.b[c.from:c.to])))}
		for n := r.num(); n > 0 && r.err == nil; n-- {
			names, size := r.names(), r.num()
			switch {
			case r.err != nil:
			case rk == "":
				put(names[0], names)
				r.skip(size)
			case placeKey(names[0]) != rk:
				r.skip(size)
			default:
				for m := r.num(); m > 0; m-- {
					if city := r.names(); r.err == nil {
						put(city[0], city)
					} else {
						break
					}
				}
				n = 1 // the only region of that name
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Key < out[j].Key
	})
	return out
}

// Bytes is p to be stored, for ParsePlaces; not to be changed.
func (p *Places) Bytes() []byte { return p.b }

// The stored form: placesMagic, the checksum of what follows, the
// database's type and build, the number of countries, for each its code,
// its names and the length of its part, then the parts. A part is
// deflated: the number of regions, for each its names, the length of its
// cities, their number and their names. Numbers are uvarints, a text has
// its length before it, names equal to the English one are empty.
const placesMagic = "h2places1\n"

var errPlaces = errors.New("not a stored list of places, or a damaged one")

// ParsePlaces reads what Bytes gave; it fails when that is damaged or of
// another version. It keeps b.
func ParsePlaces(b []byte) (*Places, error) {
	h := len(placesMagic) + 4
	if len(b) < h || string(b[:len(placesMagic)]) != placesMagic ||
		binary.BigEndian.Uint32(b[len(placesMagic):]) != crc32.ChecksumIEEE(b[h:]) {
		return nil, errPlaces
	}
	src := bytes.NewReader(b[h:])
	r := placeReader{r: bufio.NewReader(src)}
	p := &Places{b: b, typ: r.text(), build: r.text()}
	at := 0
	for n := r.num(); n > 0 && r.err == nil; n-- {
		c := placeCountry{code: r.text(), names: r.names(), from: at}
		size := r.num()
		if size > uint64(len(b)-at) {
			return nil, errPlaces
		}
		at += int(size)
		c.to = at
		p.countries = append(p.countries, c)
	}
	start := len(b) - src.Len() - r.r.Buffered()
	if r.err != nil || start+at != len(b) {
		return nil, errPlaces
	}
	for i := range p.countries {
		p.countries[i].from += start
		p.countries[i].to += start
	}
	return p, nil
}

type placeReader struct {
	r   *bufio.Reader
	err error
}

func (r *placeReader) num() uint64 {
	if r.err != nil {
		return 0
	}
	var n uint64
	n, r.err = binary.ReadUvarint(r.r)
	return n
}

func (r *placeReader) text() string {
	n := r.num()
	if r.err == nil && n > math.MaxUint16 {
		r.err = errPlaces
	}
	if r.err != nil || n == 0 {
		return ""
	}
	b := make([]byte, n)
	_, r.err = io.ReadFull(r.r, b)
	return string(b)
}

func (r *placeReader) names() (n placeNames) {
	for i := range n {
		n[i] = r.text()
	}
	return n
}

func (r *placeReader) skip(n uint64) {
	if r.err == nil {
		_, r.err = io.CopyN(io.Discard, r.r, int64(n))
	}
}

func appendText(b []byte, s string) []byte {
	return append(binary.AppendUvarint(b, uint64(len(s))), s...)
}

func appendNames(b []byte, n placeNames) []byte {
	for _, s := range n {
		b = appendText(b, s)
	}
	return b
}

// placesBuilder gathers the places: cities only as the bytes to be stored,
// and which there are as hashes, as there are some hundred thousand.
type placesBuilder struct {
	countries map[string]*countryBuild // by code
	cities    map[uint64]struct{}      // 64-bit hashes: two cities share one practically never
	seed      maphash.Seed
}

type countryBuild struct {
	names   placeNames
	regions map[string]*regionBuild // by placeKey
}

type regionBuild struct {
	names  placeNames
	n      uint64 // cities
	cities []byte
}

func (b *placesBuilder) add(f *placeFields) {
	cc, name := f.country()
	if len(cc) != 2 || cc[0] < 'A' || cc[0] > 'Z' || cc[1] < 'A' || cc[1] > 'Z' {
		return
	}
	c := b.countries[cc]
	if c == nil {
		c = &countryBuild{regions: map[string]*regionBuild{}}
		b.countries[cc] = c
	}
	c.names.fill(name)
	prov := f.province()
	rk, ok := nameKey(prov)
	if !ok {
		return
	}
	r := c.regions[rk]
	if r == nil {
		r = &regionBuild{}
		c.regions[rk] = r
	}
	r.names.fill(prov)
	city := f.city()
	ck, ok := nameKey(city)
	if !ok {
		return
	}
	// no name has a "/"
	h := maphash.String(b.seed, cc+"/"+rk+"/"+ck)
	if _, ok := b.cities[h]; ok {
		return
	}
	b.cities[h] = struct{}{}
	var n placeNames
	n.fill(city)
	r.cities = appendNames(r.cities, n)
	r.n++
}

// nameKey is the placeKey of a name a rule can have.
func nameKey(n placeName) (string, bool) {
	en, _ := n.in("en")
	k := placeKey(en)
	return k, k != "" && !strings.Contains(k, "/") && len(k) <= math.MaxUint16
}

// fill takes the names n does not have yet.
func (n *placeNames) fill(from placeName) {
	for i, l := range placeLangs {
		if n[i] != "" {
			continue
		}
		s, _ := from.in(l)
		if s = strings.TrimSpace(s); len(s) <= math.MaxUint16 && (i == 0 || s != n[0]) {
			n[i] = strings.Clone(s)
		}
	}
}

func (b *placesBuilder) finish(ctx context.Context, typ, build string) (*Places, error) {
	b.cities = nil
	codes := make([]string, 0, len(b.countries))
	for cc := range b.countries {
		codes = append(codes, cc)
	}
	sort.Strings(codes)
	head := appendText(appendText(nil, typ), build)
	head = binary.AppendUvarint(head, uint64(len(codes)))
	var parts bytes.Buffer
	z, err := flate.NewWriter(&parts, flate.DefaultCompression)
	if err != nil {
		return nil, err
	}
	for _, cc := range codes {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		c := b.countries[cc]
		delete(b.countries, cc)
		keys := make([]string, 0, len(c.regions))
		for k := range c.regions {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		from := parts.Len()
		z.Reset(&parts)
		z.Write(binary.AppendUvarint(nil, uint64(len(keys)))) // writing to a Buffer does not fail
		for _, k := range keys {
			r := c.regions[k]
			n := binary.AppendUvarint(nil, r.n)
			h := binary.AppendUvarint(appendNames(nil, r.names), uint64(len(n)+len(r.cities)))
			z.Write(append(h, n...))
			z.Write(r.cities)
		}
		if err := z.Close(); err != nil {
			return nil, err
		}
		head = appendNames(appendText(head, cc), c.names)
		head = binary.AppendUvarint(head, uint64(parts.Len()-from))
	}
	h := len(placesMagic) + 4
	out := make([]byte, h, h+len(head)+parts.Len())
	copy(out, placesMagic)
	out = append(append(out, head...), parts.Bytes()...)
	binary.BigEndian.PutUint32(out[len(placesMagic):], crc32.ChecksumIEEE(out[h:]))
	return ParsePlaces(out)
}

// privateNets are the addresses Lookup never looks up (IsPrivate).
var privateNets = func() (out []netip.Prefix) {
	for _, s := range []string{"0.0.0.0/32", "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
		"224.0.0.0/4", "::/127", "fc00::/7", "fe80::/10", "ff00::/8"} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return append(out, cgnat)
}()

// privateNet says whether every address of p is private.
func privateNet(p netip.Prefix) bool {
	for _, n := range privateNets {
		if n.Bits() <= p.Bits() && n.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

// offsetSet is a set of offsets in a database: a bit for each, in blocks
// made as needed, so at most an eighth of the file and no growing copies.
type offsetSet map[uintptr]*[64]uint64

func (s offsetSet) has(o uintptr) bool {
	b := s[o>>12]
	return b != nil && b[o>>6&63]&(1<<(o&63)) != 0
}

func (s *offsetSet) add(o uintptr) {
	if *s == nil {
		*s = offsetSet{}
	}
	b := (*s)[o>>12]
	if b == nil {
		b = new([64]uint64)
		(*s)[o>>12] = b
	}
	b[o>>6&63] |= 1 << (o & 63)
}
