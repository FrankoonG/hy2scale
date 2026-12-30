package geoip

import "strings"

// placeFields are the fields of a record that tell its place: the GeoIP2 /
// GeoLite2 names (also DB-IP's), and the flat ones of other publishers.
// Lookups and the list of places (places.go) read a place only through
// them, so a listed key is what PolicyPlace answers.
type placeFields struct {
	Country     any `maxminddb:"country"`
	Registered  any `maxminddb:"registered_country"`
	CountryCode any `maxminddb:"country_code"`
	CountryName any `maxminddb:"country_name"`
	City        any `maxminddb:"city"`
	Subs        any `maxminddb:"subdivisions"`
	State1      any `maxminddb:"state1"`
	State2      any `maxminddb:"state2"`
	Region      any `maxminddb:"region"`
	Subdivision any `maxminddb:"subdivision"`
}

// placeFieldsOf takes them from a decoded record.
func placeFieldsOf(m map[string]any) placeFields {
	return placeFields{Country: m["country"], Registered: m["registered_country"], CountryCode: m["country_code"],
		CountryName: m["country_name"], City: m["city"], Subs: m["subdivisions"], State1: m["state1"], State2: m["state2"],
		Region: m["region"], Subdivision: m["subdivision"]}
}

// placeName is a name as stored: by language, or (flat records) one text,
// which counts as English.
type placeName struct {
	langs map[string]any
	flat  string
}

// in is the name in the first of langs it exists in, and that language.
func (n placeName) in(langs ...string) (name, lang string) {
	if n.flat != "" {
		return n.flat, "en"
	}
	for _, l := range langs {
		if s := str(n.langs[l]); s != "" {
			return s, l
		}
	}
	return "", ""
}

// namesOf: the names of a GeoIP2 object (country, city, a subdivision).
func namesOf(v any) placeName {
	m, _ := v.(map[string]any)
	n, _ := m["names"].(map[string]any)
	return placeName{langs: n}
}

// flatName: the first of vs that is a text.
func flatName(vs ...any) placeName {
	for _, v := range vs {
		if s := str(v); s != "" {
			return placeName{flat: s}
		}
	}
	return placeName{}
}

// country: the ISO code in capitals ("" unknown) and the country's names.
func (f *placeFields) country() (string, placeName) {
	for _, v := range []any{f.Country, f.Registered} {
		if m, ok := v.(map[string]any); ok {
			if code := str(m["iso_code"]); code != "" {
				return strings.ToUpper(code), namesOf(m)
			}
		}
	}
	code, name := str(f.CountryCode), str(f.Country)
	if len(name) == 2 { // a code, not a name
		if code == "" {
			code = name
		}
		name = ""
	}
	return strings.ToUpper(code), flatName(f.CountryName, name)
}

// city: the city's names.
func (f *placeFields) city() placeName {
	if _, ok := f.City.(map[string]any); ok {
		return namesOf(f.City)
	}
	return flatName(f.City)
}

// province: the names of the first-level subdivision.
func (f *placeFields) province() placeName {
	if subs, ok := f.Subs.([]any); ok && len(subs) > 0 {
		return namesOf(subs[0])
	}
	return flatName(f.State1, f.Region, f.Subdivision, f.State2)
}

// region: the most specific subdivision in the first of langs, and that
// language.
func (f *placeFields) region(langs ...string) (name, lang string) {
	if subs, ok := f.Subs.([]any); ok && len(subs) > 0 {
		for i := len(subs) - 1; i >= 0; i-- {
			if name, lang = namesOf(subs[i]).in(langs...); name != "" {
				return name, lang
			}
		}
		return "", ""
	}
	return flatName(f.State2, f.Region, f.State1, f.Subdivision).in(langs...)
}
