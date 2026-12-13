// Package publist is the list of public services: GitHub addresses (the
// official origin and mirrors, for repository files and for release
// downloads), Mainline DHT routers, Nostr relays, MQTT brokers, STUN servers,
// public-IP lookups, GeoIP downloads and denied hosts.
//
// Three lists, in order of use: a local file of the user's own (unsigned;
// the project is open source, nothing to hide), the newest signed list
// accepted from the repository (published on the branch Branch), and the
// built-in copy (default.txt, compiled in). Every service works from the
// built-in list when no list can be fetched; an accepted list's GitHub
// addresses decide where later lists (and release downloads) come from.
//
// The list is signed by the release workflow with the release signing key.
// Mirrors are third parties: the signature keeps one from rewriting the list
// (and so locking clients onto itself or swapping the rendezvous services).
// The signed message is Domain followed by the list's exact bytes, so a
// binary-manifest signature can never stand in for a list signature, nor the
// reverse (a manifest is JSON and never starts with Domain).
package publist

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	// Repo is the GitHub repository that publishes the list and the releases.
	Repo = "FrankoonG/hy2scale"
	// Branch carries the signed list and the latest version file.
	Branch = "public-services"
	// FileName is the list; its signature is FileName + ".sig".
	FileName = "public-services.txt"
	// VersionFile holds the latest stable release's version.
	VersionFile = "hy2scale-version.txt"
	// Domain prefixes the signed message.
	Domain = "hy2scale/public-services/v1\n"

	// MaxList bounds a list; MaxSig its signature file.
	MaxList = 64 << 10
	MaxSig  = 4 << 10

	maxPerSection = 256
)

// Origin is the GitHub address that means GitHub itself (raw.githubusercontent.com
// for repository files, github.com for release downloads).
const Origin = "origin"

// GitHub address templates. A raw address may use {repo}, {ref}, {path} or
// {url} (the official raw.githubusercontent.com URL); a release address may
// use {url} (the official github.com URL) or {path} (the part after
// github.com/).

//go:embed default.txt
var defaultText []byte

// Default is the built-in list (default.txt, sequence 0).
func Default() *List {
	l, err := ParseSource(defaultText)
	if err != nil {
		panic("publist: built-in list: " + err.Error())
	}
	return l
}

// BuiltinRaw and BuiltinRelease are the built-in list's GitHub addresses.
var (
	BuiltinRaw     = Default().Raw
	BuiltinRelease = Default().Release
)

// keys are the release signing keys by id (internal/buildsig carries the
// same ones for binaries; keep both in step).
var keys = map[string]string{
	"hy2scale-1": "qacIdvM9YVk+SbRNEsSiXqTyxTizsKKlJm06Z1KyYlc=",
}

// ExtraKey is an additional trusted key "id:base64" for test builds and
// tests. Release builds never set it; it cannot replace a release key id.
var ExtraKey string

var (
	ErrInvalid  = errors.New("invalid public-services list")
	ErrSig      = errors.New("public-services list signature does not verify")
	ErrStale    = errors.New("public-services list is not newer")
	ErrExpired  = errors.New("public-services list has expired")
	ErrNotFound = errors.New("public-services list not found")
)

// Entry is a relay, broker or STUN server.
type Entry struct {
	Address string `json:"address"`
	// NeedsPermission: the operator has not allowed this use; release builds
	// keep it locked off.
	NeedsPermission bool `json:"needs_permission,omitempty"`
}

// List is a parsed list.
type List struct {
	Sequence uint64    `json:"sequence"`
	Expires  time.Time `json:"expires"`
	// Raw: addresses for repository files; Release: for release downloads.
	Raw     []string         `json:"raw"`
	Release []string         `json:"release"`
	DHT     []netip.AddrPort `json:"dht"`
	Nostr   []Entry          `json:"nostr"`
	MQTT    []Entry          `json:"mqtt"`
	STUN    []Entry          `json:"stun"`
	// Deny are hosts that may not be used, custom endpoints included.
	Deny []string `json:"deny"`
	// IP are the public-IP lookups over HTTPS, tried after the STUN servers
	// (IPLookups).
	IP []string `json:"ip"`
	// GeoIP are the GeoIP database download URLs by name (dbip_city,
	// dbip_asn, iplocate_country, iplocate_asn); {month} is YYYY-MM.
	GeoIP map[string]string `json:"geoip"`
}

// SigFile is the signature asset.
type SigFile struct {
	Key string `json:"key"`
	Sig string `json:"sig"` // base64 Ed25519 signature of Domain + list
}

// Parse reads a list. The format is line based: "sequence N" and
// "expires RFC3339" at the top, then sections [github] [dht] [nostr] [mqtt]
// [stun] [deny] with one item per line; "#" starts a comment. Unknown
// sections and unknown flags are skipped so older clients read newer lists.
// Sections: [raw] [release] [dht] [nostr] [mqtt] [stun] [deny] [ip]
// [geoip] ("name url" per line).
func Parse(b []byte) (*List, error) {
	l, err := ParseSource(b)
	if err != nil {
		return nil, err
	}
	if l.Sequence == 0 || l.Expires.IsZero() {
		return nil, fmt.Errorf("%w: sequence and expires are required", ErrInvalid)
	}
	return l, nil
}

// ParseSource reads a list that may lack sequence and expires (the built-in
// copy, a local file).
func ParseSource(b []byte) (*List, error) {
	if len(b) > MaxList {
		return nil, fmt.Errorf("%w: too large", ErrInvalid)
	}
	l := &List{}
	section := ""
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 4096), MaxList)
	n := 0
	for sc.Scan() {
		n++
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		bad := func(why string) error { return fmt.Errorf("%w: line %d: %s", ErrInvalid, n, why) }
		if strings.HasPrefix(line, "[") {
			if !strings.HasSuffix(line, "]") {
				return nil, bad("section")
			}
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			continue
		}
		fields := strings.Fields(line)
		if section == "" {
			switch fields[0] {
			case "sequence":
				if len(fields) != 2 {
					return nil, bad("sequence")
				}
				v, err := strconv.ParseUint(fields[1], 10, 64)
				if err != nil || v == 0 {
					return nil, bad("sequence")
				}
				l.Sequence = v
			case "expires":
				if len(fields) != 2 {
					return nil, bad("expires")
				}
				t, err := time.Parse(time.RFC3339, fields[1])
				if err != nil {
					return nil, bad("expires")
				}
				l.Expires = t.UTC()
			}
			continue
		}
		item := fields[0]
		flags := fields[1:]
		key := section + "\x00" + item
		if seen[key] {
			return nil, bad("duplicate " + item)
		}
		seen[key] = true
		switch section {
		case "raw", "release":
			if err := checkGitHub(section, item); err != nil {
				return nil, bad(err.Error())
			}
			if section == "raw" {
				l.Raw = append(l.Raw, item)
			} else {
				l.Release = append(l.Release, item)
			}
		case "dht":
			ap, err := netip.ParseAddrPort(item)
			if err != nil || ap.Port() == 0 || !ap.Addr().Is4() {
				return nil, bad("dht router must be IPv4:port")
			}
			l.DHT = append(l.DHT, ap)
		case "nostr", "mqtt", "stun":
			if err := checkEntry(section, item); err != nil {
				return nil, bad(err.Error())
			}
			e := Entry{Address: item}
			retired := false
			for _, f := range flags {
				switch f {
				case "needs-permission":
					e.NeedsPermission = true
				case "retired": // gone or unusable: every client skips it
					retired = true
				}
			}
			if retired {
				continue
			}
			switch section {
			case "nostr":
				l.Nostr = append(l.Nostr, e)
			case "mqtt":
				l.MQTT = append(l.MQTT, e)
			default:
				l.STUN = append(l.STUN, e)
			}
		case "ip":
			if err := checkIP(item); err != nil {
				return nil, bad(err.Error())
			}
			l.IP = append(l.IP, item)
		case "geoip":
			if len(fields) != 2 {
				return nil, bad("geoip needs a name and a URL")
			}
			if u, err := url.Parse(fields[1]); err != nil || u.Scheme != "https" || u.Host == "" {
				return nil, bad("geoip URL must be https")
			}
			if l.GeoIP == nil {
				l.GeoIP = map[string]string{}
			}
			l.GeoIP[item] = fields[1]
		case "deny":
			h := strings.ToLower(strings.TrimSuffix(item, "."))
			if h == "" || strings.ContainsAny(h, "/:@ ") && net.ParseIP(h) == nil {
				return nil, bad("deny host")
			}
			l.Deny = append(l.Deny, h)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	for _, c := range []int{len(l.IP), len(l.GeoIP), len(l.Raw), len(l.Release), len(l.DHT), len(l.Nostr), len(l.MQTT), len(l.STUN), len(l.Deny)} {
		if c > maxPerSection {
			return nil, fmt.Errorf("%w: too many entries", ErrInvalid)
		}
	}
	return l, nil
}

func checkGitHub(section, a string) error {
	if a == Origin {
		return nil
	}
	bad := errors.New(section + " address must be origin or an https template with one {url} or one {path}")
	if section == "release" && (strings.Contains(a, "{repo}") || strings.Contains(a, "{ref}")) {
		return bad
	}
	nURL, nPath := strings.Count(a, "{url}"), strings.Count(a, "{path}")
	if !(nURL == 1 && nPath == 0 || nURL == 0 && nPath == 1) {
		return bad
	}
	probe := strings.NewReplacer("{url}", "x", "{path}", "x", "{repo}", "x", "{ref}", "x").Replace(a)
	u, err := url.Parse(probe)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || strings.ContainsAny(probe, "{}") {
		return bad
	}
	return nil
}

func checkIP(a string) error {
	if strings.HasPrefix(a, "stun:") {
		host, port, err := net.SplitHostPort(strings.TrimPrefix(a, "stun:"))
		if p, perr := strconv.ParseUint(port, 10, 16); err != nil || host == "" || perr != nil || p == 0 {
			return errors.New("ip server stun:host:port")
		}
		return nil
	}
	u, err := url.Parse(a)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return errors.New("ip server must be stun:host:port or https")
	}
	return nil
}

func checkEntry(kind, a string) error {
	if len(a) > 512 {
		return errors.New("address too long")
	}
	if kind == "stun" {
		host, port, err := net.SplitHostPort(a)
		if err != nil || host == "" {
			return errors.New("stun server must be host:port")
		}
		if p, err := strconv.ParseUint(port, 10, 16); err != nil || p == 0 {
			return errors.New("stun port")
		}
		return nil
	}
	u, err := url.Parse(a)
	if err != nil || u.Host == "" || u.User != nil {
		return errors.New(kind + " address")
	}
	if kind == "nostr" && u.Scheme != "wss" || kind == "mqtt" && u.Scheme != "mqtts" && u.Scheme != "wss" {
		return errors.New(kind + " scheme")
	}
	return nil
}

func trusted(id string) ed25519.PublicKey {
	b64, ok := keys[id]
	if i := strings.IndexByte(ExtraKey, ':'); !ok && i > 0 && ExtraKey[:i] == id {
		b64 = ExtraKey[i+1:]
	}
	k, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(k) != ed25519.PublicKeySize {
		return nil
	}
	return ed25519.PublicKey(k)
}

// Message is what a list signature covers.
func Message(text []byte) []byte {
	return append([]byte(Domain), text...)
}

// Verify checks a signature file against the list's exact bytes.
func Verify(text, sig []byte) error {
	if len(sig) == 0 || len(sig) > MaxSig {
		return ErrSig
	}
	var f SigFile
	if err := json.Unmarshal(sig, &f); err != nil {
		return ErrSig
	}
	k := trusted(f.Key)
	if k == nil {
		return fmt.Errorf("%w: unknown key %q", ErrSig, f.Key)
	}
	s, err := base64.StdEncoding.DecodeString(f.Sig)
	if err != nil || len(s) != ed25519.SignatureSize || !ed25519.Verify(k, Message(text), s) {
		return ErrSig
	}
	return nil
}

// Sign makes a signature file (tests and tooling; the release workflow signs
// with openssl the same message).
func Sign(text []byte, keyID string, key ed25519.PrivateKey) []byte {
	b, _ := json.Marshal(SigFile{Key: keyID, Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(key, Message(text)))})
	return b
}

// Load reads a list kept from an earlier acceptance: the signature must
// hold; expiry is not checked (the last good list stays in use).
func Load(text, sig []byte) (*List, error) {
	if err := Verify(text, sig); err != nil {
		return nil, err
	}
	return Parse(text)
}

// Accept checks a fetched list: a valid signature, a sequence above the
// current one (nil: none yet) and not expired at now.
func Accept(text, sig []byte, current *List, now time.Time) (*List, error) {
	l, err := Load(text, sig)
	if err != nil {
		return nil, err
	}
	if !now.Before(l.Expires) {
		return nil, ErrExpired
	}
	if current != nil && l.Sequence <= current.Sequence {
		return l, ErrStale
	}
	return l, nil
}

// RawURL is where a repository file on Branch is fetched through a raw address.
func RawURL(address, path string) (string, error) {
	official := "https://raw.githubusercontent.com/" + Repo + "/" + Branch + "/" + path
	if address == Origin {
		return official, nil
	}
	if strings.Contains(address, "{url}") {
		return strings.Replace(address, "{url}", official, 1), nil
	}
	if !strings.Contains(address, "{path}") {
		return "", errors.New("invalid raw address")
	}
	return strings.NewReplacer("{repo}", Repo, "{ref}", Branch, "{path}", path).Replace(address), nil
}

// ReleaseURL is where a github.com URL is fetched through a release address.
func ReleaseURL(address, githubURL string) (string, error) {
	const host = "https://github.com/"
	if !strings.HasPrefix(githubURL, host) {
		return "", errors.New("not a github.com URL")
	}
	switch {
	case address == Origin:
		return githubURL, nil
	case strings.Contains(address, "{url}"):
		return strings.Replace(address, "{url}", githubURL, 1), nil
	case strings.Contains(address, "{path}"):
		return strings.Replace(address, "{path}", strings.TrimPrefix(githubURL, host), 1), nil
	}
	return "", errors.New("invalid release address")
}

// ReleaseAsset is the github.com URL of an asset of a release.
func ReleaseAsset(tag, asset string) string {
	return "https://github.com/" + Repo + "/releases/download/" + url.PathEscape(tag) + "/" + url.PathEscape(asset)
}

// IPLookups are the public-IP detection servers: the STUN servers
// ("stun:host:port") then the [ip] lookups, without denied hosts or
// entries that need permission, duplicates removed.
func (l *List) IPLookups() []string {
	denied := map[string]bool{}
	for _, h := range l.Deny {
		denied[strings.ToLower(strings.TrimSuffix(h, "."))] = true
	}
	host := func(s string) string {
		if u, err := url.Parse(s); err == nil && u.Scheme == "https" {
			return strings.ToLower(u.Hostname())
		}
		h, _, _ := net.SplitHostPort(strings.TrimPrefix(s, "stun:"))
		return strings.ToLower(strings.TrimSuffix(h, "."))
	}
	var out []string
	seen := map[string]bool{}
	add := func(s string) {
		if !seen[s] && !denied[host(s)] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, e := range l.STUN {
		if !e.NeedsPermission {
			add("stun:" + e.Address)
		}
	}
	for _, s := range l.IP {
		add(s)
	}
	return out
}

// IsOrigin: the address fetches from github.com itself.
func IsOrigin(address string) bool { return address == Origin }
