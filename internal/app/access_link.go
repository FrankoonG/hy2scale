package app

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"strconv"
	"strings"

	"github.com/FrankoonG/hy2scale/core/proto"
)

// AccessLink is what a node-access user's client needs to use this node,
// carried by hy2scale://<base64url(JSON)>#<name>. V is 2: importers that
// know only links between nodes (v 1) refuse it instead of taking the
// user's password for a node's.
type AccessLink struct {
	V        int      `json:"v"`
	Kind     string   `json:"kind"` // "user"
	Name     string   `json:"name"` // this node's
	Addrs    []string `json:"addrs,omitempty"`
	Password string   `json:"password"`
	SNI      string   `json:"sni,omitempty"`
	// Insecure: the certificate cannot be checked against the public roots;
	// Cert, its SHA-256 (hex), is what to check instead.
	Insecure bool                `json:"insecure,omitempty"`
	Cert     string              `json:"cert,omitempty"`
	Punch    *AccessVia          `json:"punch,omitempty"`
	Contact  *proto.PunchContact `json:"contact,omitempty"`
}

// AccessVia: the nodes next to this one, which can signal a punch to it.
type AccessVia struct {
	Via []string `json:"via"`
}

// Errors of UserAccessLink.
var (
	ErrNoNodeAccess = errors.New("the user has no node access")
	ErrNoWayHere    = errors.New("no address, punch path or public service leads here")
)

// UserAccessLink makes the access link of user u. A contact in it has this
// node wait for the user on public relays from now on. fallback: the host
// used when no public host is known ("" = none).
func (a *App) UserAccessLink(u *UserConfig, fallback string) (string, error) {
	if u.Kind() != KindAccess || u.Password == "" {
		return "", ErrNoNodeAccess
	}
	l := AccessLink{V: 2, Kind: "user", Name: a.node.Name(), Password: u.Password}
	entrance := a.LocalEntrance(nil, fallback)
	hosts := entrance.LAN
	if entrance.Host != "" {
		hosts = []string{entrance.Host}
	}
	for _, ep := range entrance.Eps {
		if ep.Proto != "hy2" {
			continue
		}
		ports := ep.Ports
		if ports == "" {
			ports = strconv.Itoa(ep.Port)
		}
		for _, host := range hosts {
			l.Addrs = append(l.Addrs, net.JoinHostPort(strings.Trim(host, "[]"), ports))
		}
		if len(hosts) > 0 {
			l.SNI = ep.sniFor(strings.Trim(hosts[0], "[]"))
		}
		if l.Insecure = ep.Insecure; l.Insecure {
			// the one served now, which is not in a file when it was made up
			if l.Cert = a.serverCertHash(); l.Cert == "" {
				l.Cert = ep.Pin
			}
		}
	}
	if a.store.Get().AcceptPunch {
		via := &AccessVia{}
		for _, p := range a.node.Peers() {
			if !p.Native && !p.Restricted && len(via.Via) < 8 {
				via.Via = append(via.Via, p.Name)
			}
		}
		if len(via.Via) > 0 {
			l.Punch = via
		}
	}
	l.Contact = a.UserPunchContact(u.ID)
	if len(l.Addrs) == 0 && l.Punch == nil && l.Contact == nil {
		return "", ErrNoWayHere
	}
	if l.Insecure && l.Cert == "" {
		return "", errors.New("no server certificate")
	}
	b, err := json.Marshal(l)
	if err != nil {
		return "", err
	}
	return "hy2scale://" + base64.RawURLEncoding.EncodeToString(b) + "#" + uriEscape(l.Name), nil
}
