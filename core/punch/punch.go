// Package punch sets up direct UDP paths between two parties that can
// already talk through a mesh (both possibly behind NAT): hole punching
// with candidate addresses, in the manner of ICE.
//
//  1. Each side opens one UDP socket per address family (IPv4, IPv6) and
//     gathers the addresses it may be reached at on it ("candidates"): its
//     interface addresses (host), its NAT mappings as reflectors see them
//     (srflx), a port forwarded by the router through PCP / NAT-PMP / UPnP
//     IGD (map), and addresses the operator configured (manual).
//
//     A reflector is a party already reached through the mesh: it issues a
//     one-time probe token there; the prober logs in to the reflector's hy2
//     port with that token from the socket's port; the reflector records the
//     source address its Authenticate sees, refuses the login and reports
//     the address back over the mesh. Two reflectors seeing different ports
//     mean the mapping depends on the destination ("symmetric").
//
//  2. The initiator sends its candidates along a signalling path (a mesh
//     path ending at the target). The target gathers its own, serves hy2 on
//     its sockets (accepting the initiator only), sends check packets to
//     every initiator candidate of each family, and answers with its
//     candidates and a token.
//
//  3. The initiator sends check packets to every target candidate and
//     listens: the first check packet of the target that arrives names the
//     socket and the target address that work (the source address is what
//     the target's NAT uses towards us; with the crossing packets both
//     filters are open). The initiator dials QUIC from that socket to that
//     address.
//
// Check packets (check.go) are ICE connectivity checks (STUN Binding
// requests and responses, pion/ice's), keyed from the attempt's nonce and
// bound to their direction and destination: the initiator's checks are
// answered by the target, the initiator nominates a pair and dials. A side takes them only from the
// addresses the other side signalled. Peers of older protocols are refused.
package punch

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
)

// Families.
const (
	IPv4 = "ipv4"
	IPv6 = "ipv6"
)

// ValidFamily reports whether f names a family ("" = both).
func ValidFamily(f string) bool { return f == "" || f == IPv4 || f == IPv6 }

// Families expands a family setting: "" = both, IPv4 first.
func Families(f string) []string {
	if f == "" {
		return []string{IPv4, IPv6}
	}
	return []string{f}
}

// Network is the UDP network of a family.
func Network(family string) string {
	if family == IPv6 {
		return "udp6"
	}
	return "udp4"
}

// FamilyOf is the family of an IP.
func FamilyOf(ip netip.Addr) string {
	if ip.Unmap().Is4() {
		return IPv4
	}
	return IPv6
}

// inFamily reports whether ip belongs to family.
func inFamily(ip net.IP, family string) bool {
	if ip == nil {
		return false
	}
	return (ip.To4() != nil) == (family != IPv6)
}

// ProbeAuthPrefix starts a probe login's password: a reflector refuses it
// after recording the source address.
const ProbeAuthPrefix = "h2s-probe:"

// MaxReflectors: reflectors probed per socket (two tell whether the
// mapping depends on the destination, three whether its ports are
// allocated in sequence).
const MaxReflectors = 3

// Failure reasons: stable strings (UIs translate them).
var (
	ErrRefused     = errors.New("refused")
	ErrSymmetric   = errors.New("symmetric")
	ErrNoReflector = errors.New("no_reflector")
	ErrNoPath      = errors.New("no_path")
	// the target closed the signalling stream without answering: a node
	// older than 1.4.0
	ErrUnsupported = errors.New("unsupported")
	// no check packet of the target arrived on any candidate pair
	ErrNoRoute = errors.New("no_route")
	// the target only offers its one-time token and the initiator does not
	// take it (Request.RequireCreds)
	ErrNoCreds = errors.New("no_creds")
)

// ---------------------------------------------------------------- wire

// Msg is a request on the punch stream (one JSON line).
type Msg struct {
	Op         string   `json:"op"`                   // probe_token | probe_result | punch
	Token      string   `json:"token,omitempty"`      // probe_result
	From       string   `json:"from,omitempty"`       // punch: initiator's name
	Reflectors []string `json:"reflectors,omitempty"` // punch: the target's reflectors
	WindowMS   int      `json:"window_ms,omitempty"`
	// P: punch: the protocol the initiator speaks (Version; a target refuses
	// others). V is left 0: a target of an older protocol takes the request
	// for a one-mapping one without mappings and refuses it before it sends
	// anything.
	P int `json:"p,omitempty"`
	// V: requests: the same as P (a target takes either); initiators send P
	// only.
	V        int      `json:"v,omitempty"`
	Families []string `json:"families,omitempty"` // v2: families the initiator punches
	Cands    []Cand   `json:"cands,omitempty"`    // v2: the initiator's candidates
	Nonce    string   `json:"nonce,omitempty"`    // v2: marks the target's check packets
	// v2: the initiator's NAT; Birthday: it takes part in the birthday
	// method; Hard: it is behind a hard NAT and opens many sockets (the
	// target sprays random ports of Hard.IP)
	NAT      *NAT  `json:"nat,omitempty"`
	Birthday bool  `json:"birthday,omitempty"`
	Hard     *Hard `json:"hard,omitempty"`
	// Public: the requester's public addresses (IPs) that none of its
	// candidates but predictions names: behind a NAT giving every
	// destination a port of its own it offers no mapping. They only tell
	// whether both sides are on one site (sameSite); nothing is sent there.
	Public []string `json:"public,omitempty"`
	// probe_back: send check packets with Nonce to Addr (an address this
	// reflector saw a probe from) from another port
	Addr string `json:"addr,omitempty"`
	// CredsOnly: punch: the target issues no one-time token; the
	// initiator logs in with its own credentials only. Set by a gateway on
	// a restricted access user's request (a token logs in as a full node),
	// honoured by targets that publish proto.AttrPunchCreds.
	CredsOnly bool `json:"creds_only,omitempty"`
	// Requester: punch: who asked, set by the gateway that admitted a
	// node-access user's request ("user:<name>@<gateway>"; whatever the
	// user wrote is replaced), or by a node relaying a mesh peer's request
	// ("node:<peer>@<node>", RelayHop.Stamp). A target keys its limits on it
	// when the request reaches it from the node that wrote it; never taken
	// from anyone else.
	Requester string `json:"requester,omitempty"`
	// Observed, ObservedBy: punch: the requester's address (an IP) as the
	// node next to it saw its stream, and that node's name: written by that
	// node (RelayHop.Stamp) when the target is its own next hop; whatever
	// the requester wrote is cleared. A target takes it only from the node
	// that delivered the request and names itself here (StampedObserved).
	Observed   string `json:"observed,omitempty"`
	ObservedBy string `json:"observed_by,omitempty"`
	// Ufrag: punch: the shape the initiator picked for the attempt's checks,
	// by its ICE ufrag length (UfragLens; 0: pion's, 16). A target that
	// takes it says so (Reply.Ufrag); else both sides keep pion's.
	Ufrag int `json:"ufrag,omitempty"`
}

// RelayHop is what a node relaying a punch request toward its target knows
// of it.
type RelayHop struct {
	Self string // this node's name
	// Prev: the mesh peer the request came from, as this node
	// authenticated it ("" = none)
	Prev string
	// User: the request comes from a node-access user of this node (the
	// requester itself)
	User bool
	Src  netip.Addr // the address the request's stream comes from
	// Deliver: the target is this node's next hop; Takes: the target takes
	// stamps (it publishes proto.AttrPunchObserved)
	Deliver, Takes bool
}

// Stamp rewrites a request's Observed and ObservedBy. The node next to the
// requester (a mesh peer asking for itself, or a node-access user) clears
// what the requester wrote and, for a birthday request whose target is its
// own next hop and takes stamps, writes the requester's address and its own
// name. A node further along leaves another node's stamp as it is and
// clears one naming itself (it never wrote it), and one from a source it
// does not know. Every node writes the Requester as it knows it (a peer's
// request is the peer's). It reports whether anything changed.
func (h RelayHop) Stamp(m *Msg) bool {
	obs, by, rq := m.Observed, m.ObservedBy, m.Requester
	switch {
	case h.User || (h.Prev != "" && m.From == h.Prev && m.Requester == ""):
		m.Observed, m.ObservedBy = "", ""
		if src := h.Src.Unmap().WithZone(""); h.Deliver && h.Takes && h.Self != "" && m.Op == "punch" && m.Birthday &&
			src.IsValid() && !src.IsUnspecified() {
			m.Observed, m.ObservedBy = src.String(), h.Self
		}
	case h.Prev == "" || m.ObservedBy == h.Self:
		m.Observed, m.ObservedBy = "", ""
	}
	// the requester as this node knows it: a request from a mesh peer (its
	// own, or one it relays) is that peer's here ("node:<peer>@<self>"),
	// whatever it wrote; a user's keeps this node's stamp (core/server); from
	// anyone else, none
	switch {
	case h.User:
	case h.Prev != "" && h.Self != "":
		m.Requester = "node:" + h.Prev + "@" + h.Self
	default:
		m.Requester = ""
	}
	return m.Observed != obs || m.ObservedBy != by || m.Requester != rq
}

// StampedObserved: the requester's address a request carries when hop, the
// node that delivered it, stamped it (invalid: none). The caller checks hop
// takes part (proto.AttrPunchObserved): an older node passes on whatever the
// requester wrote.
func StampedObserved(req Msg, hop string) netip.Addr {
	if hop == "" || req.ObservedBy != hop || req.Op != "punch" {
		return netip.Addr{}
	}
	a, err := netip.ParseAddr(req.Observed)
	if err != nil || a.Zone() != "" || a.IsUnspecified() {
		return netip.Addr{}
	}
	return a.Unmap()
}

// Hard: a side behind a hard NAT taking part in the birthday method.
type Hard struct {
	IP string `json:"ip"` // its public address (the reflectors saw it)
}

// Reply answers a Msg (one JSON line).
type Reply struct {
	OK     bool   `json:"ok"`
	Reason string `json:"reason,omitempty"`
	Token  string `json:"token,omitempty"`
	// Addr: probe_result: the address the reflector saw.
	Addr string `json:"addr,omitempty"`
	// Creds: the target's listener also takes the initiator's own
	// credentials instead of the token (1.4.0+).
	Creds bool `json:"creds,omitempty"`
	// Why: the precise cause of a refusal (1.4.1+); Reason stays what older
	// initiators understand.
	Why   string `json:"why,omitempty"`
	V     int    `json:"v,omitempty"`
	Cands []Cand `json:"cands,omitempty"` // v2: the target's candidates
	// v2: the target's own state, for the reason when no pair answers:
	// its mapping depends on the destination, or no reflector told it its
	// mapping (and no port mapping replaces them)
	Symmetric   bool `json:"symmetric,omitempty"`
	NoReflector bool `json:"no_reflector,omitempty"`
	// v2: the target's NAT; Hard: the target is behind a hard NAT and
	// listens on many sockets (the initiator sprays random ports of
	// Hard.IP); Spray: the target sprays random ports of the initiator's
	// Hard.IP
	NAT   *NAT  `json:"nat,omitempty"`
	Hard  *Hard `json:"hard,omitempty"`
	Spray bool  `json:"spray,omitempty"`
	// Public: the target's, as Msg.Public
	Public []string `json:"public,omitempty"`
	// CertSHA256: v3: the SHA-256 of the certificate the punched listener
	// presents (hex): the initiator pins it instead of trusting its own TLS
	// settings for the target.
	CertSHA256 string `json:"cert_sha256,omitempty"`
	// Ufrag: the initiator's Msg.Ufrag when the target took it (0: pion's
	// shape)
	Ufrag int `json:"ufrag,omitempty"`
}

// Version is the protocol version this package speaks: 7 = check packets
// that are ICE connectivity checks as pion/ice sends them (check.go).
// Older protocols are not spoken.
const Version = 7

// Candidate kinds.
const (
	KindHost   = "host"
	KindSrflx  = "srflx"
	KindMap    = "map"
	KindManual = "manual"
	// KindPredict: an address a NAT allocating ports in sequence is
	// expected to give the socket's next mapping
	KindPredict = "predict"
	// KindBirthday (a Result's, not a candidate's): found by the birthday
	// method
	KindBirthday = "birthday"
)

// Cand is one address a side may be reached at.
type Cand struct {
	Addr string `json:"addr"` // ip:port
	Kind string `json:"kind,omitempty"`
}

// PeerReason is the status code of a target's refusal, from the target's
// side: its own probing failures are told apart from the initiator's, and
// a refusal names the setting when the target says so.
func PeerReason(rep Reply) string {
	if rep.Why != "" {
		return rep.Why
	}
	code, _, _ := strings.Cut(rep.Reason, ":")
	switch code {
	case ErrRefused.Error():
		return code
	case ErrSymmetric.Error():
		return "peer_symmetric"
	case ErrNoReflector.Error():
		return "peer_no_reflector"
	}
	return "peer_error"
}

// reasonCodes: the codes a punch fails with, this side's and a target's.
var reasonCodes = []string{
	ErrRefused.Error(), ErrSymmetric.Error(), ErrNoReflector.Error(), ErrNoPath.Error(), ErrUnsupported.Error(),
	ErrNoRoute.Error(), ErrNoCreds.Error(), "peer_symmetric", "peer_no_reflector", "peer_error",
	"busy", "version", "accept_off", "bind", "server",
}

// ReasonCode is the code err, a punch's error, begins with; "other" for one
// not known here: a target writes its refusal's itself (Reply.Why), any text.
func ReasonCode(err error) string {
	if err != nil {
		if code, _, _ := strings.Cut(err.Error(), ":"); slices.Contains(reasonCodes, code) {
			return code
		}
	}
	return "other"
}

func portOf(addr string) string {
	_, p, _ := net.SplitHostPort(addr)
	return p
}
