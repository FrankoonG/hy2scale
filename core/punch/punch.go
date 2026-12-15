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
// Check packets (check.go) are MACs keyed from the attempt's nonce, bound
// to their direction and destination, random-looking and of random length;
// their first byte is never a QUIC v1 one, so a hy2 server owning the
// socket drops them on arrival. A side takes them only from the addresses
// the other side signalled.
//
// Older peers (before candidates) speak one family and one mapping: an
// initiator falls back to that when the target's answer has no candidates,
// and a target answers an old request the old way.
package punch

import (
	"errors"
	"net"
	"net/netip"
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
	Mappings   []string `json:"mappings,omitempty"`   // punch: initiator's mappings in Family (old targets)
	Reflectors []string `json:"reflectors,omitempty"` // punch: the target's reflectors
	WindowMS   int      `json:"window_ms,omitempty"`
	Family     string   `json:"family,omitempty"` // punch, old targets: "ipv4" (default) or "ipv6"
	// V: the protocol version the initiator speaks (0 = one family, one
	// mapping; 2 = candidates).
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
	// user wrote is replaced). A target keys its limits on it when the
	// request reaches it from a node; never taken from anyone else.
	Requester string `json:"requester,omitempty"`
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
	// Addr: probe_result: the address the reflector saw; punch: the
	// target's mapping in the request's Family (old initiators).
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
	// CertSHA256: v3: the SHA-256 of the certificate the punched listener
	// presents (hex): the initiator pins it instead of trusting its own TLS
	// settings for the target.
	CertSHA256 string `json:"cert_sha256,omitempty"`
}

// Version is the protocol version this package speaks: 3 = MAC'd check
// packets (check.go). Protocol 2 (the magic and the nonce in clear) is
// still spoken with older peers.
const Version = 3

// versionMagic is protocol 2.
const versionMagic = 2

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

func portOf(addr string) string {
	_, p, _ := net.SplitHostPort(addr)
	return p
}
