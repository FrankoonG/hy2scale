package mesh

import (
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
	"unicode"
	"unicode/utf8"
)

const domain = "hy2scale/client-network/v1/"
const codePrefix = "h2n1-"

type Identity struct {
	RoomID RoomID
	IPv4   netip.Prefix
	IPv6   netip.Prefix
	auth   [32]byte
	frame  [32]byte
	// ipv4Order: the order members joined in (membership replay); on an
	// IPv4 conflict the earlier member keeps the address
	ipv4Order *map[DeviceID]int
}

// WithJoinOrder: id with the order members joined in (Membership.JoinOrder),
// which settles contested IPv4 addresses in AllocateIPv4.
func (id Identity) WithJoinOrder(order map[DeviceID]int) Identity {
	id.ipv4Order = &order
	return id
}

func randomSeed() string {
	var seed [32]byte
	rand.Read(seed[:])
	return base64.RawURLEncoding.EncodeToString(seed[:])
}

func NewCode() string { return codePrefix + randomSeed() }

func NewDeviceSeed() string { return randomSeed() }

func deviceKey(seed string) (ed25519.PrivateKey, error) {
	decoded, ok := ParseSeed(seed)
	if !ok {
		return nil, errors.New("invalid overlay device seed")
	}
	defer clear(decoded)
	return ed25519.NewKeyFromSeed(decoded), nil
}

func Derive(input string) (Identity, error) {
	code := strings.TrimSpace(input)
	var root []byte
	if strings.HasPrefix(code, codePrefix) {
		var ok bool
		root, ok = ParseSeed(strings.TrimPrefix(code, codePrefix))
		if !ok {
			return Identity{}, errors.New("invalid generated network code")
		}
	} else {
		if !utf8.ValidString(code) || len(code) > 128 || utf8.RuneCountInString(code) < 12 || strings.ContainsFunc(code, unicode.IsControl) {
			return Identity{}, errors.New("invalid passphrase: use at least 12 characters and at most 128 bytes")
		}
		var err error
		root, err = pbkdf2.Key(sha256.New, code, []byte(domain+"passphrase"), 600_000, 32)
		if err != nil {
			return Identity{}, err
		}
	}
	defer clear(root)
	derive := func(label string) []byte {
		key, err := hkdf.Key(sha256.New, root, nil, domain+label, 32)
		if err != nil {
			panic(err)
		}
		return key
	}
	var v6 [16]byte
	v6[0] = 0xfd
	copy(v6[1:6], derive("ula"))
	range4 := derive("ipv4")
	return Identity{
		RoomID: RoomID(derive("room")),
		IPv4:   netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 64 | range4[0]&63, range4[1], 0}), 24),
		IPv6:   netip.PrefixFrom(netip.AddrFrom16(v6), 48),
		auth:   [32]byte(derive("member-auth")),
		frame:  [32]byte(derive("frame")),
	}, nil
}

func (id Identity) DeviceIPv6(device DeviceID) netip.Addr {
	public, ok := parseDevice(device)
	if !ok || !id.IPv6.IsValid() {
		return netip.Addr{}
	}
	digest := sha256.Sum256(append([]byte(domain+"host-v6"), public...))
	addr := id.IPv6.Addr().As16()
	copy(addr[6:], digest[:10])
	return netip.AddrFrom16(addr)
}

func (id Identity) preferredIPv4(device DeviceID) netip.Addr {
	digest := sha256.Sum256([]byte(domain + "host-v4/" + device))
	if id.IPv4.Bits() == 24 {
		return id.hostIPv4(1 + uint64(digest[0])%254)
	}
	return id.hostIPv4(1 + binary.BigEndian.Uint64(digest[:8])%id.memberIPv4Capacity())
}

func (id Identity) memberIPv4Capacity() uint64 { return 1<<(32-id.IPv4.Bits()) - 2 }

func (id Identity) ipv4Host(addr netip.Addr) uint64 {
	base, address := id.IPv4.Addr().As4(), addr.As4()
	return uint64(binary.BigEndian.Uint32(address[:]) - binary.BigEndian.Uint32(base[:]))
}

func (id Identity) hostIPv4(host uint64) netip.Addr {
	addr := id.IPv4.Addr().As4()
	binary.BigEndian.PutUint32(addr[:], binary.BigEndian.Uint32(addr[:])+uint32(host))
	return netip.AddrFrom4(addr)
}
