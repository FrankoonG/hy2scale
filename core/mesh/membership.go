package mesh

import (
	"bytes"
	"cmp"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const MembershipDomain = "hy2scale/membership/v1/"
const membershipDomain = MembershipDomain

const (
	maxDERPPaths    = 16
	maxDERPHops     = 10
	maxDERPHopBytes = 63
)
const maxInviteTokenBytes = 16 * 1024

// MaxMembershipEntriesPerAuthor bounds an author's entries per epoch
// (membership_replay.go); entries over it have no effect.
const MaxMembershipEntriesPerAuthor = 256
const membershipClockSkew = 5 * time.Minute
const MaxMembershipEvents = 100
const MaxMembers = 254

type MembershipHash [32]byte

func (hash MembershipHash) String() string { return hex.EncodeToString(hash[:]) }

type MembershipRole string

const (
	RoleCreator MembershipRole = "creator"
	RoleAdmin   MembershipRole = "admin"
	RoleMember  MembershipRole = "member"
)

type MembershipKind string

const (
	MembershipGenesis        MembershipKind = "genesis"
	MembershipJoin           MembershipKind = "join"
	MembershipRemove         MembershipKind = "remove"
	MembershipLeave          MembershipKind = "leave"
	MembershipSettingsChange MembershipKind = "settings"
	MembershipRoleChange     MembershipKind = "role"
	MembershipTransfer       MembershipKind = "transfer"
	MembershipRotate         MembershipKind = "rotate"
	// MembershipRevoke spends an unused invite (Change.Target: its
	// possession key; Revoke: the invite) so it can no longer be used.
	MembershipRevoke MembershipKind = "revoke"
)

type membershipRolePolicy struct {
	actions       []MembershipKind
	removeTargets []MembershipRole
}

var membershipRolePolicies = map[MembershipRole]membershipRolePolicy{
	RoleCreator: {
		actions:       []MembershipKind{MembershipJoin, MembershipRemove, MembershipSettingsChange, MembershipRoleChange, MembershipTransfer, MembershipRotate, MembershipRevoke},
		removeTargets: []MembershipRole{RoleAdmin, RoleMember},
	},
	RoleAdmin: {
		actions:       []MembershipKind{MembershipJoin, MembershipLeave, MembershipRemove, MembershipSettingsChange, MembershipRotate, MembershipRevoke},
		removeTargets: []MembershipRole{RoleMember},
	},
	RoleMember: {actions: []MembershipKind{MembershipJoin, MembershipLeave, MembershipRotate, MembershipRevoke}},
}

// Allows reports a role's base permission; replay also checks the target and current state.
// MembershipJoin is the permission both to issue an invite and to accept a join.
func (role MembershipRole) Allows(kind MembershipKind) bool {
	return slices.Contains(membershipRolePolicies[role].actions, kind)
}

// MembershipRights exposes the same role policy for the runtime's UI projection.
// A lone creator can leave locally without removing the creator from the ledger.
func MembershipRights(role MembershipRole, memberCount int) []string {
	rights := []string{}
	if role.Allows(MembershipJoin) {
		rights = append(rights, "invite")
	}
	if role.Allows(MembershipLeave) || role == RoleCreator && memberCount == 1 {
		rights = append(rights, string(MembershipLeave))
	}
	for _, kind := range []MembershipKind{MembershipRemove, MembershipSettingsChange, MembershipRoleChange, MembershipTransfer} {
		if role.Allows(kind) {
			rights = append(rights, string(kind))
		}
	}
	return rights
}

type MembershipSettings struct {
	Name string       `json:"name" yaml:"name"`
	IPv4 netip.Prefix `json:"ipv4" yaml:"ipv4"`
	// PublicDisabled is no longer used; kept so old memberships and invites parse.
	PublicDisabled bool `json:"public_disabled,omitempty" yaml:"public_disabled,omitempty"`
}

type MembershipChange struct {
	Kind     MembershipKind      `json:"kind" yaml:"kind"`
	Target   DeviceID            `json:"target,omitempty" yaml:"target,omitempty"`
	Role     MembershipRole      `json:"role,omitempty" yaml:"role,omitempty"`
	Settings *MembershipSettings `json:"settings,omitempty" yaml:"settings,omitempty"`
}

type MembershipClock struct {
	Physical int64  `json:"physical" yaml:"physical"`
	Logical  uint32 `json:"logical" yaml:"logical"`
}

func (clock MembershipClock) compare(other MembershipClock) int {
	if order := cmp.Compare(clock.Physical, other.Physical); order != 0 {
		return order
	}
	return cmp.Compare(clock.Logical, other.Logical)
}

func membershipTick(previous MembershipClock, now time.Time) (MembershipClock, error) {
	if wall := now.UnixMilli(); wall > previous.Physical {
		return MembershipClock{Physical: wall}, nil
	}
	if previous.Physical <= 0 || previous.Logical == ^uint32(0) {
		return MembershipClock{}, errors.New("invalid membership time or exhausted logical clock")
	}
	previous.Logical++
	return previous, nil
}

// Invite is public protocol data. The bearer seed exists only in the encoded token.
type Invite struct {
	NetworkID     RoomID           `json:"network_id" yaml:"network_id"`
	Founder       DeviceID         `json:"founder" yaml:"founder"`
	Issuer        DeviceID         `json:"issuer" yaml:"issuer"`
	PossessionKey DeviceID         `json:"possession_key" yaml:"possession_key"`
	DERP          []string         `json:"derp,omitempty" yaml:"derp,omitempty"`
	DHTBootstrap  []netip.AddrPort `json:"dht_bootstrap,omitempty" yaml:"dht_bootstrap,omitempty"`
	// Lanes: public relays the issuer uses ("kind address"); a newcomer
	// joins them too.
	Lanes            []string            `json:"lanes,omitempty" yaml:"lanes,omitempty"`
	Settings         *MembershipSettings `json:"settings,omitempty" yaml:"settings,omitempty"`
	IssuedAt         int64               `json:"issued_at" yaml:"issued_at"`
	ExpiresAt        int64               `json:"expires_at" yaml:"expires_at"`
	RequiresApproval bool                `json:"requires_approval" yaml:"requires_approval"`
	Signature        []byte              `json:"signature,omitempty" yaml:"signature,omitempty"`
}

type JoinRequest struct {
	Invite            Invite   `json:"invite" yaml:"invite"`
	Newcomer          DeviceID `json:"newcomer" yaml:"newcomer"`
	PossessionProof   []byte   `json:"possession_proof" yaml:"possession_proof"`
	NewcomerSignature []byte   `json:"newcomer_signature" yaml:"newcomer_signature"`
}

type MembershipEntry struct {
	NetworkID  RoomID           `json:"network_id" yaml:"network_id"`
	Parent     MembershipHash   `json:"parent" yaml:"parent"`
	PriorEpoch MembershipHash   `json:"prior_epoch" yaml:"prior_epoch"`
	Frontier   []MembershipHash `json:"frontier,omitempty" yaml:"frontier,omitempty"`
	Clock      MembershipClock  `json:"clock" yaml:"clock"`
	Author     DeviceID         `json:"author" yaml:"author"`
	Nonce      [32]byte         `json:"nonce,omitempty" yaml:"nonce,omitempty"`
	Change     MembershipChange `json:"change" yaml:"change"`
	Join       *JoinRequest     `json:"join,omitempty" yaml:"join,omitempty"`
	Epoch      *MembershipEpoch `json:"epoch,omitempty" yaml:"epoch,omitempty"`
	Revoke     *Invite          `json:"revoke,omitempty" yaml:"revoke,omitempty"`
	Signature  []byte           `json:"signature,omitempty" yaml:"signature,omitempty"`
}

type MembershipState struct {
	NetworkID     RoomID
	Founder       DeviceID
	Owner         DeviceID
	Head          MembershipHash
	Revision      MembershipHash
	Clock         MembershipClock
	Settings      MembershipSettings
	Members       map[DeviceID]MembershipRole
	Epoch         MembershipEpoch
	NeedsRotation bool
}

type membershipState struct {
	MembershipState
	departures map[DeviceID]MembershipHash
	spent      map[DeviceID]struct{}
	maxEpoch   uint64
	barriers   membershipAncestors
	// membership_replay.go: the entry that set the current epoch, removals
	// that took effect (by removed device), entries per author per epoch,
	// the order devices joined in and the entry that admitted each.
	epochSet *int
	removed  map[DeviceID][]int
	quota    map[membershipQuotaKey]int
	joinRank map[DeviceID]int
	joinSeq  int
	joinedBy map[DeviceID]MembershipHash
	// sponsor: the issuer of the invite each device joined with
	sponsor map[DeviceID]DeviceID
	// devices removed for forking their own history
	equivocators map[DeviceID]bool
}

// MembershipEvent reports an entry's effect in the current replay. At is Unix milliseconds.
type MembershipEvent struct {
	Kind   MembershipKind `json:"kind"`
	Author DeviceID       `json:"author"`
	Target DeviceID       `json:"target"`
	At     int64          `json:"at"`
	Valid  bool           `json:"valid"`
	Reason string         `json:"reason"`
}

// Membership holds an authenticated DAG of entries and projects its effective state.
// A Membership must not be copied after first use.
type Membership struct {
	mu          sync.RWMutex
	state       membershipState
	entries     map[MembershipHash]MembershipEntry
	frontier    []MembershipHash
	events      []MembershipEvent
	localKey    GroupKey
	localDevice DeviceID
}

func MembershipDeviceID(private ed25519.PrivateKey) (DeviceID, error) {
	if len(private) != ed25519.PrivateKeySize {
		return "", errors.New("invalid membership signing key length")
	}
	canonical := ed25519.NewKeyFromSeed(private[:ed25519.SeedSize])
	defer clear(canonical)
	if !private.Equal(canonical) {
		return "", errors.New("invalid membership signing key")
	}
	return hex.EncodeToString(private[ed25519.SeedSize:]), nil
}

func membershipPayload(kind string, data any) []byte {
	encoded, err := json.Marshal(data)
	if err != nil {
		panic(err)
	}
	return append([]byte(membershipDomain+kind+"\x00"), encoded...)
}

func (entry MembershipEntry) signaturePayload() []byte {
	entry.Signature = nil
	return membershipPayload("entry", entry)
}

func (entry MembershipEntry) Hash() MembershipHash {
	return sha256.Sum256(membershipPayload("entry-hash", entry))
}

func (invite Invite) signaturePayload() []byte {
	invite.Signature = nil
	return membershipPayload("invite", invite)
}

// ID identifies the public invite for rendezvous; it is not a bearer credential.
func (invite Invite) ID() MembershipHash {
	return sha256.Sum256(membershipPayload("invite-id", invite))
}

// Verify checks the invite's public signature and shape, not the issuer's current membership.
func (invite Invite) Verify() error {
	issuer, issuerOK := parseDevice(invite.Issuer)
	possession, possessionOK := parseDevice(invite.PossessionKey)
	_, founderOK := parseDevice(invite.Founder)
	if !issuerOK || !possessionOK || !founderOK || invite.NetworkID == (RoomID{}) ||
		invite.Issuer == invite.PossessionKey || invite.Founder == invite.PossessionKey ||
		invite.IssuedAt <= 0 || invite.ExpiresAt <= invite.IssuedAt || !inviteShape(invite) ||
		!validDHTBootstrap(invite.DHTBootstrap) ||
		(invite.Settings != nil && !ValidMembershipSettings(invite.Settings)) ||
		!ed25519.Verify(issuer, invite.signaturePayload(), invite.Signature) {
		return errors.New("invalid signed membership invite")
	}
	_, err := Ed25519ToX25519Public(possession)
	return err
}

func (invite Invite) ValidAt(now int64) bool {
	return invite.IssuedAt <= now && now < invite.ExpiresAt
}

// InviteSpent reports whether the effective history consumed this invite's possession key.
func (ledger *Membership) InviteSpent(invite Invite) bool {
	ledger.mu.RLock()
	defer ledger.mu.RUnlock()
	_, spent := ledger.state.spent[invite.PossessionKey]
	return spent && invite.NetworkID == ledger.state.NetworkID && invite.Founder == ledger.state.Founder
}

func (ledger *Membership) IssueInvite(author ed25519.PrivateKey, derp []string, now, expires time.Time) (string, error) {
	return ledger.IssueInviteWithApproval(author, derp, now, expires, false)
}

func (ledger *Membership) IssueInviteWithApproval(author ed25519.PrivateKey, derp []string, now, expires time.Time, requiresApproval bool) (string, error) {
	return ledger.issueInvite(author, derp, nil, nil, now, expires, requiresApproval)
}

func (ledger *Membership) issueInvite(author ed25519.PrivateKey, derp []string, bootstrap []netip.AddrPort, lanes []string, now, expires time.Time, requiresApproval bool) (string, error) {
	issuer, err := MembershipDeviceID(author)
	if err != nil {
		return "", err
	}
	ledger.mu.RLock()
	defer ledger.mu.RUnlock()
	state := ledger.state
	if !state.Members[issuer].Allows(MembershipJoin) || !ValidDERPPaths(derp) || now.UnixMilli() <= 0 ||
		expires.UnixMilli() <= max(now.UnixMilli(), state.Clock.Physical) {
		return "", errors.New("not a member, or invalid invite lifetime or DERP paths")
	}
	public, secret, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	defer clear(secret)
	// only relays any device could use: public DNS hosts of a relay kind
	var announced []string
	for _, lane := range lanes {
		if len(announced) < maxLaneAnnounce && len(lane) <= maxInviteLaneBytes && ValidLaneToken(lane) && !slices.Contains(announced, lane) {
			announced = append(announced, lane)
		}
	}
	invite := Invite{
		NetworkID: state.NetworkID, Founder: state.Founder, Issuer: issuer,
		PossessionKey: hex.EncodeToString(public), DERP: slices.Clone(derp),
		DHTBootstrap: slices.Clone(bootstrap), Lanes: announced,
		Settings: &state.Settings,
		IssuedAt: now.UnixMilli(), ExpiresAt: expires.UnixMilli(), RequiresApproval: requiresApproval,
	}
	invite.Signature = ed25519.Sign(author, invite.signaturePayload())
	encoded, err := json.Marshal(invite)
	if err != nil {
		return "", err
	}
	token, err := sealInviteToken(secret[:ed25519.SeedSize], encoded)
	if err != nil {
		return "", err
	}
	if len(token) > maxInviteTokenBytes {
		return "", errors.New("membership invite exceeds wire size limit")
	}
	return token, nil
}

// An invite token is base64url(seed || seal(invite)): the possession seed
// and the signed invite encrypted with a key derived from the seed, so the
// token shows no network, node or relay names and has no fixed prefix.

func inviteSealKey(seed []byte) cipher.AEAD {
	key := MembershipDerive("invite/seal", RoomID{}, seed)
	defer clear(key[:])
	block, _ := aes.NewCipher(key[:])
	aead, _ := cipher.NewGCM(block)
	return aead
}

func sealInviteToken(seed, encoded []byte) (string, error) {
	if len(seed) != ed25519.SeedSize {
		return "", errors.New("invalid invite seed")
	}
	// each invite has its own key: a fixed nonce is safe
	sealed := inviteSealKey(seed).Seal(nil, make([]byte, 12), encoded, nil)
	return base64.RawURLEncoding.EncodeToString(append(slices.Clone(seed), sealed...)), nil
}

func parseInviteToken(token string) (Invite, ed25519.PrivateKey, error) {
	token = strings.TrimSpace(token)
	if len(token) > maxInviteTokenBytes {
		return Invite{}, nil, errors.New("invalid membership invite token")
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil || len(raw) < ed25519.SeedSize+16 {
		return Invite{}, nil, errors.New("invalid membership invite token")
	}
	seedBytes := raw[:ed25519.SeedSize]
	encoded, err := inviteSealKey(seedBytes).Open(nil, make([]byte, 12), raw[ed25519.SeedSize:], nil)
	if err != nil {
		return Invite{}, nil, errors.New("invalid membership invite token")
	}
	seedText := base64.RawURLEncoding.EncodeToString(seedBytes)
	clear(raw)
	var invite Invite
	if err := json.Unmarshal(encoded, &invite); err != nil {
		return Invite{}, nil, errors.New("invalid membership invite payload")
	}
	canonical, err := json.Marshal(invite)
	if err != nil || !bytes.Equal(canonical, encoded) {
		return Invite{}, nil, errors.New("noncanonical membership invite payload")
	}
	if err := invite.Verify(); err != nil {
		return Invite{}, nil, err
	}
	seed, ok := ParseSeed(seedText)
	if !ok {
		return Invite{}, nil, errors.New("invalid membership invite seed")
	}
	defer clear(seed)
	secret := ed25519.NewKeyFromSeed(seed)
	if hex.EncodeToString(secret[ed25519.SeedSize:]) != invite.PossessionKey {
		clear(secret)
		return Invite{}, nil, errors.New("membership invite seed does not match signed public key")
	}
	return invite, secret, nil
}

func ParseInvite(token string) (Invite, error) {
	invite, secret, err := parseInviteToken(token)
	clear(secret)
	return invite, err
}

// InviteAdmission derives a private rendezvous PSK from the verified bearer token.
func InviteAdmission(token string) (Invite, [32]byte, error) {
	invite, private, err := parseInviteToken(token)
	if err != nil {
		return Invite{}, [32]byte{}, err
	}
	defer clear(private)
	return invite, MembershipDerive("invite/admission-psk", RoomID(invite.ID()), private[:ed25519.SeedSize]), nil
}

func joinPayload(kind string, invite Invite, newcomer DeviceID) []byte {
	identifier := invite.ID()
	return append(append([]byte(membershipDomain+kind+"\x00"), identifier[:]...), newcomer...)
}

// SignInvitePossession proves possession of the bearer token for exactly one newcomer identity.
func SignInvitePossession(token string, newcomer DeviceID) (Invite, []byte, error) {
	if _, ok := parseDevice(newcomer); !ok {
		return Invite{}, nil, errors.New("invalid newcomer identity")
	}
	invite, secret, err := parseInviteToken(token)
	if err != nil {
		return Invite{}, nil, err
	}
	defer clear(secret)
	return invite, ed25519.Sign(secret, joinPayload("invite-possession", invite, newcomer)), nil
}

func (invite Invite) VerifyPossession(newcomer DeviceID, proof []byte) bool {
	if err := invite.Verify(); err != nil {
		return false
	}
	if _, ok := parseDevice(newcomer); !ok {
		return false
	}
	public, _ := parseDevice(invite.PossessionKey)
	return ed25519.Verify(public, joinPayload("invite-possession", invite, newcomer), proof)
}

// SignJoin creates the public request; never transmit the input token.
func SignJoin(token string, newcomer ed25519.PrivateKey) (JoinRequest, error) {
	identifier, err := MembershipDeviceID(newcomer)
	if err != nil {
		return JoinRequest{}, err
	}
	invite, proof, err := SignInvitePossession(token, identifier)
	if err != nil {
		return JoinRequest{}, err
	}
	return JoinRequest{Invite: invite, Newcomer: identifier, PossessionProof: proof,
		NewcomerSignature: ed25519.Sign(newcomer, joinPayload("newcomer", invite, identifier))}, nil
}

func (request JoinRequest) Verify() error {
	public, ok := parseDevice(request.Newcomer)
	if !ok || request.Newcomer == request.Invite.PossessionKey ||
		!request.Invite.VerifyPossession(request.Newcomer, request.PossessionProof) ||
		!ed25519.Verify(public, joinPayload("newcomer", request.Invite, request.Newcomer), request.NewcomerSignature) {
		return errors.New("invalid signed membership join request")
	}
	_, err := Ed25519ToX25519Public(public)
	return err
}

func membershipNetworkID(founder DeviceID, nonce [32]byte) RoomID {
	public, _ := parseDevice(founder)
	return sha256.Sum256(append(append([]byte(membershipDomain+"network\x00"), public...), nonce[:]...))
}

func ValidMembershipSettings(settings *MembershipSettings) bool {
	return settings != nil && ValidateName(settings.Name) && membershipIPv4Capacity(settings.IPv4) != 0
}

// membershipIPv4Ranges: a network's IPv4 range lies inside one of these
// (private and shared address space), never public or other reserved space —
// nodes route the range to their member interface.
var membershipIPv4Ranges = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"),
}

// ValidMembershipIPv4 reports whether prefix may be a network's IPv4 range.
func ValidMembershipIPv4(prefix netip.Prefix) bool { return membershipIPv4Capacity(prefix) != 0 }

func membershipIPv4Capacity(prefix netip.Prefix) uint64 {
	bits := prefix.Bits()
	if !prefix.Addr().Is4() || bits < 1 || bits > 30 || prefix.Masked() != prefix {
		return 0
	}
	inside := false
	for _, allowed := range membershipIPv4Ranges {
		if bits >= allowed.Bits() && allowed.Contains(prefix.Addr()) {
			inside = true
			break
		}
	}
	if !inside {
		return 0
	}
	return uint64(1)<<(32-bits) - 2
}

func NewMembership(author ed25519.PrivateKey, settings MembershipSettings, now time.Time) (*Membership, error) {
	founder, err := MembershipDeviceID(author)
	if err != nil {
		return nil, err
	}
	var nonce [32]byte
	rand.Read(nonce[:])
	network := membershipNetworkID(founder, nonce)
	if settings.IPv4 == (netip.Prefix{}) {
		prefix := sha256.Sum256(append([]byte(membershipDomain+"ipv4\x00"), network[:]...))
		settings.IPv4 = netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 64 | prefix[0]&63, prefix[1], 0}), 24)
	}
	ledger := EmptyMembership(network, founder)
	entry := MembershipEntry{NetworkID: network, Author: founder, Nonce: nonce,
		Change: MembershipChange{Kind: MembershipGenesis, Settings: &settings}}
	if _, err := ledger.appendLocked(author, entry, now); err != nil {
		return nil, err
	}
	return ledger, nil
}

func EmptyMembership(network RoomID, founder DeviceID) *Membership {
	return &Membership{state: membershipState{MembershipState: MembershipState{NetworkID: network, Founder: founder}},
		entries: make(map[MembershipHash]MembershipEntry)}
}

// ReplayMembership requires an independently trusted network ID and original founder.
func ReplayMembership(network RoomID, founder DeviceID, entries []MembershipEntry) (*Membership, error) {
	if _, ok := parseDevice(founder); !ok || network == (RoomID{}) || len(entries) == 0 {
		return nil, errors.New("missing network trust root or genesis")
	}
	ledger := EmptyMembership(network, founder)
	if err := ledger.mergeLocked(entries, time.Time{}); err != nil {
		return nil, err
	}
	return ledger, nil
}

func CloneMembershipEntry(entry MembershipEntry) MembershipEntry {
	entry.Frontier = slices.Clone(entry.Frontier)
	entry.Signature = slices.Clone(entry.Signature)
	if entry.Change.Settings != nil {
		settings := *entry.Change.Settings
		entry.Change.Settings = &settings
	}
	if entry.Join != nil {
		join := *entry.Join
		join.Invite = cloneInvite(join.Invite)
		join.PossessionProof = slices.Clone(join.PossessionProof)
		join.NewcomerSignature = slices.Clone(join.NewcomerSignature)
		entry.Join = &join
	}
	if entry.Epoch != nil {
		epoch := *entry.Epoch
		entry.Epoch = &epoch
	}
	if entry.Revoke != nil {
		invite := cloneInvite(*entry.Revoke)
		entry.Revoke = &invite
	}
	return entry
}

func cloneInvite(invite Invite) Invite {
	invite.DERP = slices.Clone(invite.DERP)
	invite.DHTBootstrap = slices.Clone(invite.DHTBootstrap)
	invite.Lanes = slices.Clone(invite.Lanes)
	if invite.Settings != nil {
		settings := *invite.Settings
		invite.Settings = &settings
	}
	invite.Signature = slices.Clone(invite.Signature)
	return invite
}

func (ledger *Membership) State() MembershipState {
	ledger.mu.RLock()
	defer ledger.mu.RUnlock()
	state := ledger.state.MembershipState
	state.Members = maps.Clone(state.Members)
	return state
}

// HasMember is State().HasMember without a copy of the members.
func (ledger *Membership) HasMember(device DeviceID) bool {
	ledger.mu.RLock()
	defer ledger.mu.RUnlock()
	return ledger.state.HasMember(device)
}

type membershipEntryRef struct {
	hash  MembershipHash
	entry MembershipEntry
}

func orderMembershipEntries(entries map[MembershipHash]MembershipEntry) []membershipEntryRef {
	ordered := make([]membershipEntryRef, 0, len(entries))
	for hash, entry := range entries {
		ordered = append(ordered, membershipEntryRef{hash: hash, entry: entry})
	}
	slices.SortFunc(ordered, func(left, right membershipEntryRef) int {
		if order := left.entry.Clock.compare(right.entry.Clock); order != 0 {
			return order
		}
		return bytes.Compare(left.hash[:], right.hash[:])
	})
	return ordered
}

// Events returns the latest 100 authenticated entries, newest first in replay order.
func (ledger *Membership) Events() []MembershipEvent {
	ledger.mu.RLock()
	defer ledger.mu.RUnlock()
	return slices.Clone(ledger.events)
}

func (ledger *Membership) departure(device DeviceID) (MembershipEntry, bool) {
	ledger.mu.RLock()
	defer ledger.mu.RUnlock()
	return ledger.departureLocked(device)
}

func (ledger *Membership) departureLocked(device DeviceID) (MembershipEntry, bool) {
	if ledger.state.HasMember(device) {
		return MembershipEntry{}, false
	}
	entry, ok := ledger.entries[ledger.state.departures[device]]
	return CloneMembershipEntry(entry), ok
}

func (ledger *Membership) acceptRemoval(target DeviceID, entry MembershipEntry) bool {
	if entry.Change.Kind != MembershipRemove || entry.Change.Target != target {
		return false
	}
	ledger.mu.Lock()
	defer ledger.mu.Unlock()
	if !ledger.state.HasMember(target) {
		return false
	}
	candidate := Membership{state: ledger.state, entries: ledger.entries, localKey: ledger.localKey, localDevice: ledger.localDevice}
	defer clear(candidate.localKey[:])
	if err := candidate.mergeLocked([]MembershipEntry{entry}, time.Now()); err != nil ||
		candidate.state.HasMember(target) || candidate.state.departures[target] != entry.Hash() {
		return false
	}
	clear(ledger.localKey[:])
	ledger.localDevice = ""
	ledger.state, ledger.entries, ledger.frontier, ledger.events = candidate.state, candidate.entries, candidate.frontier, candidate.events
	return true
}

func (entry MembershipEntry) signatureValid() bool {
	public, ok := parseDevice(entry.Author)
	return ok && membershipEntryShape(entry) && ed25519.Verify(public, entry.signaturePayload(), entry.Signature)
}

// toldRemoval: entry, new to this ledger, removes a member and is signed by
// a member whose role may remove the target's as the ledger stands. A device
// behind on the epochs learns so from a lobby notice before it can merge the
// entry (it lacks what the entry follows; taking it in alone would also have
// it start a rotation of an epoch the others retired). The target, or false.
func (ledger *Membership) toldRemoval(entry MembershipEntry) (DeviceID, bool) {
	target := entry.Change.Target
	if entry.Change.Kind != MembershipRemove || target == entry.Author || !entry.signatureValid() {
		return "", false
	}
	ledger.mu.RLock()
	defer ledger.mu.RUnlock()
	if _, known := ledger.entries[entry.Hash()]; known || entry.NetworkID != ledger.state.NetworkID {
		return "", false
	}
	author, role := ledger.state.Members[entry.Author], ledger.state.Members[target]
	if role == "" || !author.Allows(MembershipRemove) || !slices.Contains(membershipRolePolicies[author].removeTargets, role) {
		return "", false
	}
	return target, true
}

// knows: the ledger holds the entry (it then decides what the entry did).
func (ledger *Membership) knows(hash MembershipHash) bool {
	ledger.mu.RLock()
	defer ledger.mu.RUnlock()
	_, known := ledger.entries[hash]
	return known
}

// Entries returns all authenticated entries, including entries with no effect, for persistence and sync.
func (ledger *Membership) Entries() []MembershipEntry {
	ledger.mu.RLock()
	defer ledger.mu.RUnlock()
	ordered := orderMembershipEntries(ledger.entries)
	result := make([]MembershipEntry, 0, len(ordered))
	for _, item := range ordered {
		result = append(result, CloneMembershipEntry(item.entry))
	}
	return result
}

func (state MembershipState) HasMember(device DeviceID) bool {
	return state.Members[device] != ""
}

// EpochKey returns the current usable epoch key, if locally available.
func (ledger *Membership) EpochKey(recipient ed25519.PrivateKey) (GroupKey, error) {
	ledger.mu.RLock()
	defer ledger.mu.RUnlock()
	if ledger.state.NeedsRotation {
		return GroupKey{}, errors.New("merged membership requires epoch rotation")
	}
	return ledger.storedEpochKeyLocked(recipient)
}

// StoredEpochKey returns the locally cached key for discovery, including during rotation.
func (ledger *Membership) StoredEpochKey(recipient ed25519.PrivateKey) (GroupKey, error) {
	ledger.mu.RLock()
	defer ledger.mu.RUnlock()
	return ledger.storedEpochKeyLocked(recipient)
}

func (ledger *Membership) storedEpochKeyLocked(recipient ed25519.PrivateKey) (GroupKey, error) {
	identifier, err := MembershipDeviceID(recipient)
	if err != nil {
		return GroupKey{}, err
	}
	if identifier == ledger.localDevice {
		return ledger.localKey, nil
	}
	return GroupKey{}, errors.New("device has no key for current membership epoch")
}

// InstallEpochKey caches externally delivered or persisted material after checking replayed state.
func (ledger *Membership) InstallEpochKey(recipient ed25519.PrivateKey, number uint64, commitment MembershipHash, key GroupKey) bool {
	identifier, err := MembershipDeviceID(recipient)
	if err != nil {
		return false
	}
	ledger.mu.Lock()
	defer ledger.mu.Unlock()
	state := &ledger.state.MembershipState
	if state.Epoch != (MembershipEpoch{Number: number, Commitment: commitment}) || !state.HasMember(identifier) ||
		!ValidateEpochKey(state.NetworkID, number, commitment, key) {
		return false
	}
	ledger.localKey, ledger.localDevice = key, identifier
	return true
}

func (entry MembershipEntry) ValidShape() bool { return membershipEntryShape(entry) }

func membershipEntryShape(entry MembershipEntry) bool {
	if len(entry.Author) != 64 || len(entry.Change.Target) > 64 || len(entry.Change.Role) > len(RoleMember) ||
		len(entry.Change.Kind) > len(MembershipTransfer) || len(entry.Signature) != ed25519.SignatureSize ||
		(entry.Change.Settings != nil && len(entry.Change.Settings.Name) > 63) || len(entry.Frontier) > membershipMaxFrontier {
		return false
	}
	if entry.Join != nil {
		request := entry.Join
		if len(request.Newcomer) != 64 || len(request.NewcomerSignature) != ed25519.SignatureSize ||
			len(request.PossessionProof) != ed25519.SignatureSize || !inviteShape(request.Invite) {
			return false
		}
	}
	if entry.Revoke != nil && !inviteShape(*entry.Revoke) {
		return false
	}
	return true
}

// Bounds of an invite's public part (in Join and Revoke entries too).
const (
	maxInviteDHTBootstrap = 16
	maxInviteLaneBytes    = 256
)

func inviteShape(invite Invite) bool {
	if len(invite.Issuer) != 64 || len(invite.Founder) != 64 || len(invite.PossessionKey) != 64 ||
		len(invite.Signature) != ed25519.SignatureSize || !ValidDERPPaths(invite.DERP) ||
		len(invite.DHTBootstrap) > maxInviteDHTBootstrap || len(invite.Lanes) > maxLaneAnnounce ||
		(invite.Settings != nil && len(invite.Settings.Name) > 63) {
		return false
	}
	for _, lane := range invite.Lanes {
		if len(lane) > maxInviteLaneBytes {
			return false
		}
	}
	return true
}

// Merge accepts an unordered set with all parents either already known or in the batch.
// A batch invalid in its signed causal view leaves the ledger unchanged.
// Causally valid entries that lose projected replay remain in history.
func (ledger *Membership) Merge(entries []MembershipEntry) error {
	ledger.mu.Lock()
	defer ledger.mu.Unlock()
	return ledger.mergeLocked(entries, time.Now())
}

func (ledger *Membership) mergeLocked(entries []MembershipEntry, now time.Time) error {
	if ledger.entries == nil {
		return errors.New("uninitialized membership ledger")
	}
	combined := maps.Clone(ledger.entries)
	for _, entry := range entries {
		if !membershipEntryShape(entry) {
			return errors.New("invalid membership entry shape")
		}
		hash := entry.Hash()
		if _, known := combined[hash]; !known {
			if !now.IsZero() && entry.Clock.Physical > now.Add(membershipClockSkew).UnixMilli() {
				return errors.New("membership clock is more than five minutes ahead")
			}
			combined[hash] = CloneMembershipEntry(entry)
		}
	}
	if len(combined) == len(ledger.entries) {
		return nil
	}
	combined, err := pruneMembershipForks(combined)
	if err != nil {
		return err
	}
	if len(combined) > 2*MaxMembershipEntries {
		return errors.New("membership history is full")
	}
	root := EmptyMembership(ledger.state.NetworkID, ledger.state.Founder).state
	state, frontier, events, graph, err := replayMembershipGraph(root, combined)
	if err != nil {
		return err
	}
	if kept, pruned := pruneIdleMembership(graph); pruned {
		combined = kept
		if state, frontier, events, _, err = replayMembershipGraph(root, combined); err != nil {
			return err
		}
	}
	if len(combined) > MaxMembershipEntries {
		// past the cap only what keeps the network governable is taken in:
		// removals, leaves, rotations and hand-overs, and admins' entries
		governing := true
		for hash, entry := range combined {
			if _, held := ledger.entries[hash]; held {
				continue
			}
			switch entry.Change.Kind {
			case MembershipRemove, MembershipLeave, MembershipRotate, MembershipTransfer:
				continue
			}
			if membershipRoleRank(ledger.state.Members[entry.Author]) < membershipRoleRank(RoleAdmin) {
				governing = false
				break
			}
		}
		if !governing {
			return errors.New("membership history is full")
		}
	}
	if len(combined) == len(ledger.entries) {
		same := true
		for hash := range combined {
			if _, held := ledger.entries[hash]; !held {
				same = false
				break
			}
		}
		if same {
			return nil
		}
	}
	if state.Epoch != ledger.state.Epoch || !state.HasMember(ledger.localDevice) {
		clear(ledger.localKey[:])
		ledger.localDevice = ""
	}
	ledger.state, ledger.entries, ledger.frontier, ledger.events = state, combined, frontier, events
	return nil
}

type membershipAncestors []uint64

func (set *membershipAncestors) grow(size int) {
	if missing := size - len(*set); missing > 0 {
		*set = append(*set, make([]uint64, missing)...)
	}
}

func (set *membershipAncestors) add(index int) {
	set.grow(index/64 + 1)
	(*set)[index/64] |= 1 << (index % 64)
}

func (set membershipAncestors) has(index int) bool {
	return index/64 < len(set) && set[index/64]&(1<<(index%64)) != 0
}

func (set *membershipAncestors) union(other membershipAncestors) {
	set.grow(len(other))
	for index, word := range other {
		(*set)[index] |= word
	}
}

func (set membershipAncestors) covers(other membershipAncestors) bool {
	for index, word := range other {
		if word != 0 && (index >= len(set) || word&^set[index] != 0) {
			return false
		}
	}
	return true
}

func compareMembershipHash(left, right MembershipHash) int { return bytes.Compare(left[:], right[:]) }

func validMembershipClock(parent membershipState, entry MembershipEntry) bool {
	return entry.NetworkID == parent.NetworkID && entry.Parent == parent.Head && entry.Clock.Physical > 0 &&
		entry.Clock.compare(parent.Clock) > 0 &&
		(entry.Clock.Physical > parent.Clock.Physical && entry.Clock.Logical == 0 ||
			entry.Clock.Physical == parent.Clock.Physical && entry.Clock.Logical == parent.Clock.Logical+1)
}

func applyMembershipChange(parent membershipState, entry MembershipEntry, verifyProof bool) (membershipState, bool, error) {
	state, change := parent, entry.Change
	if entry.Clock.compare(state.Clock) > 0 {
		state.Clock = entry.Clock
	}
	if parent.Head == (MembershipHash{}) {
		if change.Kind != MembershipGenesis || entry.Author != parent.Founder || entry.Nonce == ([32]byte{}) ||
			membershipNetworkID(parent.Founder, entry.Nonce) != entry.NetworkID || change.Target != "" ||
			change.Role != "" || entry.Join != nil || !ValidMembershipSettings(change.Settings) {
			return membershipState{}, false, errors.New("invalid membership genesis")
		}
		if public, _ := parseDevice(entry.Author); verifyProof && !validMembershipKeyRecipient(public) {
			return membershipState{}, false, errors.New("invalid membership founder key")
		}
		state.Settings = *change.Settings
		state.Owner = entry.Author
		state.Members = map[DeviceID]MembershipRole{entry.Author: RoleCreator}
		return state, true, nil
	}
	author, target := parent.Members[entry.Author], parent.Members[change.Target]
	if author == "" {
		return membershipState{}, false, errors.New("author is not an active member")
	}
	if entry.Nonce != ([32]byte{}) || (change.Kind != MembershipJoin && entry.Join != nil) || (change.Kind != MembershipRevoke && entry.Revoke != nil) ||
		(change.Kind != MembershipSettingsChange && change.Settings != nil) || (change.Kind != MembershipRoleChange && change.Role != "") {
		return membershipState{}, false, errors.New("unexpected membership entry fields")
	}
	denied := errors.New("invalid or unauthorized membership change")
	if !author.Allows(change.Kind) {
		return membershipState{}, false, denied
	}
	switch change.Kind {
	case MembershipJoin:
		if target != "" || entry.Join == nil || entry.Join.Newcomer != change.Target {
			return membershipState{}, false, denied
		}
		if uint64(len(parent.Members)) >= min(MaxMembers, membershipIPv4Capacity(parent.Settings.IPv4)) {
			return membershipState{}, false, errors.New("membership or IPv4 subnet capacity exhausted")
		}
		invite := entry.Join.Invite
		if invite.RequiresApproval && entry.Author != invite.Issuer {
			return membershipState{}, false, errors.New("invite requires issuer approval")
		}
		if invite.NetworkID != parent.NetworkID || invite.Founder != parent.Founder || !parent.Members[invite.Issuer].Allows(MembershipJoin) ||
			!invite.ValidAt(entry.Clock.Physical) {
			return membershipState{}, false, errors.New("invite expired, not yet valid, or issuer is not an active member")
		}
		if _, spent := parent.spent[invite.PossessionKey]; spent {
			return membershipState{}, false, errors.New("invite already spent")
		}
		if verifyProof {
			if err := entry.Join.Verify(); err != nil {
				return membershipState{}, false, err
			}
		}
		state.Members = maps.Clone(parent.Members)
		state.Members[change.Target] = RoleMember
		state.spent = maps.Clone(parent.spent)
		if state.spent == nil {
			state.spent = make(map[DeviceID]struct{})
		}
		state.spent[invite.PossessionKey] = struct{}{}
		return state, true, nil
	case MembershipRemove, MembershipLeave:
		if target == "" ||
			(change.Kind == MembershipRemove && (change.Target == entry.Author || !slices.Contains(membershipRolePolicies[author].removeTargets, target))) ||
			(change.Kind == MembershipLeave && change.Target != entry.Author) {
			return membershipState{}, false, denied
		}
		state.Members = maps.Clone(parent.Members)
		delete(state.Members, change.Target)
		return state, change.Kind == MembershipRemove, nil
	case MembershipSettingsChange:
		if change.Target != "" || !ValidMembershipSettings(change.Settings) {
			return membershipState{}, false, denied
		}
		if uint64(len(parent.Members)) > membershipIPv4Capacity(change.Settings.IPv4) {
			return membershipState{}, false, errors.New("IPv4 subnet too small for current membership")
		}
		state.Settings = *change.Settings
	case MembershipRoleChange:
		if target == "" || target == RoleCreator || target == change.Role ||
			(change.Role != RoleAdmin && change.Role != RoleMember) {
			return membershipState{}, false, denied
		}
		state.Members = maps.Clone(parent.Members)
		state.Members[change.Target] = change.Role
	case MembershipTransfer:
		if target == "" || target == RoleCreator {
			return membershipState{}, false, denied
		}
		state.Members = maps.Clone(parent.Members)
		state.Members[entry.Author] = RoleAdmin
		state.Members[change.Target] = RoleCreator
		state.Owner = change.Target
	case MembershipRotate:
		// Any member when the membership requires it; the creator and
		// admins at any time (a network whose key went missing recovers).
		if change.Target != "" || verifyProof && !parent.NeedsRotation && author != RoleCreator && author != RoleAdmin {
			return membershipState{}, false, denied
		}
		return state, true, nil
	case MembershipRevoke:
		revoked := entry.Revoke
		if revoked == nil || change.Target != revoked.PossessionKey || revoked.NetworkID != parent.NetworkID ||
			revoked.Founder != parent.Founder || (entry.Author != revoked.Issuer && author != RoleCreator && author != RoleAdmin) {
			return membershipState{}, false, denied
		}
		if _, spent := parent.spent[revoked.PossessionKey]; spent {
			return membershipState{}, false, errors.New("invite already spent")
		}
		if verifyProof {
			if err := revoked.Verify(); err != nil {
				return membershipState{}, false, err
			}
		}
		state.spent = maps.Clone(parent.spent)
		if state.spent == nil {
			state.spent = make(map[DeviceID]struct{})
		}
		state.spent[revoked.PossessionKey] = struct{}{}
	default:
		return membershipState{}, false, denied
	}
	return state, false, nil
}

func validMembershipKeyRecipient(public ed25519.PublicKey) bool {
	_, err := Ed25519ToX25519Public(public)
	return err == nil
}

func validateMembershipEpoch(state membershipState, epoch *MembershipEpoch, rotates bool) error {
	if !rotates {
		if epoch != nil {
			return errors.New("unexpected membership epoch rotation")
		}
		return nil
	}
	if epoch == nil || epoch.Number != state.maxEpoch+1 || epoch.Commitment == (MembershipHash{}) {
		return errors.New("missing or invalid membership epoch")
	}
	return nil
}

func epochMembersMatch(members, causalMembers map[DeviceID]MembershipRole) bool {
	if len(members) != len(causalMembers) {
		return false
	}
	for device := range causalMembers {
		if _, exists := members[device]; !exists {
			return false
		}
	}
	return true
}

func (ledger *Membership) Append(author ed25519.PrivateKey, change MembershipChange, now time.Time) (MembershipEntry, error) {
	if change.Kind == MembershipLeave && change.Target == "" {
		identifier, err := MembershipDeviceID(author)
		if err != nil {
			return MembershipEntry{}, err
		}
		change.Target = identifier
	}
	ledger.mu.Lock()
	defer ledger.mu.Unlock()
	return ledger.appendLocked(author, MembershipEntry{Change: change}, now)
}

func (ledger *Membership) AppendJoin(author ed25519.PrivateKey, request JoinRequest, now time.Time) (MembershipEntry, error) {
	if !request.Invite.ValidAt(now.UnixMilli()) {
		return MembershipEntry{}, errors.New("invite expired or not yet valid")
	}
	ledger.mu.Lock()
	defer ledger.mu.Unlock()
	change := MembershipChange{Kind: MembershipJoin, Target: request.Newcomer}
	return ledger.appendLocked(author, MembershipEntry{Change: change, Join: &request}, now)
}

func (ledger *Membership) appendLocked(author ed25519.PrivateKey, entry MembershipEntry, now time.Time) (MembershipEntry, error) {
	if ledger.entries == nil {
		return MembershipEntry{}, errors.New("uninitialized membership ledger")
	}
	var err error
	entry.Author, err = MembershipDeviceID(author)
	if err != nil {
		return MembershipEntry{}, err
	}
	// An entry names at most membershipMaxFrontier tips; with more (many
	// concurrent branches) it covers the first ones and sees only them, and a
	// later entry covers the rest.
	base, frontier := ledger.state, ledger.frontier
	if !membershipFrontierFits(ledger.entries, frontier) {
		root := EmptyMembership(ledger.state.NetworkID, ledger.state.Founder).state
		_, _, _, graph, err := replayMembershipGraph(root, ledger.entries)
		if err != nil {
			return MembershipEntry{}, err
		}
		frontier = graph.partialFrontier(ledger.frontier, entry.Author)
		if base, err = graph.subsetState(root, frontier); err != nil {
			return MembershipEntry{}, err
		}
	}
	entry.NetworkID = base.NetworkID
	entry.Parent = base.Head
	entry.PriorEpoch = base.Epoch.Commitment
	entry.Frontier = frontier
	entry.Clock, err = membershipTick(base.Clock, now)
	if err != nil {
		return MembershipEntry{}, err
	}
	entry = CloneMembershipEntry(entry)
	state, rotates, err := applyMembershipChange(base, entry, true)
	if err != nil {
		return MembershipEntry{}, err
	}
	var key GroupKey
	if rotates {
		key = NewGroupKey()
		defer clear(key[:])
		number := state.maxEpoch + 1
		entry.Epoch = &MembershipEpoch{Number: number, Commitment: EpochKeyCommitment(entry.NetworkID, number, key)}
	}
	entry.Signature = ed25519.Sign(author, entry.signaturePayload())
	if err := ledger.mergeLocked([]MembershipEntry{entry}, now); err != nil {
		return MembershipEntry{}, err
	}
	if rotates && ledger.state.Epoch == *entry.Epoch && ledger.state.HasMember(entry.Author) {
		ledger.localKey, ledger.localDevice = key, entry.Author
	}
	return entry, nil
}

func (ledger *Membership) MaxEpoch() uint64 {
	ledger.mu.RLock()
	defer ledger.mu.RUnlock()
	return ledger.state.maxEpoch
}

func (ledger *Membership) HistoryFrontier() (MembershipHash, []MembershipHash) {
	ledger.mu.RLock()
	defer ledger.mu.RUnlock()
	return ledger.state.Revision, slices.Clone(ledger.frontier)
}

func (ledger *Membership) ProvesLobbyAdmission(admitter, newcomer DeviceID, invite MembershipHash) bool {
	return ledger.ProvesLobbyAdmissionEntry(admitter, newcomer, invite, MembershipHash{})
}

func (ledger *Membership) ProvesLobbyAdmissionEntry(admitter, newcomer DeviceID, invite, hash MembershipHash) bool {
	ledger.mu.RLock()
	defer ledger.mu.RUnlock()
	if admitter == "" || invite == (MembershipHash{}) || !ledger.state.HasMember(newcomer) {
		return false
	}
	exactJoin := func(entry MembershipEntry) bool {
		return entry.Join != nil && entry.Change.Kind == MembershipJoin && entry.Change.Target == newcomer &&
			entry.Author == admitter && entry.Join.Newcomer == newcomer && entry.Join.Invite.ID() == invite &&
			(hash == (MembershipHash{}) || entry.Hash() == hash)
	}
	// the entry that admitted the newcomer in the replay
	entry, ok := ledger.entries[ledger.state.joinedBy[newcomer]]
	return ok && exactJoin(entry)
}

// JoinOrder: the position each current member joined at in the replay (the
// founder first); earlier members keep their IPv4 address on a conflict.
func (ledger *Membership) JoinOrder() map[DeviceID]int {
	ledger.mu.RLock()
	defer ledger.mu.RUnlock()
	order := make(map[DeviceID]int, len(ledger.state.Members))
	for device := range ledger.state.Members {
		if rank, ok := ledger.state.joinRank[device]; ok {
			order[device] = rank
		}
	}
	return order
}

// RevokeInvite spends an unused invite of this network (its issuer, the
// creator or an admin) so it can no longer be used.
func (ledger *Membership) RevokeInvite(author ed25519.PrivateKey, invite Invite, now time.Time) (MembershipEntry, error) {
	if err := invite.Verify(); err != nil {
		return MembershipEntry{}, err
	}
	ledger.mu.Lock()
	defer ledger.mu.Unlock()
	revoked := cloneInvite(invite)
	return ledger.appendLocked(author, MembershipEntry{Change: MembershipChange{Kind: MembershipRevoke, Target: invite.PossessionKey},
		Revoke: &revoked}, now)
}

func ValidateName(name string) bool {
	if len(name) < 1 || len(name) > 63 || name[0] == '-' || name[len(name)-1] == '-' {
		return false
	}
	for _, letter := range name {
		if letter != '-' && (letter < 'a' || letter > 'z') && (letter < '0' || letter > '9') {
			return false
		}
	}
	return true
}

func ValidDERPPaths(paths []string) bool {
	if len(paths) > maxDERPPaths {
		return false
	}
	seen := make(map[string]bool, len(paths))
	for _, path := range paths {
		if seen[path] || len(path) > maxDERPHops*(maxDERPHopBytes+1)-1 || strings.Count(path, "/") >= maxDERPHops {
			return false
		}
		seen[path] = true
		hops := make(map[string]bool)
		for hop := range strings.SplitSeq(path, "/") {
			if hop == "" || hop == "." || hop == ".." || len(hop) > maxDERPHopBytes || hops[hop] ||
				strings.ContainsAny(hop, `@#_\`) || !utf8.ValidString(hop) || strings.ContainsFunc(hop, func(letter rune) bool {
				return !unicode.IsGraphic(letter) || unicode.IsSpace(letter)
			}) {
				return false
			}
			hops[hop] = true
		}
	}
	return true
}
