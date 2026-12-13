package mesh

import (
	"bytes"
	"cmp"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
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
const invitePrefix = "h2i1-"
const maxInviteTokenBytes = 16 * 1024

const MaxMembershipOrdinaryEntries = 4096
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
)

type membershipRolePolicy struct {
	actions       []MembershipKind
	removeTargets []MembershipRole
}

var membershipRolePolicies = map[MembershipRole]membershipRolePolicy{
	RoleCreator: {
		actions:       []MembershipKind{MembershipJoin, MembershipRemove, MembershipSettingsChange, MembershipRoleChange, MembershipTransfer, MembershipRotate},
		removeTargets: []MembershipRole{RoleAdmin, RoleMember},
	},
	RoleAdmin: {
		actions:       []MembershipKind{MembershipJoin, MembershipLeave, MembershipRemove, MembershipSettingsChange, MembershipRotate},
		removeTargets: []MembershipRole{RoleMember},
	},
	RoleMember: {actions: []MembershipKind{MembershipJoin, MembershipLeave, MembershipRotate}},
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
	Name           string       `json:"name" yaml:"name"`
	IPv4           netip.Prefix `json:"ipv4" yaml:"ipv4"`
	// PublicDisabled is no longer used; kept so old memberships and invites parse.
	PublicDisabled bool         `json:"public_disabled,omitempty" yaml:"public_disabled,omitempty"`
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
	NetworkID        RoomID              `json:"network_id" yaml:"network_id"`
	Founder          DeviceID            `json:"founder" yaml:"founder"`
	Issuer           DeviceID            `json:"issuer" yaml:"issuer"`
	PossessionKey    DeviceID            `json:"possession_key" yaml:"possession_key"`
	DERP             []string            `json:"derp,omitempty" yaml:"derp,omitempty"`
	DHTBootstrap     []netip.AddrPort    `json:"dht_bootstrap,omitempty" yaml:"dht_bootstrap,omitempty"`
	// Lanes: public relays the issuer uses ("kind address"); a newcomer
	// joins them too.
	Lanes []string `json:"lanes,omitempty" yaml:"lanes,omitempty"`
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
		invite.IssuedAt <= 0 || invite.ExpiresAt <= invite.IssuedAt || !ValidDERPPaths(invite.DERP) ||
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
	invite := Invite{
		NetworkID: state.NetworkID, Founder: state.Founder, Issuer: issuer,
		PossessionKey: hex.EncodeToString(public), DERP: slices.Clone(derp),
		DHTBootstrap: slices.Clone(bootstrap), Lanes: slices.Clone(lanes[:min(len(lanes), maxLaneAnnounce)]),
		Settings:     &state.Settings,
		IssuedAt:     now.UnixMilli(), ExpiresAt: expires.UnixMilli(), RequiresApproval: requiresApproval,
	}
	invite.Signature = ed25519.Sign(author, invite.signaturePayload())
	encoded, err := json.Marshal(invite)
	if err != nil {
		return "", err
	}
	token := invitePrefix + base64.RawURLEncoding.EncodeToString(encoded) + "." + base64.RawURLEncoding.EncodeToString(secret[:ed25519.SeedSize])
	if len(token) > maxInviteTokenBytes {
		return "", errors.New("membership invite exceeds wire size limit")
	}
	return token, nil
}

func parseInviteToken(token string) (Invite, ed25519.PrivateKey, error) {
	if len(token) > maxInviteTokenBytes || !strings.HasPrefix(token, invitePrefix) || strings.ContainsAny(token, "\r\n") {
		return Invite{}, nil, errors.New("invalid membership invite token")
	}
	publicText, seedText, ok := strings.Cut(strings.TrimPrefix(token, invitePrefix), ".")
	if !ok {
		return Invite{}, nil, errors.New("invalid membership invite token")
	}
	encoded, err := base64.RawURLEncoding.Strict().DecodeString(publicText)
	if err != nil {
		return Invite{}, nil, errors.New("invalid membership invite encoding")
	}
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

func membershipIPv4Capacity(prefix netip.Prefix) uint64 {
	bits := prefix.Bits()
	if !prefix.Addr().Is4() || bits < 1 || bits > 30 || prefix.Masked() != prefix {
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
		join.Invite.DERP = slices.Clone(join.Invite.DERP)
		join.Invite.DHTBootstrap = slices.Clone(join.Invite.DHTBootstrap)
		if join.Invite.Settings != nil {
			settings := *join.Invite.Settings
			join.Invite.Settings = &settings
		}
		join.Invite.Signature = slices.Clone(join.Invite.Signature)
		join.PossessionProof = slices.Clone(join.PossessionProof)
		join.NewcomerSignature = slices.Clone(join.NewcomerSignature)
		entry.Join = &join
	}
	if entry.Epoch != nil {
		epoch := *entry.Epoch
		entry.Epoch = &epoch
	}
	return entry
}

func (ledger *Membership) State() MembershipState {
	ledger.mu.RLock()
	defer ledger.mu.RUnlock()
	state := ledger.state.MembershipState
	state.Members = maps.Clone(state.Members)
	return state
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
		(entry.Change.Settings != nil && len(entry.Change.Settings.Name) > 63) {
		return false
	}
	if entry.Join != nil {
		request := entry.Join
		if len(request.Newcomer) != 64 || len(request.Invite.Issuer) != 64 || len(request.Invite.Founder) != 64 ||
			len(request.Invite.PossessionKey) != 64 || len(request.Invite.Signature) != ed25519.SignatureSize ||
			len(request.NewcomerSignature) != ed25519.SignatureSize || len(request.PossessionProof) != ed25519.SignatureSize ||
			!ValidDERPPaths(request.Invite.DERP) {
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
	root := EmptyMembership(ledger.state.NetworkID, ledger.state.Founder).state
	state, frontier, events, err := replayMembershipEntries(root, combined)
	if err != nil {
		return err
	}
	if state.Epoch != ledger.state.Epoch || !state.HasMember(ledger.localDevice) {
		clear(ledger.localKey[:])
		ledger.localDevice = ""
	}
	ledger.state, ledger.entries, ledger.frontier, ledger.events = state, combined, frontier, events
	return nil
}

func membershipUsesQuota(kind MembershipKind) bool {
	switch kind {
	case MembershipJoin, MembershipSettingsChange, MembershipRoleChange, MembershipTransfer:
		return true
	default:
		return false
	}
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

func replayMembershipEntries(root membershipState, records map[MembershipHash]MembershipEntry) (membershipState, []MembershipHash, []MembershipEvent, error) {
	ordered := orderMembershipEntries(records)
	ancestors := make([]membershipAncestors, len(ordered))
	epochMembers := make([]map[DeviceID]MembershipRole, len(ordered))
	indices := make(map[MembershipHash]int, len(ordered))
	remaining := make(map[MembershipHash]int)
	for _, item := range ordered {
		for _, dependency := range item.entry.Frontier {
			remaining[dependency]++
		}
	}
	states := make(map[MembershipHash]membershipState)
	authorCounts := make(map[DeviceID]int)
	ordinaryCount := 0
	frontier := make(map[MembershipHash]struct{})
	merged := root
	events := make([]MembershipEvent, 0, min(len(ordered), MaxMembershipEvents))
	for index, item := range ordered {
		entry := item.entry
		causal := root
		var dependencies membershipAncestors
		var previous MembershipHash
		for _, dependency := range entry.Frontier {
			ancestor, ok := indices[dependency]
			if !ok || compareMembershipHash(dependency, previous) <= 0 {
				return membershipState{}, nil, nil, errors.New("missing, duplicate, or unordered membership dependency")
			}
			previous = dependency
			dependencies.union(ancestors[ancestor])
			delete(frontier, dependency)
		}
		for _, dependency := range entry.Frontier {
			if dependencies.has(indices[dependency]) {
				return membershipState{}, nil, nil, errors.New("membership frontier contains a non-tip dependency")
			}
		}
		for _, dependency := range entry.Frontier {
			dependencies.add(indices[dependency])
		}
		ancestors[index] = dependencies
		switch len(entry.Frontier) {
		case 0:
		case 1:
			causal = states[entry.Frontier[0]]
		default:
			for ancestor := range index {
				if dependencies.has(ancestor) {
					causal, _ = projectMembershipEntry(causal, ordered[ancestor], ancestor, &ancestors[ancestor], epochMembers[ancestor])
				}
			}
		}
		for _, dependency := range entry.Frontier {
			remaining[dependency]--
			if remaining[dependency] == 0 {
				delete(states, dependency)
			}
		}
		public, ok := parseDevice(entry.Author)
		if !ok || !ed25519.Verify(public, entry.signaturePayload(), entry.Signature) {
			return membershipState{}, nil, nil, errors.New("invalid membership entry signature")
		}
		if !validMembershipClock(causal, entry) {
			return membershipState{}, nil, nil, errors.New("wrong membership parent or logical clock")
		}
		if entry.PriorEpoch != causal.Epoch.Commitment {
			return membershipState{}, nil, nil, errors.New("wrong membership prior epoch")
		}
		next, rotates, err := applyMembershipChange(causal, entry, true)
		if err == nil {
			err = validateMembershipEpoch(next, entry.Epoch, rotates)
		}
		if err != nil {
			return membershipState{}, nil, nil, fmt.Errorf("invalid causal membership entry: %w", err)
		}
		if rotates {
			epochMembers[index] = next.Members
		}
		if membershipUsesQuota(entry.Change.Kind) {
			ordinaryCount++
			if ordinaryCount > MaxMembershipOrdinaryEntries {
				return membershipState{}, nil, nil, errors.New("membership ordinary history limit reached")
			}
			authorCounts[entry.Author]++
			if authorCounts[entry.Author] > MaxMembershipEntriesPerAuthor {
				return membershipState{}, nil, nil, errors.New("membership author history limit reached")
			}
		}
		if remaining[item.hash] > 0 {
			states[item.hash], _ = projectMembershipEntry(causal, item, index, &ancestors[index], epochMembers[index])
		}
		merged, err = projectMembershipEntry(merged, item, index, &ancestors[index], epochMembers[index])
		if err == nil && (entry.Change.Kind == MembershipRemove || entry.Change.Kind == MembershipLeave) {
			if merged.departures == nil {
				merged.departures = make(map[DeviceID]MembershipHash)
			}
			merged.departures[entry.Change.Target] = item.hash
		}
		if index >= len(ordered)-MaxMembershipEvents {
			event := MembershipEvent{Kind: entry.Change.Kind, Author: entry.Author, Target: entry.Change.Target,
				At: entry.Clock.Physical, Valid: err == nil}
			if err != nil {
				event.Reason = err.Error()
			}
			events = append(events, event)
		}
		indices[item.hash] = index
		frontier[item.hash] = struct{}{}
	}
	tips := slices.Collect(maps.Keys(frontier))
	slices.SortFunc(tips, compareMembershipHash)
	merged.Revision = sha256.Sum256(membershipPayload("revision", tips))
	slices.Reverse(events)
	return merged, tips, events, nil
}

// projectMembershipEntry accumulates membership-changing key forks as causal
// barriers, even when their membership change loses global replay. A candidate
// key must observe every earlier barrier and seal to the exact projected roster.
// Explicit reconciliations are not barriers: concurrent safe rotations resolve
// by replay order without triggering another round of rotations.
func projectMembershipEntry(parent membershipState, item membershipEntryRef, index int, ancestors *membershipAncestors, causalMembers map[DeviceID]MembershipRole) (membershipState, error) {
	entry := item.entry
	state, _, err := applyMembershipChange(parent, entry, false)
	if err != nil {
		state = parent
	}
	state.Head, state.Clock = item.hash, entry.Clock
	if err == nil && entry.Change.Kind == MembershipLeave {
		state.barriers = slices.Clone(state.barriers)
		state.barriers.add(index)
		state.NeedsRotation = true
	}
	if entry.Epoch != nil {
		state.maxEpoch = max(state.maxEpoch, entry.Epoch.Number)
		usable := err == nil && ancestors.covers(state.barriers) && epochMembersMatch(state.Members, causalMembers) && entry.Epoch.Number >= state.Epoch.Number
		if usable {
			state.Epoch, state.NeedsRotation = *entry.Epoch, false
		}
		if entry.Change.Kind != MembershipRotate {
			state.barriers = slices.Clone(state.barriers)
			state.barriers.add(index)
			state.NeedsRotation = !usable
		} else if err == nil && !usable {
			err = errors.New("rotation does not cover projected membership and key history")
		}
	}
	return state, err
}

func validMembershipClock(parent membershipState, entry MembershipEntry) bool {
	return entry.NetworkID == parent.NetworkID && entry.Parent == parent.Head && entry.Clock.Physical > 0 &&
		entry.Clock.compare(parent.Clock) > 0 &&
		(entry.Clock.Physical > parent.Clock.Physical && entry.Clock.Logical == 0 ||
			entry.Clock.Physical == parent.Clock.Physical && entry.Clock.Logical == parent.Clock.Logical+1)
}

func applyMembershipChange(parent membershipState, entry MembershipEntry, verifyProof bool) (membershipState, bool, error) {
	state, change := parent, entry.Change
	state.Clock = entry.Clock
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
	if entry.Nonce != ([32]byte{}) || (change.Kind != MembershipJoin && entry.Join != nil) ||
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
		if change.Target != "" || verifyProof && !parent.NeedsRotation {
			return membershipState{}, false, denied
		}
		return state, true, nil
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
	entry.NetworkID = ledger.state.NetworkID
	entry.Parent = ledger.state.Head
	entry.PriorEpoch = ledger.state.Epoch.Commitment
	entry.Frontier = ledger.frontier
	entry.Clock, err = membershipTick(ledger.state.Clock, now)
	if err != nil {
		return MembershipEntry{}, err
	}
	entry = CloneMembershipEntry(entry)
	state, rotates, err := applyMembershipChange(ledger.state, entry, true)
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
	found := false
	for _, entry := range ledger.entries {
		if exactJoin(entry) {
			found = true
			break
		}
	}
	if !found {
		return false
	}
	projected := EmptyMembership(ledger.state.NetworkID, ledger.state.Founder).state
	matched := false
	for _, item := range orderMembershipEntries(ledger.entries) {
		next, _, err := applyMembershipChange(projected, item.entry, false)
		if err != nil {
			continue
		}
		if projected.HasMember(newcomer) != next.HasMember(newcomer) {
			matched = exactJoin(item.entry)
		}
		next.Head = item.hash
		projected = next
	}
	return matched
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
