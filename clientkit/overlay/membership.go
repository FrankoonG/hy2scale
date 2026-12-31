package overlay

import (
	"crypto/ed25519"
	"time"

	"github.com/FrankoonG/hy2scale/core/mesh"
)

type (
	MembershipHash     = mesh.MembershipHash
	MembershipRole     = mesh.MembershipRole
	MembershipKind     = mesh.MembershipKind
	MembershipSettings = mesh.MembershipSettings
	MembershipChange   = mesh.MembershipChange
	MembershipClock    = mesh.MembershipClock
	Invite             = mesh.Invite
	JoinRequest        = mesh.JoinRequest
	MembershipEntry    = mesh.MembershipEntry
	MembershipState    = mesh.MembershipState
	MembershipEvent    = mesh.MembershipEvent
	Membership         = mesh.Membership
)

const (
	RoleCreator = mesh.RoleCreator
	RoleAdmin   = mesh.RoleAdmin
	RoleMember  = mesh.RoleMember

	MembershipGenesis        = mesh.MembershipGenesis
	MembershipJoin           = mesh.MembershipJoin
	MembershipRemove         = mesh.MembershipRemove
	MembershipLeave          = mesh.MembershipLeave
	MembershipSettingsChange = mesh.MembershipSettingsChange
	MembershipRoleChange     = mesh.MembershipRoleChange
	MembershipTransfer       = mesh.MembershipTransfer
	MembershipRotate         = mesh.MembershipRotate
)

func MembershipRights(role MembershipRole, memberCount int) []string {
	return mesh.MembershipRights(role, memberCount)
}

func MembershipDeviceID(private ed25519.PrivateKey) (DeviceID, error) {
	return mesh.MembershipDeviceID(private)
}

func ParseInvite(token string) (Invite, error) {
	return mesh.ParseInvite(token)
}

func SignInvitePossession(token string, newcomer DeviceID) (Invite, []byte, error) {
	return mesh.SignInvitePossession(token, newcomer)
}

func SignJoin(token string, newcomer ed25519.PrivateKey) (JoinRequest, error) {
	return mesh.SignJoin(token, newcomer)
}

func NewMembership(author ed25519.PrivateKey, settings MembershipSettings, now time.Time) (*Membership, error) {
	return mesh.NewMembership(author, settings, now)
}

func ReplayMembership(network RoomID, founder DeviceID, entries []MembershipEntry) (*Membership, error) {
	return mesh.ReplayMembership(network, founder, entries)
}
