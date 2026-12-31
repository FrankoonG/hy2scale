// Package overlay provides compatibility for callers of the relocated mesh engine.
package overlay

import (
	"context"
	"net"

	"github.com/FrankoonG/hy2scale/core/mesh"
	coreroom "github.com/FrankoonG/hy2scale/core/room"
)

type (
	Config            = mesh.Config
	CoreRoom          = mesh.CoreRoom
	DeviceID          = mesh.DeviceID
	DiscoveryDatagram = mesh.DiscoveryDatagram
	DiscoveryFilter   = mesh.DiscoveryFilter
	DiscoveryNetwork  = mesh.DiscoveryNetwork
	DiscoveryReceiver = mesh.DiscoveryReceiver
	ExitConfig        = mesh.ExitConfig
	Field             = mesh.Field
	Identity          = mesh.Identity
	InboundDial       = mesh.InboundDial
	Manager           = mesh.Manager
	MemberView        = mesh.MemberView
	MembershipConfig  = mesh.MembershipConfig
	NetworkConfig     = mesh.NetworkConfig
	NetworkView       = mesh.NetworkView
	PendingAdmission  = mesh.PendingAdmission
	PunchRoom         = mesh.PunchRoom
	Record            = mesh.Record
	RoomID            = mesh.RoomID
	RoomTarget        = mesh.RoomTarget
	Stamp             = mesh.Stamp
)

const (
	MaxDiscoveryPayload = mesh.MaxDiscoveryPayload
	MaxMemberPathHops   = mesh.MaxMemberPathHops
)

var (
	ErrMembershipForbidden = mesh.ErrMembershipForbidden
	ErrMembershipInvalid   = mesh.ErrMembershipInvalid
	ErrMembershipNotFound  = mesh.ErrMembershipNotFound
	ErrRangeConflict       = mesh.ErrRangeConflict
	ErrUnreachable         = mesh.ErrUnreachable
)

func NewManager(room Room, saveMembers func(string, []Record) error) *Manager {
	return mesh.NewManager(room, saveMembers)
}

func Bridge(ctx context.Context, left, right net.Conn, datagrams bool) {
	mesh.Bridge(ctx, left, right, datagrams)
}

func ChooseRoomTargets(id RoomID, targets []RoomTarget, pins []string, active map[string]string) []RoomTarget {
	return mesh.ChooseRoomTargets(id, targets, pins, active)
}

func CoreTag(tag Tag) (coreroom.Tag, bool) {
	return mesh.CoreTag(tag)
}

func Derive(input string) (Identity, error) {
	return mesh.Derive(input)
}

func IsMemberPath(path string) bool {
	return mesh.IsMemberPath(path)
}

func JoinMembershipNetwork(token string) (NetworkConfig, error) {
	return mesh.JoinMembershipNetwork(token)
}

func MergeRecord(left, right Record) Record {
	return mesh.MergeRecord(left, right)
}

func NewCode() string {
	return mesh.NewCode()
}

func NewDeviceSeed() string {
	return mesh.NewDeviceSeed()
}

func NewMembershipNetwork(deviceSeed, name, ipv4Range string) (NetworkConfig, error) {
	return mesh.NewMembershipNetwork(deviceSeed, name, ipv4Range)
}

func RoomFailure(err error) (state, reason string) {
	return mesh.RoomFailure(err)
}

func RoomTag(tag coreroom.Tag) Tag {
	return mesh.RoomTag(tag)
}

func ValidateConfig(cfg Config) error {
	return mesh.ValidateConfig(cfg)
}

func ValidateMemberPath(path string) error {
	return mesh.ValidateMemberPath(path)
}

func ValidateName(name string) bool {
	return mesh.ValidateName(name)
}

func ValidateRangeChange(before, next Config) error {
	return mesh.ValidateRangeChange(before, next)
}
