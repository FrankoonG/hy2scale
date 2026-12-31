package overlay

import "github.com/FrankoonG/hy2scale/core/mesh"

type (
	Tag          = mesh.Tag
	Frame        = mesh.Frame
	Room         = mesh.Room
	MemberStream = mesh.MemberStream
	MemoryRoom   = mesh.MemoryRoom
)

var (
	ErrRoomClosed            = mesh.ErrRoomClosed
	ErrRoomCapacity          = mesh.ErrRoomCapacity
	ErrRoomRecipientNotFound = mesh.ErrRoomRecipientNotFound
	ErrRoomFrameTooLarge     = mesh.ErrRoomFrameTooLarge
	ErrRoomBackpressure      = mesh.ErrRoomBackpressure
)

const (
	MemoryRoomMaxMembers        = mesh.MemoryRoomMaxMembers
	MemoryRoomMaxMembersPerRoom = mesh.MemoryRoomMaxMembersPerRoom
	MemoryRoomQueueDepth        = mesh.MemoryRoomQueueDepth
	MemoryRoomMaxFrameSize      = mesh.MemoryRoomMaxFrameSize
)

func NewMemoryRoom() *MemoryRoom { return mesh.NewMemoryRoom() }
