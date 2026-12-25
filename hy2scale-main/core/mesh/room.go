package mesh

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sync"
)

// RoomID identifies a relay room.
type RoomID [32]byte

func (id RoomID) String() string { return hex.EncodeToString(id[:]) }

// Tag identifies a live member stream. The zero tag addresses a broadcast.
type Tag [16]byte

// Frame is a message attributed to the stream that sent it.
type Frame struct {
	Sender Tag
	Body   []byte
	Left   bool
}

// Room joins a relay room by ID. The caller owns the returned stream and must close it.
type Room interface {
	Join(ctx context.Context, id RoomID) (MemberStream, error)
}

// MemberStream exchanges frames with members of the same room. Its methods
// may be called concurrently. Send to the zero tag broadcasts to other
// members, not the sender. The caller owns the body returned by Receive
// and may reuse the input to Send once it returns.
type MemberStream interface {
	Tag() Tag
	Send(ctx context.Context, to Tag, body []byte) error
	Receive(ctx context.Context) (Frame, error)
	Close() error
}

var (
	ErrRoomClosed            = errors.New("overlay room or member stream closed")
	ErrRoomCapacity          = errors.New("overlay room membership limit reached")
	ErrRoomRecipientNotFound = errors.New("overlay room recipient not found")
	ErrRoomFrameTooLarge     = errors.New("overlay room frame too large")
	ErrRoomBackpressure      = errors.New("overlay room recipient inbox full")
)

const (
	MemoryRoomMaxMembers        = 128
	MemoryRoomMaxMembersPerRoom = 32
	MemoryRoomQueueDepth        = 16
	MemoryRoomMaxFrameSize      = 16 * 1024
)

// MemoryRoom is an in-process Room for tests. It starts no goroutines and
// retains at most 32 MiB of queued payloads, plus bounded bookkeeping. A
// full inbox rejects a Send with ErrRoomBackpressure without enqueuing to
// anyone. Successful sends enqueue in FIFO order; an empty broadcast is a
// successful no-op. The zero value is ready to use and must not be copied
// after first use.
type MemoryRoom struct {
	mu      sync.Mutex
	closed  bool
	rooms   map[RoomID]map[Tag]*memoryMember
	members map[Tag]*memoryMember
}

type memoryMember struct {
	relay *MemoryRoom
	id    RoomID
	tag   Tag

	closed  bool
	inbox   [MemoryRoomQueueDepth]Frame
	head    int
	count   int
	waiting chan struct{}
}

var (
	_ Room         = (*MemoryRoom)(nil)
	_ MemberStream = (*memoryMember)(nil)
)

func NewMemoryRoom() *MemoryRoom { return &MemoryRoom{} }

// Join uses ctx for admission only. Once joined, Close controls membership.
func (relay *MemoryRoom) Join(ctx context.Context, id RoomID) (MemberStream, error) {
	relay.mu.Lock()
	defer relay.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if relay.closed {
		return nil, ErrRoomClosed
	}
	group := relay.rooms[id]
	if len(relay.members) >= MemoryRoomMaxMembers || len(group) >= MemoryRoomMaxMembersPerRoom {
		return nil, ErrRoomCapacity
	}
	var tag Tag
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if _, err := rand.Read(tag[:]); err != nil {
			return nil, err
		}
		if tag != (Tag{}) && relay.members[tag] == nil {
			break
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if relay.rooms == nil {
		relay.rooms = make(map[RoomID]map[Tag]*memoryMember)
		relay.members = make(map[Tag]*memoryMember)
	}
	if group == nil {
		group = make(map[Tag]*memoryMember)
		relay.rooms[id] = group
	}
	member := &memoryMember{relay: relay, id: id, tag: tag}
	group[tag] = member
	relay.members[tag] = member
	return member, nil
}

// Close shuts down all streams, drops pending frames, and wakes receivers.
// Future joins fail with ErrRoomClosed. Close is idempotent.
func (relay *MemoryRoom) Close() error {
	relay.mu.Lock()
	defer relay.mu.Unlock()
	relay.closed = true
	for _, member := range relay.members {
		member.closeLocked()
	}
	relay.rooms, relay.members = nil, nil
	return nil
}

func (member *memoryMember) Tag() Tag { return member.tag }

func (member *memoryMember) Send(ctx context.Context, to Tag, body []byte) error {
	member.relay.mu.Lock()
	defer member.relay.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if member.closed {
		return ErrRoomClosed
	}
	if len(body) > MemoryRoomMaxFrameSize {
		return ErrRoomFrameTooLarge
	}
	group := member.relay.rooms[member.id]
	if to != (Tag{}) {
		recipient := group[to]
		if recipient == nil {
			return ErrRoomRecipientNotFound
		}
		if recipient.count == MemoryRoomQueueDepth {
			return ErrRoomBackpressure
		}
		recipient.enqueueLocked(member.tag, body)
		return nil
	}
	for _, recipient := range group {
		if recipient != member && recipient.count == MemoryRoomQueueDepth {
			return ErrRoomBackpressure
		}
	}
	for _, recipient := range group {
		if recipient != member {
			recipient.enqueueLocked(member.tag, body)
		}
	}
	return nil
}

func (member *memoryMember) enqueueLocked(sender Tag, body []byte) {
	tail := (member.head + member.count) % MemoryRoomQueueDepth
	member.inbox[tail] = Frame{Sender: sender, Body: bytes.Clone(body)}
	member.count++
	member.wakeLocked()
}

func (member *memoryMember) Receive(ctx context.Context) (Frame, error) {
	for {
		member.relay.mu.Lock()
		if err := ctx.Err(); err != nil {
			member.relay.mu.Unlock()
			return Frame{}, err
		}
		if member.closed {
			member.relay.mu.Unlock()
			return Frame{}, ErrRoomClosed
		}
		if member.count > 0 {
			frame := member.inbox[member.head]
			member.inbox[member.head] = Frame{}
			member.head = (member.head + 1) % MemoryRoomQueueDepth
			member.count--
			member.relay.mu.Unlock()
			return frame, nil
		}
		if member.waiting == nil {
			member.waiting = make(chan struct{})
		}
		waiting := member.waiting
		member.relay.mu.Unlock()
		select {
		case <-ctx.Done():
			return Frame{}, ctx.Err()
		case <-waiting:
		}
	}
}

// Close leaves the room, discards unread local frames, and wakes receivers.
func (member *memoryMember) Close() error {
	relay := member.relay
	relay.mu.Lock()
	defer relay.mu.Unlock()
	if !member.closed {
		member.closeLocked()
		group := relay.rooms[member.id]
		delete(group, member.tag)
		delete(relay.members, member.tag)
		if len(group) == 0 {
			delete(relay.rooms, member.id)
		}
	}
	return nil
}

func (member *memoryMember) closeLocked() {
	member.closed = true
	clear(member.inbox[:])
	member.count = 0
	member.wakeLocked()
}

func (member *memoryMember) wakeLocked() {
	if member.waiting != nil {
		close(member.waiting)
		member.waiting = nil
	}
}
