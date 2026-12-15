// Package room is the meeting place of access clients that hold the same
// secret ("客户端网"): a node keeps rooms by id, gives every member stream a
// random tag and forwards frames between the members of one room, to one
// tag or to all of them, marked with the sender's tag. Members are told when
// another joins or leaves. The node never reads a frame, and rooms are the
// node's own: nothing is synchronised between nodes.
//
// Wire (one stream, proto.StreamRoom):
//
//	client → node   JoinRequest (proto.WriteJSON: uint16 length + JSON)
//	node → client   JoinReply (the same encoding)
//	then frames both ways: kind (1 byte), tag (8 bytes), length (uint16,
//	big endian), payload.
//
// A client sends KindData frames whose tag is the recipient (0 = every other
// member), and KindLeave (tag 0) before it closes. The node sends KindData
// with the sender's tag, KindJoin and KindLeave with the member's tag and no
// payload, and KindPing (tag 0) to a member that heard nothing for a while.
//
// Relay hops do not pass a one-sided close on, so a member reached through
// a via chain leaves by KindLeave; the pings make a chain whose client died
// fail at its first hop, which tears the chain down to the node.
package room

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
)

// Version of the room protocol.
const Version = 1

// IDLen is the length of a room id.
const IDLen = 32

// ID names a room (derived by the clients from their secret).
type ID [IDLen]byte

// String: the id in hex.
func (id ID) String() string { return hex.EncodeToString(id[:]) }

// ParseID reads a room id in hex.
func ParseID(s string) (ID, error) {
	var id ID
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != IDLen {
		return id, fmt.Errorf("room id: want %d bytes of hex", IDLen)
	}
	copy(id[:], b)
	return id, nil
}

// Tag names a member stream within its room; 0 is no member (in a frame
// from a client: every other member).
type Tag uint64

// Broadcast is the recipient tag of a frame for every other member.
const Broadcast Tag = 0

// String: the tag in hex (16 digits).
func (t Tag) String() string {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(t))
	return hex.EncodeToString(b[:])
}

// ParseTag reads a tag in hex.
func ParseTag(s string) (Tag, error) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 8 {
		return 0, fmt.Errorf("room tag: want 8 bytes of hex")
	}
	return Tag(binary.BigEndian.Uint64(b)), nil
}

func newTag() Tag {
	for {
		var b [8]byte
		rand.Read(b[:])
		if t := Tag(binary.BigEndian.Uint64(b[:])); t != 0 {
			return t
		}
	}
}

// Frame kinds.
const (
	KindData  byte = 0
	KindJoin  byte = 1
	KindLeave byte = 2
	KindPing  byte = 3 // node → client only; Conn.Recv never returns it
)

// MaxPayload is the largest frame payload.
const MaxPayload = 65535

const headerLen = 11

// JoinRequest opens a room.
type JoinRequest struct {
	Room string `json:"room"` // ID in hex
	V    int    `json:"v"`
	// Owner: set by the gateway that forwards a node-access user's room
	// stream through the mesh ("user:<name>@<gateway>", whatever the user
	// wrote replaced); a hub takes it only from a stream it knows comes from
	// that gateway.
	Owner string `json:"owner,omitempty"`
}

// JoinReply answers it.
type JoinReply struct {
	OK     bool   `json:"ok"`
	Reason string `json:"reason,omitempty"`
	V      int    `json:"v"`
	// Tag: this member's tag; Members: the other members already in the room.
	Tag     string   `json:"tag,omitempty"`
	Members []string `json:"members,omitempty"`
	// MaxPayload: the largest payload this node forwards.
	MaxPayload int `json:"max_payload,omitempty"`
}

// Reasons a node refuses a room stream.
const (
	// the gateway's user may not use the client channel
	ReasonChannelOff = "channel_off"
	// the node does not serve rooms to streams that reach it through the
	// mesh (DERP off)
	ReasonDERPOff = "derp_off"
	// the room has as many members as the node allows
	ReasonFull = "full"
	// the node has as many rooms as it allows
	ReasonLimit = "limit"
	// the request is malformed or of a version the node does not speak
	ReasonBadRequest = "bad_request"
)

// RefusedError is a room the node refused, with its reason.
type RefusedError struct{ Reason string }

func (e *RefusedError) Error() string { return "room refused: " + e.Reason }

// ErrClosed: the stream ended.
var ErrClosed = errors.New("room closed")

// writeFrame writes one frame (p at most MaxPayload).
func writeFrame(w io.Writer, kind byte, t Tag, p []byte) error {
	if len(p) > MaxPayload {
		return fmt.Errorf("room frame: payload %d > %d", len(p), MaxPayload)
	}
	buf := make([]byte, headerLen+len(p))
	buf[0] = kind
	binary.BigEndian.PutUint64(buf[1:9], uint64(t))
	binary.BigEndian.PutUint16(buf[9:11], uint16(len(p)))
	copy(buf[headerLen:], p)
	_, err := w.Write(buf)
	return err
}

// readFrame reads one frame.
func readFrame(r io.Reader) (kind byte, t Tag, p []byte, err error) {
	var h [headerLen]byte
	if _, err = io.ReadFull(r, h[:]); err != nil {
		return
	}
	kind = h[0]
	t = Tag(binary.BigEndian.Uint64(h[1:9]))
	p = make([]byte, binary.BigEndian.Uint16(h[9:11]))
	_, err = io.ReadFull(r, p)
	return
}
