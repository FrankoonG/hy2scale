package room

import (
	"errors"
	"net"
	"sync"
	"time"

	"github.com/FrankoonG/hy2scale/core/proto"
)

// Conn is a client's membership of one room, over an open room stream
// (proto.StreamRoom, directly at the gateway or through a via chain).
type Conn struct {
	c   net.Conn
	tag Tag
	wmu sync.Mutex
}

// Event is what a member receives.
type Event struct {
	Kind    byte // KindData, KindJoin or KindLeave
	From    Tag  // the sender (data), the member joining or leaving
	Payload []byte
}

// Join enters room id over the open room stream c: the membership and
// the other members already in the room. A refusal is a *RefusedError;
// on any error c is closed.
func Join(c net.Conn, id ID) (*Conn, []Tag, error) {
	c.SetDeadline(time.Now().Add(15 * time.Second))
	if err := proto.WriteJSON(c, JoinRequest{Room: id.String(), V: Version}); err != nil {
		c.Close()
		return nil, nil, err
	}
	var r JoinReply
	if err := proto.ReadJSON(c, &r); err != nil {
		c.Close()
		return nil, nil, err
	}
	if !r.OK {
		c.Close()
		return nil, nil, &RefusedError{Reason: r.Reason}
	}
	tag, err := ParseTag(r.Tag)
	if err != nil {
		c.Close()
		return nil, nil, err
	}
	members := make([]Tag, 0, len(r.Members))
	for _, s := range r.Members {
		if t, err := ParseTag(s); err == nil {
			members = append(members, t)
		}
	}
	c.SetDeadline(time.Time{})
	return &Conn{c: c, tag: tag}, members, nil
}

// Tag is this member's tag in the room.
func (c *Conn) Tag() Tag { return c.tag }

// Send sends p to the member to (Broadcast: every other member). Sending
// is safe from several goroutines.
func (c *Conn) Send(to Tag, p []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	return writeFrame(c.c, KindData, to, p)
}

// Recv returns the next event (one reader at a time).
func (c *Conn) Recv() (Event, error) {
	for {
		kind, t, p, err := readFrame(c.c)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				err = ErrClosed
			}
			return Event{}, err
		}
		if kind == KindPing {
			continue
		}
		return Event{Kind: kind, From: t, Payload: p}, nil
	}
}

// SetReadDeadline bounds the next Recv.
func (c *Conn) SetReadDeadline(t time.Time) error { return c.c.SetReadDeadline(t) }

// Close leaves the room: a leave frame first (a node behind relay hops
// does not see the stream close), then the stream ends.
func (c *Conn) Close() error {
	c.wmu.Lock()
	c.c.SetWriteDeadline(time.Now().Add(time.Second))
	writeFrame(c.c, KindLeave, 0, nil)
	c.wmu.Unlock()
	return c.c.Close()
}
