package mesh

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"sync"
	"time"

	coreroom "github.com/FrankoonG/hy2scale/core/room"
)

// JoinCoreRoom joins id over an open core room connection. It takes
// ownership of wire; the caller owns the returned member stream.
func JoinCoreRoom(ctx context.Context, id RoomID, wire net.Conn) (MemberStream, error) {
	finished := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { wire.Close(); close(finished) })
	counted := &frameWire{Conn: wire}
	conn, _, err := coreroom.Join(counted, coreroom.ID(id))
	if !stop() {
		<-finished
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, err
	}
	return &coreRoomStream{wire: counted, conn: conn, progress: time.Now()}, nil
}

// A room stream's write that misses its time is not the end of the stream:
// under this device's own load the line to the room fills now and then, and
// a member's traffic, probes and presence would all go with it. A frame not
// begun is dropped (as a full queue drops a packet); one begun is finished
// within coreRoomFinish. The stream is given up only when a frame cannot be
// finished, or nothing went out for coreRoomStuck.
const (
	coreRoomFinish = time.Second
	coreRoomStuck  = 3 * time.Second
)

// frameWire notes how much of the last write went out (stream.mu held for
// every write after the join).
type frameWire struct {
	net.Conn
	last    []byte
	written int
}

func (wire *frameWire) Write(b []byte) (int, error) {
	n, err := wire.Conn.Write(b)
	wire.last, wire.written = b, n
	return n, err
}

func timedOut(err error) bool {
	var timeout interface{ Timeout() bool }
	return errors.Is(err, os.ErrDeadlineExceeded) || errors.As(err, &timeout) && timeout.Timeout()
}

func RoomTag(tag coreroom.Tag) (mapped Tag) {
	binary.BigEndian.PutUint64(mapped[8:], uint64(tag))
	return mapped
}

func CoreTag(tag Tag) (coreroom.Tag, bool) {
	return coreroom.Tag(binary.BigEndian.Uint64(tag[8:])), [8]byte(tag[:8]) == [8]byte{}
}

type coreRoomStream struct {
	wire     *frameWire
	conn     *coreroom.Conn
	mu       sync.Mutex
	closed   bool
	progress time.Time // the last frame that went out
}

// inNodeRoom reports whether stream is in a node's room, where every member
// masks its frames (room_mask.go), however it got there: over a gateway
// session (CoreRoom) or, for the node itself, straight into its own hub.
func inNodeRoom(stream MemberStream) bool {
	_, ok := stream.(*coreRoomStream)
	return ok
}

func (stream *coreRoomStream) Tag() Tag { return RoomTag(stream.conn.Tag()) }

func (stream *coreRoomStream) Send(ctx context.Context, to Tag, body []byte) error {
	tag, ok := CoreTag(to)
	if !ok {
		return ErrRoomRecipientNotFound
	}
	if len(body) > coreroom.MaxPayload {
		return ErrRoomFrameTooLarge
	}
	stream.mu.Lock()
	defer stream.mu.Unlock()
	if stream.closed {
		return ErrRoomClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	deadline := time.Now().Add(time.Second)
	if limit, ok := ctx.Deadline(); ok && limit.Before(deadline) {
		deadline = limit
	}
	stream.wire.SetWriteDeadline(deadline)
	stream.wire.last, stream.wire.written = nil, 0
	err := stream.conn.Send(tag, body)
	if wire := stream.wire; err != nil && timedOut(err) {
		switch {
		case wire.written > 0 && wire.written < len(wire.last):
			// begun: finished, or the stream is given up
			wire.SetWriteDeadline(time.Now().Add(coreRoomFinish))
			_, err = wire.Conn.Write(wire.last[wire.written:])
		case wire.written > 0:
			err = nil // it went out
		case time.Since(stream.progress) < coreRoomStuck:
			return ErrRoomBackpressure // not begun: dropped, the stream kept
		}
	}
	if err != nil {
		stream.closed = true
		stream.wire.Close()
		return err
	}
	stream.progress = time.Now()
	return nil
}

func (stream *coreRoomStream) Receive(ctx context.Context) (Frame, error) {
	stream.conn.SetReadDeadline(time.Now().Add(60 * time.Second))
	finished := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { stream.conn.SetReadDeadline(time.Now()); close(finished) })
	defer func() {
		if !stop() {
			<-finished
		}
	}()
	for {
		event, err := stream.conn.Recv()
		if err != nil {
			return Frame{}, err
		}
		switch event.Kind {
		case coreroom.KindData:
			return Frame{Sender: RoomTag(event.From), Body: event.Payload}, nil
		case coreroom.KindLeave:
			return Frame{Sender: RoomTag(event.From), Left: true}, nil
		}
	}
}

func (stream *coreRoomStream) Close() error {
	stream.mu.Lock()
	defer stream.mu.Unlock()
	if stream.closed {
		return nil
	}
	stream.closed = true
	return stream.conn.Close()
}
