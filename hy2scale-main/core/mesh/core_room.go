package mesh

import (
	"context"
	"encoding/binary"
	"net"
	"sync"
	"time"

	coreroom "github.com/FrankoonG/hy2scale/core/room"
)

// JoinCoreRoom joins id over an open core room connection. It takes
// ownership of wire; the caller owns the returned member stream.
func JoinCoreRoom(ctx context.Context, id RoomID, wire net.Conn) (MemberStream, error) {
	finished := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { wire.Close(); close(finished) })
	conn, _, err := coreroom.Join(wire, coreroom.ID(id))
	if !stop() {
		<-finished
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, err
	}
	return &coreRoomStream{wire: wire, conn: conn}, nil
}

func RoomTag(tag coreroom.Tag) (mapped Tag) {
	binary.BigEndian.PutUint64(mapped[8:], uint64(tag))
	return mapped
}

func CoreTag(tag Tag) (coreroom.Tag, bool) {
	return coreroom.Tag(binary.BigEndian.Uint64(tag[8:])), [8]byte(tag[:8]) == [8]byte{}
}

type coreRoomStream struct {
	wire   net.Conn
	conn   *coreroom.Conn
	mu     sync.Mutex
	closed bool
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
	if err := stream.conn.Send(tag, body); err != nil {
		stream.closed = true
		stream.wire.Close()
		return err
	}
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
