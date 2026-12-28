package mesh

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"sync"
	"time"
)

const (
	relayPacket = 1
	// roomOnlyPacket: a room QUIC packet of a path written through this room's
	// node (g1/d/@x): the member answers it through the room as well, never
	// over a direct path. Sent to members announcing capRoomOnly.
	roomOnlyPacket = 7

	capRoomOnly = "pin" // announced: answers roomOnlyPacket
)

type relayAddr Tag

func (addr relayAddr) Network() string { return "overlay" }
func (addr relayAddr) String() string  { return hex.EncodeToString(addr[:]) }

// roomOnlyAddr is a member reached through the room itself, whatever direct
// path there is. plain: the member (an older version) does not know
// roomOnlyPacket; its answers may come over a direct path.
type roomOnlyAddr struct {
	tag   Tag
	plain bool
}

func (addr roomOnlyAddr) Network() string { return "overlay" }
func (addr roomOnlyAddr) String() string  { return "room/" + hex.EncodeToString(addr.tag[:]) }

// addrTag: the member tag of an address of this conn.
func addrTag(addr net.Addr) (tag Tag, ok bool) {
	switch addr := addr.(type) {
	case relayAddr:
		tag = Tag(addr)
	case roomOnlyAddr:
		tag = addr.tag
	}
	return tag, tag != (Tag{})
}

type relayDatagram struct {
	sender net.Addr
	body   []byte
}

type relayPacketConn struct {
	plane       *relay
	stream      MemberStream
	controlOnly bool
	aead        cipher.AEAD
	ctx         context.Context
	cancel      context.CancelFunc
	inbox       chan relayDatagram
	helpInbox   chan Frame
	mu          sync.Mutex
	read, write time.Time
	changed     chan struct{}
}

func newRelayPacketConn(ctx context.Context, stream MemberStream, key [32]byte) *relayPacketConn {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		panic(err)
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		panic(err)
	}
	ctx, cancel := context.WithCancel(ctx)
	return &relayPacketConn{stream: stream, aead: aead, ctx: ctx, cancel: cancel, inbox: make(chan relayDatagram, 1024), helpInbox: make(chan Frame, 16), changed: make(chan struct{})}
}

func (conn *relayPacketConn) offerMemberHelp(frame Frame) {
	select {
	case conn.helpInbox <- frame:
	default:
	}
}

// relayAAD binds a room QUIC packet to its two ends and to its kind: the mask
// of the kind byte (room_mask.go) hides it from the node's operator but does
// not keep the operator from flipping it. A relayPacket goes without its kind,
// as older members seal it.
func relayAAD(kind byte, sender, recipient Tag) []byte {
	aad := append(append([]byte(domain+"relay/"), sender[:]...), recipient[:]...)
	if kind != relayPacket {
		aad = append(aad, kind)
	}
	return aad
}

// receive takes a relayPacket or a roomOnlyPacket: the kind tells which way
// the answers go.
func (conn *relayPacketConn) receive(frame Frame) {
	if frame.Sender == (Tag{}) || len(frame.Body) < 2 || len(frame.Body) > 1500 {
		return
	}
	body, err := conn.aead.Open(nil, nil, frame.Body[1:], relayAAD(frame.Body[0], frame.Sender, conn.stream.Tag()))
	if err != nil {
		return
	}
	var sender net.Addr = relayAddr(frame.Sender)
	if frame.Body[0] == roomOnlyPacket {
		sender = roomOnlyAddr{tag: frame.Sender}
	}
	conn.enqueue(sender, body)
}

func (conn *relayPacketConn) enqueue(sender net.Addr, body []byte) {
	select {
	case conn.inbox <- relayDatagram{sender: sender, body: body}:
	default:
	}
}

func (conn *relayPacketConn) ReadFrom(buffer []byte) (int, net.Addr, error) {
	for {
		conn.mu.Lock()
		deadline, changed := conn.read, conn.changed
		conn.mu.Unlock()
		ctx, cancel := relayDeadline(conn.ctx, deadline)
		select {
		case packet := <-conn.inbox:
			cancel()
			return copy(buffer, packet.body), packet.sender, nil
		case <-changed:
			cancel()
		case <-ctx.Done():
			cancel()
			if conn.ctx.Err() != nil {
				return 0, nil, net.ErrClosed
			}
			return 0, nil, os.ErrDeadlineExceeded
		}
	}
}

func (conn *relayPacketConn) WriteTo(buffer []byte, addr net.Addr) (int, error) {
	recipient, ok := addrTag(addr)
	if !ok {
		return 0, net.InvalidAddrError("invalid overlay relay address")
	}
	conn.mu.Lock()
	deadline := conn.write
	conn.mu.Unlock()
	ctx, cancel := relayDeadline(conn.ctx, deadline)
	defer cancel()
	if conn.ctx.Err() != nil {
		return 0, net.ErrClosed
	}
	if ctx.Err() != nil {
		return 0, os.ErrDeadlineExceeded
	}
	kind := byte(relayPacket)
	roomOnly, pinned := addr.(roomOnlyAddr)
	if pinned && !roomOnly.plain {
		kind = roomOnlyPacket
	}
	if plane := conn.plane; plane != nil && !pinned {
		plane.current.mu.Lock()
		link := plane.current.link
		plane.current.mu.Unlock()
		if path, remote, healthy := link.roomHealthy(plane, recipient); path != nil && (healthy || conn.controlOnly) &&
			path.writeData(remote, directRoom, buffer, !conn.controlOnly) {
			return len(buffer), nil
		} else if path != nil {
			path.keepChecking()
		}
	}
	if conn.controlOnly {
		return len(buffer), nil
	}
	body := conn.aead.Seal([]byte{kind}, nil, buffer, relayAAD(kind, conn.stream.Tag(), recipient))
	sendCtx, stop := context.WithTimeout(ctx, 150*time.Millisecond)
	defer stop()
	err := conn.stream.Send(sendCtx, recipient, body)
	if err == nil || errors.Is(err, ErrRoomBackpressure) || errors.Is(err, ErrRoomRecipientNotFound) || errors.Is(err, context.DeadlineExceeded) {
		return len(buffer), nil
	}
	return 0, err
}

// sendLink relays one member-link packet to recipient through this room.
func (conn *relayPacketConn) sendLink(ctx context.Context, recipient Tag, data []byte) error {
	if conn.controlOnly {
		return ErrRoomClosed
	}
	body := conn.aead.Seal([]byte{linkFrame}, nil, data, linkAAD(conn.stream.Tag(), recipient))
	sendCtx, stop := context.WithTimeout(ctx, 150*time.Millisecond)
	defer stop()
	return conn.stream.Send(sendCtx, recipient, body)
}

func relayDeadline(ctx context.Context, deadline time.Time) (context.Context, context.CancelFunc) {
	if deadline.IsZero() {
		return ctx, func() {}
	}
	return context.WithDeadline(ctx, deadline)
}

func (conn *relayPacketConn) Close() error {
	conn.cancel()
	return nil
}
func (conn *relayPacketConn) LocalAddr() net.Addr { return relayAddr(conn.stream.Tag()) }
func (conn *relayPacketConn) SetDeadline(deadline time.Time) error {
	return conn.deadlines(deadline, true, true)
}
func (conn *relayPacketConn) SetReadDeadline(deadline time.Time) error {
	return conn.deadlines(deadline, true, false)
}
func (conn *relayPacketConn) SetWriteDeadline(deadline time.Time) error {
	return conn.deadlines(deadline, false, true)
}

func (conn *relayPacketConn) deadlines(deadline time.Time, read, write bool) error {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	if read {
		conn.read = deadline
		close(conn.changed)
		conn.changed = make(chan struct{})
	}
	if write {
		conn.write = deadline
	}
	return nil
}
