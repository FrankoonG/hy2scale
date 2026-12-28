package mesh

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"sync"
	"time"
)

// A node room's operator (a gateway, a DERP node) is not a member: it must
// not tell one kind of frame from another. Every frame the members send in a
// node room is sealed with a random nonce after its one-byte kind; the kind
// is masked with a key derived from the network's frame key, sampled at the
// nonce. Every frame but a member-link one and a full room QUIC packet is
// padded up to one of a few fixed lengths (roomBuckets; past the last, to a
// multiple of roomBucketStep), the padding's length masked in its last two
// bytes: added random bytes would leave a device's variable fields (its
// addresses, rooms) readable in its frames' smallest length. Members
// operating the room see the kinds (they hold the key); member-link
// envelopes are masked again per pair (lineMasked).
const (
	roomMaskSample = 16
	roomPadBelow   = 1000 // room QUIC frames this long or longer are not padded
	roomBucketStep = 512
)

var roomBuckets = []int{384, 768, 1280}

// memberBuckets: presences, gossiped records and announcements: one small
// length (a presence naming its device only), one for everything larger (a
// full record, whatever its name and addresses: no class of devices with
// large records)
var memberBuckets = []int{384, roomFrameMax}

// roomPadded: the padding for a frame of n bytes of kind (with its 2-byte
// trailer).
func roomPadded(kind byte, n int) int {
	total := n + 2
	buckets := roomBuckets
	if kind == 0 || kind == roomFragment {
		buckets = memberBuckets
	}
	for _, bucket := range buckets {
		if total <= bucket {
			return bucket - total
		}
	}
	return (total+roomBucketStep-1)/roomBucketStep*roomBucketStep - total
}

// roomFramePads: whether a frame is padded to a bucket's length (all but a
// member-link envelope and a room QUIC packet at full size).
func roomFramePads(body []byte) bool {
	switch body[0] {
	case linkFrame:
		return false
	case relayPacket, roomOnlyPacket:
		return len(body) < roomPadBelow
	}
	return true
}

type maskedRoomStream struct {
	MemberStream
	mask   cipher.Block
	pieces fragmentJoiner
}

func newMaskedRoomStream(stream MemberStream, id Identity) MemberStream {
	key, err := hkdf.Key(sha256.New, id.frame[:], nil, domain+"room-frame-mask", 16)
	if err != nil {
		return stream
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return stream
	}
	return &maskedRoomStream{MemberStream: stream, mask: block}
}

func (stream *maskedRoomStream) keystream(frame []byte) [16]byte {
	var out [16]byte
	stream.mask.Encrypt(out[:], frame[1:1+roomMaskSample])
	return out
}

func (stream *maskedRoomStream) Send(ctx context.Context, to Tag, body []byte) error {
	if len(body) <= roomMaskSample {
		return stream.MemberStream.Send(ctx, to, body)
	}
	padded := roomFramePads(body)
	if !padded || len(body)+2 <= roomFrameMax {
		return stream.sendOne(ctx, to, body)
	}
	// larger than the largest length: pieces of that length (a device whose
	// record is long, or a lobby-sized frame, looks like any other)
	id := make([]byte, 4)
	rand.Read(id)
	rest := body[1:]
	count := (len(rest) + roomFragmentPiece - 1) / roomFragmentPiece
	if count > roomFragmentMax {
		return ErrRoomFrameTooLarge
	}
	for index := range count {
		piece := rest[index*roomFragmentPiece : min(len(rest), (index+1)*roomFragmentPiece)]
		fragment := make([]byte, roomFragmentHead, roomFragmentHead+len(piece))
		fragment[0] = roomFragment
		rand.Read(fragment[1 : 1+roomMaskSample])
		copy(fragment[1+roomMaskSample:], id)
		fragment[1+roomMaskSample+4] = byte(index)
		fragment[1+roomMaskSample+5] = byte(count)
		fragment[1+roomMaskSample+6] = body[0]
		if err := stream.sendOne(ctx, to, append(fragment, piece...)); err != nil {
			return err
		}
	}
	return nil
}

// sendOne masks and pads one frame (a fragment's header masked too).
func (stream *maskedRoomStream) sendOne(ctx context.Context, to Tag, body []byte) error {
	pad := 0
	if roomFramePads(body) {
		// a room QUIC packet at full size keeps its one length; presences
		// and the other control frames take a bucket's length
		pad = roomPadded(body[0], len(body))
	}
	out := make([]byte, len(body), len(body)+pad+2)
	copy(out, body)
	ks := stream.keystream(out)
	out[0] ^= ks[0]
	if body[0] == roomFragment {
		for index := range 7 {
			out[1+roomMaskSample+index] ^= ks[3+index]
		}
	}
	if body[0] != linkFrame {
		tail := make([]byte, pad+2)
		rand.Read(tail[:pad])
		tail[pad], tail[pad+1] = byte(pad>>8)^ks[1], byte(pad)^ks[2]
		out = append(out, tail...)
	}
	return stream.MemberStream.Send(ctx, to, out)
}

func (stream *maskedRoomStream) Receive(ctx context.Context) (Frame, error) {
	for {
		frame, err := stream.MemberStream.Receive(ctx)
		if err != nil || frame.Left {
			if err == nil {
				stream.pieces.forget(frame.Sender)
			}
			return frame, err
		}
		body := frame.Body
		if len(body) <= roomMaskSample {
			continue // every frame is longer: a stranger's
		}
		ks := stream.keystream(body)
		body[0] ^= ks[0]
		if body[0] != linkFrame {
			if len(body) < roomMaskSample+1+2 {
				continue
			}
			pad := int(body[len(body)-2]^ks[1])<<8 | int(body[len(body)-1]^ks[2])
			if len(body) < roomMaskSample+1+pad+2 {
				continue
			}
			body = body[:len(body)-2-pad]
		}
		if body[0] == roomFragment {
			if len(body) < roomFragmentHead {
				continue
			}
			for index := range 7 {
				body[1+roomMaskSample+index] ^= ks[3+index]
			}
			whole := stream.reassemble(frame.Sender, body, time.Now())
			if whole == nil {
				continue
			}
			body = whole
		}
		frame.Body = body
		return frame, nil
	}
}

// Fragments: [roomFragment][sample 16][id 4][index][count][kind][piece of
// the frame after its kind], each padded to roomFrameMax.
const (
	roomFragment      = 0xf0
	roomFrameMax      = 1536
	roomFragmentHead  = 1 + roomMaskSample + 7
	roomFragmentPiece = roomFrameMax - 2 - roomFragmentHead
	roomFragmentMax   = 8 // pieces of one frame
)

// Pieces being joined, over every sender of one stream: a sender's are
// dropped when it leaves or after fragmentAge, at most fragmentKept frames
// per sender and fragmentHeld bytes in all (past it, the frame waiting
// longest is dropped).
const (
	fragmentKept = 2
	fragmentHeld = 64 << 10
	fragmentAge  = 10 * time.Second
)

type roomPieces struct {
	parts [][]byte
	got   int
	size  int
	kind  byte
	at    time.Time
}

type fragmentJoiner struct {
	mu      sync.Mutex
	senders map[Tag]map[[4]byte]*roomPieces
	held    int
}

// forget drops what sender left half joined.
func (joiner *fragmentJoiner) forget(sender Tag) {
	joiner.mu.Lock()
	defer joiner.mu.Unlock()
	for id := range joiner.senders[sender] {
		joiner.dropLocked(sender, id)
	}
}

func (joiner *fragmentJoiner) dropLocked(sender Tag, id [4]byte) {
	frames := joiner.senders[sender]
	if joining := frames[id]; joining != nil {
		joiner.held -= joining.size
		delete(frames, id)
	}
	if len(frames) == 0 {
		delete(joiner.senders, sender)
	}
}

// join takes piece index of count of frame id from sender; the pieces in
// order once all are there.
func (joiner *fragmentJoiner) join(sender Tag, id [4]byte, index, count, most int, kind byte, piece []byte, now time.Time) [][]byte {
	if count < 2 || count > most || index >= count {
		return nil
	}
	joiner.mu.Lock()
	defer joiner.mu.Unlock()
	for from, frames := range joiner.senders {
		for key, old := range frames {
			if now.Sub(old.at) > fragmentAge {
				joiner.dropLocked(from, key)
			}
		}
	}
	joining := joiner.senders[sender][id]
	if joining == nil {
		if len(joiner.senders[sender]) >= fragmentKept {
			return nil
		}
		joining = &roomPieces{parts: make([][]byte, count), kind: kind, at: now}
	} else if len(joining.parts) != count || joining.kind != kind || joining.parts[index] != nil {
		return nil
	}
	for joiner.held+len(piece) > fragmentHeld {
		// the frame waiting longest goes: a whole frame's pieces come back to
		// back, so an honest one waits milliseconds; pieces left to fill the
		// budget (one member may hold many sessions, each under the cap per
		// sender) are the oldest
		var from Tag
		var key [4]byte
		var at time.Time
		for tag, frames := range joiner.senders {
			for id, joining := range frames {
				if at.IsZero() || joining.at.Before(at) {
					from, key, at = tag, id, joining.at
				}
			}
		}
		if at.IsZero() {
			return nil
		}
		joiner.dropLocked(from, key)
		if from == sender && key == id {
			return nil
		}
	}
	if joiner.senders == nil {
		joiner.senders = make(map[Tag]map[[4]byte]*roomPieces)
	}
	if joiner.senders[sender] == nil {
		joiner.senders[sender] = make(map[[4]byte]*roomPieces)
	}
	joiner.senders[sender][id] = joining
	joining.parts[index] = append([]byte(nil), piece...)
	joining.size += len(piece)
	joiner.held += len(piece)
	joining.got++
	if joining.got < count {
		return nil
	}
	joiner.dropLocked(sender, id)
	return joining.parts
}

// held: the bytes held in all (tests).
func (joiner *fragmentJoiner) heldBytes() int {
	joiner.mu.Lock()
	defer joiner.mu.Unlock()
	return joiner.held
}

// reassemble takes one fragment from sender; the whole frame once complete.
func (stream *maskedRoomStream) reassemble(sender Tag, fragment []byte, now time.Time) []byte {
	head := fragment[1+roomMaskSample:]
	parts := stream.pieces.join(sender, [4]byte(head[:4]), int(head[4]), int(head[5]), roomFragmentMax, head[6], fragment[roomFragmentHead:], now)
	if parts == nil {
		return nil
	}
	whole := []byte{head[6]}
	for _, part := range parts {
		whole = append(whole, part...)
	}
	return whole
}

// A node room's lobby (membership rendezvous) is masked too: its records
// start with a version and a kind byte. A lobby frame becomes [salt 8]
// [record, its first bytes masked][padding][padding length 2, masked], under
// a key from the rendezvous secret (only its participants hold it), padded
// to 384 or 1536 bytes; a longer record is sent in pieces of 1536 bytes,
// each [lobbyFragment][id 4][index][count][piece] in place of the record (a
// record's version byte is never lobbyFragment): every device's handshake
// records take the same lengths as everything else.
const (
	lobbyMaskSalt      = 8
	lobbyMaskCover     = 14
	lobbyFragment      = 0xf0
	lobbyFragmentHead  = 7
	lobbyFragmentPiece = roomFrameMax - lobbyMaskSalt - 2 - lobbyFragmentHead
	lobbyFragmentMax   = (MemoryRoomMaxFrameSize + lobbyFragmentPiece - 1) / lobbyFragmentPiece
)

// lobbyPadded: the padding for a lobby frame of n bytes (at most
// roomFrameMax) with its salt and trailer.
func lobbyPadded(n int) int {
	for _, bucket := range memberBuckets {
		if n <= bucket {
			return bucket - n
		}
	}
	return 0
}

type maskedLobbyStream struct {
	MemberStream
	mask   cipher.Block
	pieces fragmentJoiner
}

func newMaskedLobbyStream(stream MemberStream, scope RendezvousScope) MemberStream {
	key, err := hkdf.Key(sha256.New, scope.Secret[:], scope.Room[:], domain+"lobby-frame-mask", 16)
	if err != nil {
		return stream
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return stream
	}
	return &maskedLobbyStream{MemberStream: stream, mask: block}
}

func (stream *maskedLobbyStream) keystream(salt []byte) [16]byte {
	var in, out [16]byte
	copy(in[:], salt)
	stream.mask.Encrypt(out[:], in[:])
	return out
}

func (stream *maskedLobbyStream) Send(ctx context.Context, to Tag, body []byte) error {
	if len(body) == 0 || lobbyMaskSalt+len(body)+2 <= roomFrameMax {
		return stream.sendOne(ctx, to, body)
	}
	count := (len(body) + lobbyFragmentPiece - 1) / lobbyFragmentPiece
	if count > lobbyFragmentMax {
		return ErrRoomFrameTooLarge
	}
	id := make([]byte, 4)
	rand.Read(id)
	for index := range count {
		piece := body[index*lobbyFragmentPiece : min(len(body), (index+1)*lobbyFragmentPiece)]
		fragment := append([]byte{lobbyFragment}, id...)
		fragment = append(fragment, byte(index), byte(count))
		if err := stream.sendOne(ctx, to, append(fragment, piece...)); err != nil {
			return err
		}
	}
	return nil
}

func (stream *maskedLobbyStream) sendOne(ctx context.Context, to Tag, body []byte) error {
	pad := lobbyPadded(lobbyMaskSalt + len(body) + 2)
	out := make([]byte, lobbyMaskSalt+len(body)+pad+2)
	rand.Read(out[:lobbyMaskSalt])
	copy(out[lobbyMaskSalt:], body)
	rand.Read(out[lobbyMaskSalt+len(body) : len(out)-2])
	ks := stream.keystream(out[:lobbyMaskSalt])
	for index := range min(len(body), lobbyMaskCover) {
		out[lobbyMaskSalt+index] ^= ks[index]
	}
	out[len(out)-2], out[len(out)-1] = byte(pad>>8)^ks[14], byte(pad)^ks[15]
	return stream.MemberStream.Send(ctx, to, out)
}

func (stream *maskedLobbyStream) Receive(ctx context.Context) (Frame, error) {
	for {
		frame, err := stream.MemberStream.Receive(ctx)
		if err != nil || frame.Left {
			if err == nil {
				stream.pieces.forget(frame.Sender)
			}
			return frame, err
		}
		body := frame.Body
		if len(body) < lobbyMaskSalt+1 {
			continue
		}
		ks := stream.keystream(body[:lobbyMaskSalt])
		if len(body) < lobbyMaskSalt+2 {
			continue
		}
		pad := int(body[len(body)-2]^ks[14])<<8 | int(body[len(body)-1]^ks[15])
		if lobbyMaskSalt+pad+2 > len(body) {
			continue
		}
		body = body[lobbyMaskSalt : len(body)-2-pad]
		for index := range min(len(body), lobbyMaskCover) {
			body[index] ^= ks[index]
		}
		if len(body) > 0 && body[0] == lobbyFragment {
			if len(body) <= lobbyFragmentHead || frame.Sender == (Tag{}) {
				continue
			}
			parts := stream.pieces.join(frame.Sender, [4]byte(body[1:5]), int(body[5]), int(body[6]), lobbyFragmentMax, 0, body[lobbyFragmentHead:], time.Now())
			if parts == nil {
				continue
			}
			body = nil
			for _, part := range parts {
				body = append(body, part...)
			}
		}
		frame.Body = body
		return frame, nil
	}
}
