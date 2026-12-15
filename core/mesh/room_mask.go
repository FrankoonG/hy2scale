package mesh

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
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
var memberBuckets = []int{384, 1536}

// roomPadded: the padding for a frame of n bytes of kind (with its 2-byte
// trailer).
func roomPadded(kind byte, n int) int {
	total := n + 2
	buckets := roomBuckets
	if kind == 0 {
		buckets = memberBuckets
	}
	for _, bucket := range buckets {
		if total <= bucket {
			return bucket - total
		}
	}
	return (total+roomBucketStep-1)/roomBucketStep*roomBucketStep - total
}

type maskedRoomStream struct {
	MemberStream
	mask cipher.Block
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
	pad := 0
	if body[0] != linkFrame && !(body[0] == relayPacket && len(body) >= roomPadBelow) {
		// a room QUIC packet at full size keeps its one length; presences
		// and the other control frames take a bucket's length
		pad = roomPadded(body[0], len(body))
	}
	out := make([]byte, len(body), len(body)+pad+2)
	copy(out, body)
	ks := stream.keystream(out)
	out[0] ^= ks[0]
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
		frame.Body = body
		return frame, nil
	}
}

// A node room's lobby (membership rendezvous) is masked too: its records
// start with a version and a kind byte. A lobby frame becomes [salt 8]
// [record, its first bytes masked][padding][padding length, masked], under
// a key from the rendezvous secret (only its participants hold it).
const (
	lobbyMaskSalt  = 8
	lobbyMaskCover = 14
	lobbyPadMax    = 63
)

type maskedLobbyStream struct {
	MemberStream
	mask cipher.Block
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
	pad := randomBetween(0, lobbyPadMax)
	out := make([]byte, lobbyMaskSalt+len(body)+pad+1)
	rand.Read(out[:lobbyMaskSalt])
	copy(out[lobbyMaskSalt:], body)
	rand.Read(out[lobbyMaskSalt+len(body) : len(out)-1])
	ks := stream.keystream(out[:lobbyMaskSalt])
	for index := range min(len(body), lobbyMaskCover) {
		out[lobbyMaskSalt+index] ^= ks[index]
	}
	out[len(out)-1] = byte(pad) ^ ks[15]
	return stream.MemberStream.Send(ctx, to, out)
}

func (stream *maskedLobbyStream) Receive(ctx context.Context) (Frame, error) {
	for {
		frame, err := stream.MemberStream.Receive(ctx)
		if err != nil || frame.Left {
			return frame, err
		}
		body := frame.Body
		if len(body) < lobbyMaskSalt+1 {
			continue
		}
		ks := stream.keystream(body[:lobbyMaskSalt])
		pad := int(body[len(body)-1] ^ ks[15])
		if pad > lobbyPadMax || lobbyMaskSalt+pad+1 > len(body) {
			continue
		}
		body = body[lobbyMaskSalt : len(body)-1-pad]
		for index := range min(len(body), lobbyMaskCover) {
			body[index] ^= ks[index]
		}
		frame.Body = body
		return frame, nil
	}
}
