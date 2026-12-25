package mesh

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

const (
	publicFrameSize = 3072
	publicHeader    = 16 + 16 + 8 + 2
	publicBodyLimit = publicFrameSize - 28 - publicHeader
	publicFreshness = time.Minute
	publicPeriod    = time.Hour
)

func publicPeriodAt(now time.Time) int64 { return now.Unix() / int64(publicPeriod/time.Second) }

func publicLaneMaterial(scope RendezvousScope, period int64, label string) [32]byte {
	mac := hmac.New(sha256.New, scope.Secret[:])
	mac.Write([]byte(label))
	mac.Write(scope.Room[:])
	mac.Write(binary.BigEndian.AppendUint64(nil, scope.Epoch))
	mac.Write(binary.BigEndian.AppendUint64(nil, uint64(period)))
	return [32]byte(mac.Sum(nil))
}

type publicLobby struct {
	session LaneSession
	tag     Tag
	aead    cipher.AEAD
	topic   LaneTopic
	period  int64
	member  bool
	limit   *rate.Limiter
	mu      sync.Mutex
	seen    map[[12]byte]time.Time
}

// OpenPublicLobby adapts one live lane to the authenticated membership lobby.
// It accepts only session control frames, not the room data plane.
func OpenPublicLobby(ctx context.Context, lane Lane, scope RendezvousScope, now time.Time) (MemberStream, error) {
	return openPublicRoom(ctx, lane, scope, now, false)
}

func openPublicRoom(ctx context.Context, lane Lane, scope RendezvousScope, now time.Time, member bool) (MemberStream, error) {
	period := publicPeriodAt(now)
	name := publicLaneMaterial(scope, period, "topic")
	kind := publicLaneMaterial(scope, period, "kind")
	topic := LaneTopic{Name: hex.EncodeToString(name[:]), Kind: 20000 + int(binary.BigEndian.Uint16(kind[:2]))%10000}
	key := publicLaneMaterial(scope, period, "frame")
	block, err := aes.NewCipher(key[:])
	clear(key[:])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	session, err := lane.Open(ctx, topic)
	if err != nil {
		return nil, err
	}
	room := &publicLobby{session: session, aead: aead, topic: topic, period: period, member: member, seen: make(map[[12]byte]time.Time), limit: rate.NewLimiter(32, 64)}
	rand.Read(room.tag[:])
	return room, nil
}

func (room *publicLobby) Tag() Tag        { return room.tag }
func (room *publicLobby) Close() error    { return room.session.Close() }
func (room *publicLobby) frameLimit() int { return publicBodyLimit }

func isLobbyFrame(body []byte) bool {
	return SessionFrameType(body) != 0 || (len(body) == sessionHeader+sessionMACSize && body[0] == SessionVersion && body[1] == lobbyBeacon)
}

func (room *publicLobby) accepts(body []byte) bool {
	if room.member {
		return len(body) > 1 && (body[0] == 0 || body[0] == punchFrame || body[0] == memberHelpFrame)
	}
	return isLobbyFrame(body)
}

func (room *publicLobby) Send(ctx context.Context, to Tag, body []byte) error {
	if len(body) > publicBodyLimit {
		return ErrRoomFrameTooLarge
	}
	if !room.accepts(body) {
		return ErrRoomClosed
	}
	now := time.Now()
	if publicPeriodAt(now) != room.period {
		return ErrRoomClosed
	}
	plain := make([]byte, publicFrameSize-room.aead.Overhead())
	defer clear(plain)
	copy(plain[:16], room.tag[:])
	copy(plain[16:32], to[:])
	binary.BigEndian.PutUint64(plain[32:40], uint64(now.Unix()))
	binary.BigEndian.PutUint16(plain[40:42], uint16(len(body)))
	copy(plain[publicHeader:], body)
	return room.session.Send(ctx, room.aead.Seal(nil, nil, plain, []byte(room.topic.Name)))
}

func (room *publicLobby) Receive(ctx context.Context) (Frame, error) {
	for {
		wire, err := room.session.Recv(ctx)
		if err != nil {
			return Frame{}, err
		}
		now := time.Now()
		if publicPeriodAt(now) != room.period {
			return Frame{}, ErrRoomClosed
		}
		if len(wire) != publicFrameSize || !room.limit.Allow() {
			continue
		}
		nonce := [12]byte(wire[:12])
		room.mu.Lock()
		deadline, known := room.seen[nonce]
		if known && !now.After(deadline) {
			room.mu.Unlock()
			continue
		}
		room.mu.Unlock()
		plain, err := room.aead.Open(nil, nil, wire, []byte(room.topic.Name))
		if err != nil {
			continue
		}
		sender, dest := Tag(plain[:16]), Tag(plain[16:32])
		stamp := time.Unix(int64(binary.BigEndian.Uint64(plain[32:40])), 0)
		length := int(binary.BigEndian.Uint16(plain[40:42]))
		if sender == (Tag{}) || sender == room.tag || (dest != (Tag{}) && dest != room.tag) ||
			publicPeriodAt(stamp) != room.period || stamp.After(now.Add(publicFreshness)) || now.After(stamp.Add(publicFreshness)) ||
			length > publicBodyLimit || !room.accepts(plain[publicHeader:publicHeader+length]) {
			clear(plain)
			continue
		}
		room.mu.Lock()
		if len(room.seen) >= 4096 {
			for key, expires := range room.seen {
				if now.After(expires) {
					delete(room.seen, key)
				}
			}
		}
		deadline, known = room.seen[nonce]
		if (known && !now.After(deadline)) || len(room.seen) >= 4096 {
			room.mu.Unlock()
			clear(plain)
			continue
		}
		room.seen[nonce] = stamp.Add(publicFreshness)
		room.mu.Unlock()
		body := append([]byte(nil), plain[publicHeader:publicHeader+length]...)
		clear(plain)
		return Frame{Sender: sender, Body: body}, nil
	}
}
