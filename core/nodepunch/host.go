package nodepunch

import (
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"slices"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/FrankoonG/hy2scale/core/mesh"
	"github.com/FrankoonG/hy2scale/core/proto"
	"github.com/FrankoonG/hy2scale/core/punch"
)

// Limits of the node's side, per user, over all relays together.
const (
	// MaxUsers wait at once: each keeps a topic on every relay in use.
	MaxUsers = 32

	helloEvery  = 5 * time.Second // sessions a user's clients may begin
	helloBurst  = 6
	helloOpen   = 8 // ... and have unfinished
	helloKeep   = 15 * time.Second
	sessionKeep = time.Minute
	answersKept = 2 * time.Minute // a request is known this long
	answersEach = 3               // times one request is answered (it may come by several relays)
	requestsMax = 64              // requests known at once

	sessionFrames = 16 // frames taken in one session: a request and its repeats

	// a room flooded with authentic frames (floodRefused of them within
	// floodWithin that are first messages over the rate, or of no handshake
	// or session known here) is left for floodAway
	floodRefused = 120
	floodWithin  = time.Minute
	floodAway    = 5 * time.Minute
)

// HostConfig is the node's side.
type HostConfig struct {
	Manager *mesh.Manager
	// Seed is random, kept by the node and shown to nobody: its key and the
	// users' secrets derive from it. A new one makes every contact void.
	Seed [32]byte
	// Answer serves a user's request (punch.Target.Answer). A reply that
	// refuses is not sent.
	Answer func(ctx context.Context, user string, msg punch.Msg) punch.Reply
	Logf   func(string, ...any)
}

// User is one the node waits for.
type User struct{ ID, Password string }

// Host waits for its users' punch requests on public relays. With no users
// it keeps no connection.
type Host struct {
	config   HostConfig
	identity ed25519.PrivateKey

	mu     sync.Mutex
	group  *mesh.SignalGroup // nil while nobody is waited for
	seats  map[User]*seat
	decoys []*mesh.SignalRoom
	closed bool
}

// NewHost makes the node's side; it waits for nobody yet (SetUsers).
func NewHost(config HostConfig) *Host {
	return &Host{config: config, identity: nodeIdentity(config.Seed), seats: make(map[User]*seat)}
}

func (host *Host) public() []byte { return host.identity[ed25519.SeedSize:] }

// Secret is the secret of user's contact.
func (host *Host) Secret(user User) [32]byte {
	return userSecret(host.config.Seed, user.ID, user.Password)
}

// Contact is user's contact, naming the certificate (SHA-256, hex) the node
// serves and the relays it would use now.
func (host *Host) Contact(user User, cert string) Contact {
	contact := ContactOf(host.config.Seed, user, cert)
	contact.Relays = host.config.Manager.SignalRelays(groupKey(host.public()))
	return contact
}

// ContactOf is user's contact at the node of seed without the relays, which
// the client then picks by itself: for a node not waiting yet.
func ContactOf(seed [32]byte, user User, cert string) Contact {
	secret := userSecret(seed, user.ID, user.Password)
	return Contact{V: proto.PunchContactVersion, Key: slices.Clone(nodeIdentity(seed)[ed25519.SeedSize:]), Secret: secret[:], Cert: cert}
}

// SetUsers sets whom the node waits for: the first MaxUsers of users, by
// importance. It returns how many are left out.
func (host *Host) SetUsers(users []User) (left int) {
	left = max(0, len(users)-MaxUsers)
	users = users[:len(users)-left]
	host.mu.Lock()
	defer host.mu.Unlock()
	if host.closed {
		return left
	}
	for user, seat := range host.seats {
		if !slices.Contains(users, user) {
			if !slices.ContainsFunc(users, func(other User) bool { return other.ID == user.ID }) {
				host.group.Keep(user.ID, "")
			}
			seat.close()
			delete(host.seats, user)
		}
	}
	if len(users) == 0 {
		host.leaveLocked()
		return left
	}
	if host.group == nil {
		host.group = host.config.Manager.OpenSignalGroup(groupKey(host.public()), nil)
		host.group.Await()
	}
	for _, user := range users {
		if host.seats[user] == nil {
			if seat := host.newSeat(user); seat != nil {
				host.seats[user] = seat
			}
		}
	}
	// the number of topics does not tell the number of users
	decoys := paddedTopics(len(users)) - len(users)
	for len(host.decoys) > decoys {
		host.decoys[len(host.decoys)-1].Close()
		host.decoys = host.decoys[:len(host.decoys)-1]
	}
	for len(host.decoys) < decoys {
		secret := derive(host.config.Seed[:], "decoy", binary.BigEndian.AppendUint32(nil, uint32(len(host.decoys))))
		host.decoys = append(host.decoys, host.group.Open(secret, mesh.Tag{}, true))
	}
	return left
}

func paddedTopics(users int) int {
	for _, size := range []int{4, 8, 16, MaxUsers} {
		if users <= size {
			return size
		}
	}
	return users
}

func (host *Host) leaveLocked() {
	for _, decoy := range host.decoys {
		decoy.Close()
	}
	host.decoys = nil
	if host.group != nil {
		host.group.Close()
		host.group = nil
	}
}

// Relays: the relays the node waits on now.
func (host *Host) Relays() []string {
	host.mu.Lock()
	defer host.mu.Unlock()
	if host.group == nil {
		return nil
	}
	return host.group.Relays()
}

// Close stops waiting.
func (host *Host) Close() {
	host.mu.Lock()
	defer host.mu.Unlock()
	host.closed = true
	for user, seat := range host.seats {
		seat.close()
		delete(host.seats, user)
	}
	host.leaveLocked()
}

func (host *Host) logf(format string, args ...any) {
	if host.config.Logf != nil {
		host.config.Logf(format, args...)
	}
}

// seat is the node waiting for one user.
type seat struct {
	host     *Host
	group    *mesh.SignalGroup
	user     User
	secret   [32]byte
	endpoint *mesh.SessionEndpoint
	ctx      context.Context
	stop     context.CancelFunc

	// of the reading goroutine
	hellos   *rate.Limiter
	refused  int
	since    time.Time // refused counts from
	away     time.Time // the room is left until then
	pending  map[[32]byte]*seatHello
	sessions map[[32]byte]*seatSession

	mu       sync.Mutex
	room     *mesh.SignalRoom
	requests map[string]*seatRequest // by the request's nonce
}

type seatHello struct {
	relay string
	begun *mesh.SessionResponder
	at    time.Time
}

type seatSession struct {
	relay   string
	session *mesh.Session
	at      time.Time
	frames  int
}

type seatRequest struct {
	at      time.Time
	done    chan struct{}
	reply   punch.Reply // once done
	answers int
}

func (host *Host) newSeat(user User) *seat {
	secret := host.Secret(user)
	local, err := endpoint(secret[:], host.public(), nodeTag(secret[:]), host.identity)
	if err != nil {
		host.logf("[punch] public services: %s: %v", user.ID, err)
		return nil
	}
	ctx, stop := context.WithCancel(context.Background())
	s := &seat{host: host, group: host.group, user: user, secret: secret, endpoint: local, ctx: ctx, stop: stop,
		hellos:  rate.NewLimiter(rate.Every(helloEvery), helloBurst),
		pending: make(map[[32]byte]*seatHello), sessions: make(map[[32]byte]*seatSession), requests: make(map[string]*seatRequest)}
	s.room = host.group.Open(secret, nodeTag(secret[:]), false)
	go s.run()
	return s
}

func (s *seat) close() { s.stop() }

func (s *seat) run() {
	room := s.room
	defer func() { room.Close() }()
	for s.ctx.Err() == nil {
		if wait := time.Until(s.away); wait > 0 {
			room.Close()
			select {
			case <-s.ctx.Done():
				return
			case <-time.After(wait):
			}
			room = s.group.Open(s.secret, nodeTag(s.secret[:]), false)
			s.mu.Lock()
			s.room = room
			s.mu.Unlock()
		}
		frame, err := room.Receive(s.ctx)
		if err != nil {
			return
		}
		s.take(frame, time.Now())
	}
}

func (s *seat) take(frame mesh.SignalFrame, now time.Time) {
	id, ok := mesh.SessionFrameID(frame.Body)
	if !ok {
		s.flooded(now)
		return
	}
	switch mesh.SessionFrameType(frame.Body) {
	case mesh.SessionB1:
		for id, hello := range s.pending {
			if now.Sub(hello.at) > helloKeep {
				delete(s.pending, id)
			}
		}
		if len(s.pending) >= helloOpen || !s.hellos.AllowN(now, 1) {
			s.flooded(now)
			return
		}
		begun, second, err := s.endpoint.Accept(frame.Sender, frame.Body)
		if err != nil {
			return
		}
		s.pending[id] = &seatHello{relay: frame.Relay, begun: begun, at: now}
		// (not waited for: a slow relay must not hold up the others; how many
		// are under way is bounded by the rate)
		go s.send(frame.Relay, frame.Sender, second)
	case mesh.SessionB4:
		hello := s.pending[id]
		if hello == nil || hello.relay != frame.Relay {
			s.flooded(now)
			return
		}
		session, err := hello.begun.Confirm(frame.Sender, frame.Body)
		if err != nil {
			s.flooded(now)
			return
		}
		delete(s.pending, id)
		for id, old := range s.sessions {
			if now.Sub(old.at) > sessionKeep {
				delete(s.sessions, id)
			}
		}
		// (the client's key says nothing about who it is: anyone with the
		// contact makes one)
		s.sessions[session.ID()] = &seatSession{relay: frame.Relay, session: session, at: now}
	case mesh.SessionB5:
		open := s.sessions[id]
		if open == nil || open.relay != frame.Relay || now.Sub(open.at) > sessionKeep || open.frames >= sessionFrames {
			s.flooded(now)
			return
		}
		open.frames++
		body, err := open.session.Open(frame.Sender, frame.Body)
		if err != nil {
			return
		}
		var asked request
		if json.Unmarshal(body, &asked) != nil {
			return
		}
		s.serve(open, frame.Sender, asked, now)
	default:
		s.flooded(now)
	}
}

// flooded counts frames that lead nowhere, and leaves the room when they
// keep coming: each took a place in the relay connection that every room
// here shares.
func (s *seat) flooded(now time.Time) {
	if now.Sub(s.since) > floodWithin {
		s.since, s.refused = now, 0
	}
	if s.refused++; s.refused >= floodRefused {
		s.refused, s.away = 0, now.Add(floodAway)
		s.host.logf("[punch] public services: too many requests with the contact of user %s: not listening for %s", s.user.ID, floodAway)
	}
}

func (s *seat) send(relay string, to mesh.Tag, body []byte) {
	s.mu.Lock()
	room := s.room
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(s.ctx, 10*time.Second)
	defer cancel()
	_ = room.Send(ctx, relay, to, body)
}

// serve answers a request once however often it comes: repeated on one
// relay or by several, also while it is being worked on.
func (s *seat) serve(open *seatSession, sender mesh.Tag, asked request, now time.Time) {
	at := time.Unix(asked.At, 0)
	if asked.Msg.Op != "punch" || asked.Msg.Nonce == "" || len(asked.Msg.Nonce) > 128 ||
		now.Sub(at) > requestAge || at.Sub(now) > requestAge {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for nonce, known := range s.requests {
		if now.Sub(known.at) > answersKept {
			delete(s.requests, nonce)
		}
	}
	known := s.requests[asked.Msg.Nonce]
	if known == nil {
		if len(s.requests) >= requestsMax {
			return
		}
		known = &seatRequest{at: now, done: make(chan struct{})}
		s.requests[asked.Msg.Nonce] = known
		// the client asks where both usually are first: it came by another
		// relay because it had to
		s.group.Keep(s.user.ID, open.relay)
		go func() {
			defer close(known.done)
			known.reply = s.host.config.Answer(s.ctx, s.user.ID, cleaned(asked.Msg))
		}()
	}
	if known.answers >= answersEach {
		return
	}
	known.answers++
	go func() {
		select {
		case <-s.ctx.Done():
			return
		case <-known.done:
		}
		if refuses(known.reply) {
			return
		}
		body, err := fit(known.reply.Cands, func(cands []punch.Cand) any {
			reply := known.reply
			reply.Cands = cands
			return answer{Reply: reply}
		})
		if err != nil {
			return
		}
		if sealed, err := open.session.Seal(body); err == nil {
			s.send(open.relay, sender, sealed)
		}
	}()
}

// cleaned is a request as a stranger may make it: what other nodes would
// have vouched for is dropped (Answer names the requester), no birthday
// method (the node cannot tell the requester's address is its own), the
// ordinary window, no token.
func cleaned(msg punch.Msg) punch.Msg {
	return punch.Msg{Op: "punch", P: msg.P, V: msg.V, Families: msg.Families, Cands: msg.Cands, Nonce: msg.Nonce,
		NAT: msg.NAT, Public: msg.Public, Ufrag: msg.Ufrag, WindowMS: 5000, CredsOnly: true}
}

// refuses: the reply is a refusal, which is not told: every message costs
// the relay connection, and the requester gives up by itself. That it speaks
// another version is told: its user can do something about it.
func refuses(reply punch.Reply) bool {
	if reply.OK || reply.Why == "version" {
		return false
	}
	switch punch.PeerReason(reply) {
	case "peer_symmetric", "peer_no_reflector", "peer_error":
		return reply.Reason == "" || reply.Reason == "bad_request" || reply.Reason == "unknown_op"
	}
	return true
}