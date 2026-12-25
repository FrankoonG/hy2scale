package mesh

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"
)

const (
	SessionVersion      byte = 1
	SessionB1           byte = 1
	SessionB2           byte = 2
	SessionB4           byte = 4
	SessionB5           byte = 5
	SessionMailboxHello byte = 6

	sessionDomain        = "hy2scale/mesh/session/v1/"
	sessionHeader        = 2 + 8 + sha256.Size
	sessionMACSize       = 16
	sessionXSize         = 32
	sessionProofSize     = ed25519.PublicKeySize + ed25519.SignatureSize
	sessionGCMTagSize    = 16
	sessionB1Size        = sessionHeader + sessionXSize + mlkem.EncapsulationKeySize768 + sha256.Size + sessionMACSize
	sessionB2Size        = sessionHeader + sessionXSize + mlkem.EncapsulationKeySize768 + mlkem.CiphertextSize768 + sessionProofSize + sessionGCMTagSize + sessionMACSize
	sessionB4Size        = sessionHeader + mlkem.CiphertextSize768 + sessionProofSize + sha256.Size + sessionGCMTagSize + sessionMACSize
	sessionMailboxPrefix = sessionHeader + sessionXSize + mlkem.CiphertextSize768
	sessionMailboxSize   = sessionMailboxPrefix + sessionB1Size + sessionGCMTagSize + sessionMACSize

	sessionWindow      = 2 * time.Minute
	sessionFuture      = 30 * time.Second
	sessionHelloBudget = 4096
	sessionBurst       = 32
	sessionPerSecond   = 16
	sessionRecordLimit = 1 << 14
	sessionRecordHead  = sessionHeader + 8

	SessionMaxPlaintext   = 2 * 1024 * 1024
	SessionRecordOverhead = sessionRecordHead + 12 + sessionGCMTagSize
)

var (
	ErrSessionFrame     = errors.New("invalid mesh session frame")
	ErrSessionReplay    = errors.New("mesh session replay or stale sequence")
	ErrSessionRateLimit = errors.New("mesh session handshake rate limit")
	ErrSessionExpired   = errors.New("mesh session state expired or consumed")
)

// SessionConfig binds an endpoint to one room/topic, key epoch and local route.
// PSK must be an independent high-entropy room secret, not a public identifier.
// Now is optional; when supplied it must be safe to call concurrently.
// MailboxWindow optionally extends B1 freshness and initiator pending lifetime
// (up to 24 hours). Other flights always use the short freshness window.
type SessionConfig struct {
	Room          RoomID
	Epoch         uint64
	PSK           [32]byte
	Local         Tag
	Identity      ed25519.PrivateKey
	Now           func() time.Time
	MailboxWindow time.Duration
}

// SessionEndpoint owns the replay cache and inbound crypto budget. Reuse one
// endpoint per local route and scope; recreating it discards its replay history.
type SessionEndpoint struct{ state *sessionEndpointState }

type sessionEndpointState struct {
	local     Tag
	identity  ed25519.PrivateKey
	clock     func() time.Time
	helloAge  time.Duration
	scope     [32]byte
	macKey    [32]byte
	hybridPSK [32]byte

	mu        sync.Mutex
	refill    time.Time
	tokens    float64
	highWater int64
	nextSweep int64
	hellos    map[sessionHello]int64
}

type sessionHello struct {
	from    Tag
	id      [32]byte
	mailbox bool
}

func NewSessionEndpoint(config SessionConfig) (*SessionEndpoint, error) {
	if config.Local == (Tag{}) || config.PSK == ([32]byte{}) || len(config.Identity) != ed25519.PrivateKeySize ||
		config.MailboxWindow < 0 || config.MailboxWindow > 24*time.Hour {
		return nil, ErrSessionFrame
	}
	identity := ed25519.NewKeyFromSeed(config.Identity[:ed25519.SeedSize])
	if !identity.Equal(config.Identity) {
		return nil, ErrSessionFrame
	}
	clock := config.Now
	if clock == nil {
		clock = time.Now
	}
	scope := sessionHash("scope", config.Room[:], binary.BigEndian.AppendUint64(nil, config.Epoch))
	root, err := hkdf.Extract(sha256.New, config.PSK[:], scope[:])
	if err != nil {
		return nil, err
	}
	return &SessionEndpoint{&sessionEndpointState{
		local: config.Local, identity: identity, clock: clock, helloAge: max(sessionWindow, config.MailboxWindow),
		scope: scope, macKey: sessionExpand(root, "room MAC"), hybridPSK: sessionExpand(root, "room hybrid"),
		tokens: sessionBurst, hellos: make(map[sessionHello]int64),
	}}, nil
}

// SessionFrameType classifies a v1 wire frame by version, type and length only.
func SessionFrameType(body []byte) byte {
	if len(body) < 2 || body[0] != SessionVersion {
		return 0
	}
	switch body[1] {
	case SessionB1:
		if len(body) == sessionB1Size {
			return SessionB1
		}
	case SessionB2:
		if len(body) == sessionB2Size {
			return SessionB2
		}
	case SessionB4:
		if len(body) == sessionB4Size {
			return SessionB4
		}
	case SessionB5:
		if len(body) >= SessionRecordOverhead && len(body) <= SessionRecordOverhead+SessionMaxPlaintext {
			return SessionB5
		}
	case SessionMailboxHello:
		if len(body) == sessionMailboxSize {
			return SessionMailboxHello
		}
	}
	return 0
}

// SessionFrameID returns an unauthenticated demultiplexing hint. B1/B2/B4
// share an ID; B5 uses the completed session's ID instead. A mailbox envelope
// has its own independent nonce, not the ID of the B1 inside it.
func SessionFrameID(body []byte) ([32]byte, bool) {
	if SessionFrameType(body) == 0 {
		return [32]byte{}, false
	}
	return [32]byte(body[10:sessionHeader]), true
}

func sessionHeaderFor(kind byte, id [32]byte, now time.Time) []byte {
	header := binary.BigEndian.AppendUint64([]byte{SessionVersion, kind}, uint64(now.Unix()))
	return append(header, id[:]...)
}

func sessionTimestamp(body []byte) int64 {
	return int64(binary.BigEndian.Uint64(body[2:10]))
}

func sessionFresh(stamp int64, now time.Time, maxAge time.Duration) bool {
	return stamp >= now.Add(-maxAge).Unix() && stamp <= now.Add(sessionFuture).Unix()
}

func sessionHash(label string, parts ...[]byte) [32]byte {
	hash := sha256.New()
	hash.Write([]byte(sessionDomain + label + "\x00"))
	var size [8]byte
	for _, part := range parts {
		binary.BigEndian.PutUint64(size[:], uint64(len(part)))
		hash.Write(size[:])
		hash.Write(part)
	}
	var sum [32]byte
	hash.Sum(sum[:0])
	return sum
}

func sessionExpand(root []byte, label string) [32]byte {
	key, err := hkdf.Expand(sha256.New, root, sessionDomain+label, 32)
	if err != nil {
		panic(err)
	}
	return [32]byte(key)
}

func sessionExtract(salt [32]byte, secrets ...[]byte) ([32]byte, error) {
	input := make([]byte, 0, len(secrets)*32)
	defer func() { clear(input) }()
	for _, secret := range secrets {
		input = append(input, secret...)
	}
	root, err := hkdf.Extract(sha256.New, input, salt[:])
	if err != nil {
		return [32]byte{}, err
	}
	return [32]byte(root), nil
}

func sessionAEAD(root [32]byte, label string) cipher.AEAD {
	return sessionGCM(root, label, false)
}

func sessionGCM(root [32]byte, label string, randomNonce bool) cipher.AEAD {
	key := sessionExpand(root[:], label)
	defer clear(key[:])
	block, err := aes.NewCipher(key[:])
	if err != nil {
		panic(err)
	}
	var aead cipher.AEAD
	if randomNonce {
		aead, err = cipher.NewGCMWithRandomNonce(block)
	} else {
		aead, err = cipher.NewGCM(block)
	}
	if err != nil {
		panic(err)
	}
	return aead
}

func sessionMAC(key [32]byte, from, to Tag, body []byte) [sessionMACSize]byte {
	mac := hmac.New(sha256.New, key[:])
	mac.Write(from[:])
	mac.Write(to[:])
	mac.Write(body)
	var sum [sha256.Size]byte
	return [sessionMACSize]byte(mac.Sum(sum[:0])[:sessionMACSize])
}

func (endpoint *sessionEndpointState) authenticate(kind byte, from Tag, body []byte, now time.Time, maxAge time.Duration) error {
	if from == (Tag{}) || from == endpoint.local || SessionFrameType(body) != kind || !sessionFresh(sessionTimestamp(body), now, maxAge) {
		return ErrSessionFrame
	}
	end := len(body) - sessionMACSize
	expected := sessionMAC(endpoint.macKey, from, endpoint.local, body[:end])
	if !hmac.Equal(expected[:], body[end:]) {
		return ErrSessionFrame
	}
	return nil
}

// admit charges only well-framed, time-valid, MAC-authenticated handshakes.
// Cache entries are never evicted while a hello could still be accepted.
func (endpoint *sessionEndpointState) admit(now time.Time, hello *sessionHello, stamp int64) error {
	endpoint.mu.Lock()
	defer endpoint.mu.Unlock()
	if hello != nil {
		seconds := max(now.Unix(), endpoint.highWater)
		endpoint.highWater = seconds
		expires := stamp + int64(endpoint.helloAge/time.Second)
		if expires < seconds {
			return ErrSessionFrame
		}
		if seconds >= endpoint.nextSweep {
			for key, expiry := range endpoint.hellos {
				if expiry < seconds {
					delete(endpoint.hellos, key)
				}
			}
			endpoint.nextSweep = seconds + 1
		}
		if _, exists := endpoint.hellos[*hello]; exists {
			return ErrSessionReplay
		}
		if len(endpoint.hellos) >= sessionHelloBudget {
			return ErrSessionRateLimit
		}
	}
	if endpoint.refill.IsZero() {
		endpoint.refill = now
	} else if now.After(endpoint.refill) {
		endpoint.tokens = min(sessionBurst, endpoint.tokens+now.Sub(endpoint.refill).Seconds()*sessionPerSecond)
		endpoint.refill = now
	}
	if endpoint.tokens < 1 {
		return ErrSessionRateLimit
	}
	endpoint.tokens--
	if hello != nil {
		endpoint.hellos[*hello] = stamp + int64(endpoint.helloAge/time.Second)
	}
	return nil
}

// SessionInitiator and SessionResponder each hold one pending handshake.
// Their copies share state. Drop unfinished handshakes after their deadline.
type SessionInitiator struct{ state *sessionInitiatorState }
type SessionResponder struct{ state *sessionResponderState }

// ID returns the pending handshake's B1/B2/B4 demultiplexing ID.
func (pending *SessionInitiator) ID() [32]byte { return pending.state.id }

// ID returns the pending handshake's B1/B2/B4 demultiplexing ID.
func (pending *SessionResponder) ID() [32]byte { return pending.state.id }

type sessionPending struct {
	mu       sync.Mutex
	endpoint *sessionEndpointState
	remote   Tag
	id       [32]byte
	deadline time.Time
	x        *ecdh.PrivateKey
	kem      *mlkem.DecapsulationKey768
}

type sessionInitiatorState struct {
	sessionPending
	first   [32]byte
	opening [32]byte
}

type sessionResponderState struct {
	sessionPending
	second      [32]byte
	commitment  [32]byte
	provisional [32]byte
}

func sessionEphemeral() (*ecdh.PrivateKey, *mlkem.DecapsulationKey768, error) {
	xKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	kem, err := mlkem.GenerateKey768()
	return xKey, kem, err
}

// Start emits an identity-free, room-authenticated hello to a specific route.
// The route may be a mailbox pseudonym, but it may not be the broadcast tag.
func (endpoint *SessionEndpoint) Start(remote Tag) (*SessionInitiator, []byte, error) {
	if endpoint == nil || endpoint.state == nil || remote == (Tag{}) || remote == endpoint.state.local {
		return nil, nil, ErrSessionFrame
	}
	state := endpoint.state
	now := state.clock()
	xKey, kem, err := sessionEphemeral()
	if err != nil {
		return nil, nil, err
	}
	var id, opening [32]byte
	rand.Read(id[:])
	rand.Read(opening[:])
	commitment := sessionHash("SAS commitment", opening[:], state.identity[ed25519.SeedSize:])
	body := sessionHeaderFor(SessionB1, id, now)
	body = append(body, xKey.PublicKey().Bytes()...)
	body = append(body, kem.EncapsulationKey().Bytes()...)
	body = append(body, commitment[:]...)
	mac := sessionMAC(state.macKey, state.local, remote, body)
	body = append(body, mac[:]...)
	first := sessionHash("B1 transcript", state.scope[:], state.local[:], remote[:], body)
	return &SessionInitiator{&sessionInitiatorState{
		sessionPending: sessionPending{endpoint: state, remote: remote, id: id, deadline: now.Add(state.helloAge), x: xKey, kem: kem},
		first:          first, opening: opening,
	}}, body, nil
}

// Accept filters B1 before allocating ephemeral keys or signing B2.
func (endpoint *SessionEndpoint) Accept(sender Tag, body []byte) (*SessionResponder, []byte, error) {
	if endpoint == nil || endpoint.state == nil {
		return nil, nil, ErrSessionFrame
	}
	state := endpoint.state
	now := state.clock()
	if err := state.authenticate(SessionB1, sender, body, now, state.helloAge); err != nil {
		return nil, nil, err
	}
	id := [32]byte(body[10:sessionHeader])
	if err := state.admit(now, &sessionHello{from: sender, id: id}, sessionTimestamp(body)); err != nil {
		return nil, nil, err
	}
	first := sessionHash("B1 transcript", state.scope[:], sender[:], state.local[:], body)
	xEnd := sessionHeader + sessionXSize
	kemEnd := xEnd + mlkem.EncapsulationKeySize768
	peerKEM, err := mlkem.NewEncapsulationKey768(body[xEnd:kemEnd])
	if err != nil {
		return nil, nil, ErrSessionFrame
	}
	xKey, kem, err := sessionEphemeral()
	if err != nil {
		return nil, nil, err
	}
	dh, err := sessionDH(xKey, body[sessionHeader:xEnd])
	if err != nil {
		return nil, nil, err
	}
	defer clear(dh)
	shared, ciphertext := peerKEM.Encapsulate()
	defer clear(shared)
	reply := sessionHeaderFor(SessionB2, id, now)
	reply = append(reply, xKey.PublicKey().Bytes()...)
	reply = append(reply, kem.EncapsulationKey().Bytes()...)
	reply = append(reply, ciphertext...)
	prefix := sessionHash("B2 prefix", first[:], reply)
	root, err := sessionExtract(prefix, dh, shared, state.hybridPSK[:])
	if err != nil {
		return nil, nil, err
	}
	proof := sessionProof(state.identity, "B2 identity", prefix)
	reply = sessionAEAD(root, "B2 proof AEAD").Seal(reply, make([]byte, 12), proof, prefix[:])
	mac := sessionMAC(state.macKey, state.local, sender, reply)
	reply = append(reply, mac[:]...)
	second := sessionHash("B2 transcript", first[:], reply)
	return &SessionResponder{&sessionResponderState{
		sessionPending: sessionPending{endpoint: state, remote: sender, id: id, deadline: now.Add(sessionWindow), kem: kem},
		second:         second, commitment: [32]byte(body[kemEnd : kemEnd+sha256.Size]), provisional: root,
	}}, reply, nil
}

// StartMailbox seals only the identity-free B1 for an offline route. The pair
// secret must be high-entropy and independent of the room PSK. Disclosure of
// the pair secret opens recorded mailbox envelopes, not the session traffic.
func (endpoint *SessionEndpoint) StartMailbox(remote Tag, pairSecret [32]byte) (*SessionInitiator, []byte, error) {
	if pairSecret == ([32]byte{}) {
		return nil, nil, ErrSessionFrame
	}
	defer clear(pairSecret[:])
	pending, hello, err := endpoint.Start(remote)
	if err != nil {
		return nil, nil, err
	}
	state := endpoint.state
	context, root, err := state.mailboxRoot(state.local, remote, pairSecret)
	if err != nil {
		return nil, nil, err
	}
	defer clear(root[:])
	recipientX, recipientKEM, err := sessionMailboxKeys(root)
	if err != nil {
		return nil, nil, err
	}
	ephemeral, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	dh, err := ephemeral.ECDH(recipientX.PublicKey())
	if err != nil {
		return nil, nil, err
	}
	defer clear(dh)
	shared, ciphertext := recipientKEM.EncapsulationKey().Encapsulate()
	defer clear(shared)
	var nonce [32]byte
	rand.Read(nonce[:])
	envelope := sessionHeaderFor(SessionMailboxHello, nonce, state.clock())
	envelope = append(envelope, ephemeral.PublicKey().Bytes()...)
	envelope = append(envelope, ciphertext...)
	prefix := sessionHash("mailbox prefix", context[:], envelope)
	secret, err := sessionExtract(prefix, dh, shared)
	if err != nil {
		return nil, nil, err
	}
	defer clear(secret[:])
	envelope = sessionAEAD(secret, "mailbox B1 AEAD").Seal(envelope, make([]byte, 12), hello, prefix[:])
	mac := sessionMAC(sessionExpand(root[:], "mailbox MAC"), state.local, remote, envelope)
	return pending, append(envelope, mac[:]...), nil
}

// AcceptMailbox authenticates and opens an offline envelope, then passes its
// exact B1 to Accept. The same ordered route tags must be used for all flights.
func (endpoint *SessionEndpoint) AcceptMailbox(sender Tag, pairSecret [32]byte, body []byte) (*SessionResponder, []byte, error) {
	if endpoint == nil || endpoint.state == nil || pairSecret == ([32]byte{}) {
		return nil, nil, ErrSessionFrame
	}
	defer clear(pairSecret[:])
	state := endpoint.state
	now := state.clock()
	if sender == (Tag{}) || sender == state.local || SessionFrameType(body) != SessionMailboxHello || !sessionFresh(sessionTimestamp(body), now, state.helloAge) {
		return nil, nil, ErrSessionFrame
	}
	context, root, err := state.mailboxRoot(sender, state.local, pairSecret)
	if err != nil {
		return nil, nil, err
	}
	defer clear(root[:])
	end := len(body) - sessionMACSize
	mac := sessionMAC(sessionExpand(root[:], "mailbox MAC"), sender, state.local, body[:end])
	if !hmac.Equal(mac[:], body[end:]) {
		return nil, nil, ErrSessionFrame
	}
	id := [32]byte(body[10:sessionHeader])
	if err := state.admit(now, &sessionHello{from: sender, id: id, mailbox: true}, sessionTimestamp(body)); err != nil {
		return nil, nil, err
	}
	recipientX, recipientKEM, err := sessionMailboxKeys(root)
	if err != nil {
		return nil, nil, err
	}
	xEnd := sessionHeader + sessionXSize
	dh, err := sessionDH(recipientX, body[sessionHeader:xEnd])
	if err != nil {
		return nil, nil, err
	}
	defer clear(dh)
	shared, err := recipientKEM.Decapsulate(body[xEnd:sessionMailboxPrefix])
	if err != nil {
		return nil, nil, ErrSessionFrame
	}
	defer clear(shared)
	prefix := sessionHash("mailbox prefix", context[:], body[:sessionMailboxPrefix])
	secret, err := sessionExtract(prefix, dh, shared)
	if err != nil {
		return nil, nil, err
	}
	defer clear(secret[:])
	hello, err := sessionAEAD(secret, "mailbox B1 AEAD").Open(nil, make([]byte, 12), body[sessionMailboxPrefix:end], prefix[:])
	if err != nil {
		return nil, nil, ErrSessionFrame
	}
	return endpoint.Accept(sender, hello)
}

func (endpoint *sessionEndpointState) mailboxRoot(from, to Tag, pairSecret [32]byte) ([32]byte, [32]byte, error) {
	context := sessionHash("mailbox scope", endpoint.scope[:], from[:], to[:])
	root, err := sessionExtract(context, pairSecret[:])
	clear(pairSecret[:])
	return context, root, err
}

func sessionMailboxKeys(root [32]byte) (*ecdh.PrivateKey, *mlkem.DecapsulationKey768, error) {
	xSeed := sessionExpand(root[:], "mailbox recipient X25519")
	defer clear(xSeed[:])
	recipientX, err := ecdh.X25519().NewPrivateKey(xSeed[:])
	if err != nil {
		return nil, nil, err
	}
	kemSeed, err := hkdf.Expand(sha256.New, root[:], sessionDomain+"mailbox recipient ML-KEM-768", mlkem.SeedSize)
	if err != nil {
		return nil, nil, err
	}
	defer clear(kemSeed)
	recipientKEM, err := mlkem.NewDecapsulationKey768(kemSeed)
	return recipientX, recipientKEM, err
}

func sessionDH(key *ecdh.PrivateKey, encoded []byte) ([]byte, error) {
	peer, err := ecdh.X25519().NewPublicKey(encoded)
	if err != nil {
		return nil, ErrSessionFrame
	}
	shared, err := key.ECDH(peer)
	if err != nil {
		return nil, ErrSessionFrame
	}
	return shared, nil
}

func sessionProof(identity ed25519.PrivateKey, label string, transcript [32]byte) []byte {
	public := identity[ed25519.SeedSize:]
	digest := sessionHash(label, transcript[:], public)
	return append(bytes.Clone(public), ed25519.Sign(identity, digest[:])...)
}

func sessionVerifyProof(proof []byte, label string, transcript [32]byte) (ed25519.PublicKey, bool) {
	if len(proof) != sessionProofSize {
		return nil, false
	}
	public := ed25519.PublicKey(proof[:ed25519.PublicKeySize])
	digest := sessionHash(label, transcript[:], public)
	return public, ed25519.Verify(public, digest[:], proof[ed25519.PublicKeySize:])
}

func (pending *sessionPending) check(kind byte, sender Tag, body []byte, now time.Time) error {
	if pending.kem == nil || now.After(pending.deadline) {
		return ErrSessionExpired
	}
	if sender != pending.remote {
		return ErrSessionFrame
	}
	if err := pending.endpoint.authenticate(kind, sender, body, now, sessionWindow); err != nil {
		return err
	}
	if [32]byte(body[10:sessionHeader]) != pending.id {
		return ErrSessionFrame
	}
	return pending.endpoint.admit(now, nil, 0)
}

// Finish authenticates the responder and emits B4. The caller must send B4
// before transmitting B5 and check Peer against its own trust policy. An
// authenticated B5 from the responder confirms that it received B4.
func (pending *SessionInitiator) Finish(sender Tag, body []byte) (*Session, []byte, error) {
	if pending == nil || pending.state == nil {
		return nil, nil, ErrSessionExpired
	}
	state := pending.state
	state.mu.Lock()
	defer state.mu.Unlock()
	now := state.endpoint.clock()
	if err := state.check(SessionB2, sender, body, now); err != nil {
		return nil, nil, err
	}
	xEnd := sessionHeader + sessionXSize
	kemEnd := xEnd + mlkem.EncapsulationKeySize768
	ctEnd := kemEnd + mlkem.CiphertextSize768
	dh, err := sessionDH(state.x, body[sessionHeader:xEnd])
	if err != nil {
		return nil, nil, err
	}
	defer clear(dh)
	shared, err := state.kem.Decapsulate(body[kemEnd:ctEnd])
	if err != nil {
		return nil, nil, ErrSessionFrame
	}
	defer clear(shared)
	prefix := sessionHash("B2 prefix", state.first[:], body[:ctEnd])
	root, err := sessionExtract(prefix, dh, shared, state.endpoint.hybridPSK[:])
	if err != nil {
		return nil, nil, err
	}
	defer clear(root[:])
	proof, err := sessionAEAD(root, "B2 proof AEAD").Open(nil, make([]byte, 12), body[ctEnd:len(body)-sessionMACSize], prefix[:])
	if err != nil {
		return nil, nil, ErrSessionFrame
	}
	peer, ok := sessionVerifyProof(proof, "B2 identity", prefix)
	if !ok || bytes.Equal(peer, state.endpoint.identity[ed25519.SeedSize:]) {
		return nil, nil, ErrSessionFrame
	}
	peerKEM, err := mlkem.NewEncapsulationKey768(body[xEnd:kemEnd])
	if err != nil {
		return nil, nil, ErrSessionFrame
	}
	second := sessionHash("B2 transcript", state.first[:], body)
	returnShared, ciphertext := peerKEM.Encapsulate()
	defer clear(returnShared)
	reply := append(sessionHeaderFor(SessionB4, state.id, now), ciphertext...)
	prefix = sessionHash("B4 prefix", second[:], reply)
	final, err := sessionExtract(prefix, root[:], returnShared)
	if err != nil {
		return nil, nil, err
	}
	defer clear(final[:])
	proof = append(sessionProof(state.endpoint.identity, "B4 identity", prefix), state.opening[:]...)
	reply = sessionAEAD(final, "B4 proof AEAD").Seal(reply, make([]byte, 12), proof, prefix[:])
	mac := sessionMAC(state.endpoint.macKey, state.endpoint.local, state.remote, reply)
	reply = append(reply, mac[:]...)
	session, err := sessionComplete(&state.sessionPending, true, peer, root, second, state.opening[:], final, reply)
	if err != nil {
		return nil, nil, err
	}
	state.x, state.kem = nil, nil
	clear(state.opening[:])
	return session, reply, nil
}

// Confirm consumes a valid B4 and authenticates the initiator. The caller
// must check Peer against its own trust policy before using the session.
func (pending *SessionResponder) Confirm(sender Tag, body []byte) (*Session, error) {
	if pending == nil || pending.state == nil {
		return nil, ErrSessionExpired
	}
	state := pending.state
	state.mu.Lock()
	defer state.mu.Unlock()
	if err := state.check(SessionB4, sender, body, state.endpoint.clock()); err != nil {
		return nil, err
	}
	ctEnd := sessionHeader + mlkem.CiphertextSize768
	shared, err := state.kem.Decapsulate(body[sessionHeader:ctEnd])
	if err != nil {
		return nil, ErrSessionFrame
	}
	defer clear(shared)
	prefix := sessionHash("B4 prefix", state.second[:], body[:ctEnd])
	final, err := sessionExtract(prefix, state.provisional[:], shared)
	if err != nil {
		return nil, err
	}
	defer clear(final[:])
	proof, err := sessionAEAD(final, "B4 proof AEAD").Open(nil, make([]byte, 12), body[ctEnd:len(body)-sessionMACSize], prefix[:])
	if err != nil {
		return nil, ErrSessionFrame
	}
	peer, ok := sessionVerifyProof(proof[:sessionProofSize], "B4 identity", prefix)
	opening := proof[sessionProofSize:]
	commitment := sessionHash("SAS commitment", opening, peer)
	if !ok || !hmac.Equal(commitment[:], state.commitment[:]) || bytes.Equal(peer, state.endpoint.identity[ed25519.SeedSize:]) {
		return nil, ErrSessionFrame
	}
	session, err := sessionComplete(&state.sessionPending, false, peer, state.provisional, state.second, opening, final, body)
	if err != nil {
		return nil, err
	}
	state.kem = nil
	clear(state.provisional[:])
	return session, nil
}

// Session holds authenticated peer information and independent directional
// B5 keys. Copies share sequence numbers and replay state.
type Session struct{ state *sessionRecordState }

type sessionRecordState struct {
	peer        DeviceID
	sas         string
	id          [32]byte
	local       Tag
	remote      Tag
	clock       func() time.Time
	send        cipher.AEAD
	receive     cipher.AEAD
	sendMu      sync.Mutex
	receiveMu   sync.Mutex
	next        uint64
	highest     uint64
	seen        uint64
	attempts    float64
	lastAttempt time.Time
}

// sessionComplete binds traffic keys to all three flights. The SAS excludes
// B4's freely selectable fields: only the B1-committed opening can influence
// it after B2, so the initiator cannot grind the final encapsulation for a code.
func sessionComplete(pending *sessionPending, initiator bool, peer ed25519.PublicKey, provisional, second [32]byte, opening []byte, final [32]byte, body []byte) (*Session, error) {
	transcript := sessionHash("B4 transcript", second[:], body)
	traffic, err := sessionExtract(transcript, final[:])
	if err != nil {
		return nil, err
	}
	defer clear(traffic[:])
	sas, err := sessionExtract(second, provisional[:], opening)
	if err != nil {
		return nil, err
	}
	defer clear(sas[:])
	code := sessionExpand(sas[:], "SAS display")
	send := sessionGCM(traffic, "B5 initiator to responder", true)
	receive := sessionGCM(traffic, "B5 responder to initiator", true)
	if !initiator {
		send, receive = receive, send
	}
	return &Session{&sessionRecordState{
		peer: hex.EncodeToString(peer), sas: fmt.Sprintf("%06d", binary.BigEndian.Uint64(code[:8])%1_000_000),
		id: sessionHash("B5 session ID", transcript[:]), local: pending.endpoint.local, remote: pending.remote,
		clock: pending.endpoint.clock, send: send, receive: receive,
	}}, nil
}

// Peer returns the verified key identity, not a membership authorization.
func (session *Session) Peer() DeviceID { return session.state.peer }

// SAS returns six decimal digits for out-of-band comparison.
func (session *Session) SAS() string { return session.state.sas }

// ID returns the B5 demultiplexing ID.
func (session *Session) ID() [32]byte { return session.state.id }

func sessionRecordAAD(header []byte, from, to Tag) [sessionRecordHead + 2*len(Tag{})]byte {
	var aad [sessionRecordHead + 2*len(Tag{})]byte
	copy(aad[:], header)
	copy(aad[sessionRecordHead:], from[:])
	copy(aad[sessionRecordHead+len(Tag{}):], to[:])
	return aad
}

// Seal produces a B5 record. A fresh handshake is required after key exhaustion.
func (session *Session) Seal(plaintext []byte) ([]byte, error) {
	if session == nil || session.state == nil || len(plaintext) > SessionMaxPlaintext {
		return nil, ErrSessionFrame
	}
	state := session.state
	state.sendMu.Lock()
	if state.next == sessionRecordLimit {
		state.sendMu.Unlock()
		return nil, ErrSessionExpired
	}
	sequence := state.next
	state.next++
	state.sendMu.Unlock()
	header := sessionHeaderFor(SessionB5, state.id, state.clock())
	header = binary.BigEndian.AppendUint64(header, sequence)
	aad := sessionRecordAAD(header, state.local, state.remote)
	return state.send.Seal(header, nil, plaintext, aad[:]), nil
}

// Open authenticates a B5 record and accepts reordering within a 64-record
// window. Failed authentication never consumes a sequence number.
func (session *Session) Open(sender Tag, body []byte) ([]byte, error) {
	if session == nil || session.state == nil {
		return nil, ErrSessionFrame
	}
	state := session.state
	if sender != state.remote || SessionFrameType(body) != SessionB5 || [32]byte(body[10:sessionHeader]) != state.id ||
		!sessionFresh(sessionTimestamp(body), state.clock(), sessionWindow) {
		return nil, ErrSessionFrame
	}
	sequence := binary.BigEndian.Uint64(body[sessionHeader:sessionRecordHead])
	if sequence >= sessionRecordLimit {
		return nil, ErrSessionFrame
	}
	state.receiveMu.Lock()
	defer state.receiveMu.Unlock()
	if sequence <= state.highest {
		distance := state.highest - sequence
		if distance >= 64 || state.seen&(uint64(1)<<distance) != 0 {
			return nil, ErrSessionReplay
		}
	}
	now := state.clock()
	if state.lastAttempt.IsZero() {
		state.attempts, state.lastAttempt = 128, now
	} else if now.After(state.lastAttempt) {
		state.attempts = min(128, state.attempts+now.Sub(state.lastAttempt).Seconds()*128)
		state.lastAttempt = now
	}
	if state.attempts < 1 {
		return nil, ErrSessionRateLimit
	}
	state.attempts--
	aad := sessionRecordAAD(body[:sessionRecordHead], sender, state.local)
	plain, err := state.receive.Open(nil, nil, body[sessionRecordHead:], aad[:])
	if err != nil {
		return nil, ErrSessionFrame
	}
	if sequence > state.highest {
		state.seen <<= sequence - state.highest
		state.highest = sequence
	}
	state.seen |= uint64(1) << (state.highest - sequence)
	return plain, nil
}
