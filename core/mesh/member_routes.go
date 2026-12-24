package mesh

import (
	"cmp"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/FrankoonG/hy2scale/core/congestion"
	"github.com/FrankoonG/hy2scale/core/pathorder"
)

// Every packet the member link carries over a line (a direct path or a node
// room) is an envelope: a QUIC packet, a probe or its answer, or a packet a
// member relays for two others. Relayed packets stay end-to-end encrypted
// by the QUIC connection between the two ends.
//
// The origin a relay names is only as good as the relay: a relay can name
// any member. So nothing trusts it except through the pair key of the two
// ends (memberPairKey): probes and their answers carry a MAC under it over
// their kind, sender, recipient, route, nonce and time, so only the probed
// member can answer and a relay can neither forge an answer nor turn a probe
// or an answer back to its sender. A member counts as heard through a relay
// only on such a MAC, on a probe of a nonce not seen before and a time near
// its own clock. A relay's budget is charged to the member it received the
// packet from, which it authenticated itself.
//
// A relay must not tell probes from data (it could carry the probes and drop
// the rest), nor an observer of any line tell this protocol by its sizes:
// the inner envelope a relay carries is masked under the pair key of its two
// ends (maskRelayed), every envelope on a room or direct line under the pair
// key of that line's two members (lineMasked), and probes, answers and
// refusals take small, acknowledgement-like sizes (member_shape.go). The data itself
// is watched end to end too: a route whose QUIC packets go unacknowledged
// while its probes pass is left (member_stall.go).
const (
	envQUIC      = 0 // [length 2][QUIC packet][padding]
	envForward   = 1 // [origin 32][n][n×32 hops, the last is the destination][t][t×32 relays so far][masked inner envelope]
	envForwarded = 2 // [origin 32][t][t×32 relays traversed][masked inner envelope]
	envProbe     = 3 // [16 nonce][8 time][8 route][padding][16 MAC] (probeTag)
	envAck       = 4 // [16 nonce][8 time][8 relays traversed (trailTag)][padding][16 MAC]: nonce and time echoed
	envRefused   = 5 // [32 destination][padding][16 MAC]: the first relay refuses to carry this device's packets to it (relay off, budget)

	probeNonce = 16
	probeTime  = 8 // the prober's clock, unix ms
	probeRoute = 8 // the route probed, as the prober names it (routeTag)
	probeMAC   = 16
	probeHead  = probeNonce + probeTime + probeRoute
	probeSize  = probeHead + probeMAC // without padding
	// a probe through relays marks its sender heard only within this of the
	// local clock, its nonce once; one outside it is answered (its sender's
	// nonce is its freshness) but changes nothing here
	probeWindow     = 10 * time.Second
	probeSeenMax    = 2048 // nonces remembered per member
	refusalInterval = time.Second

	maskSample = 16 // the inner envelope's last bytes: the mask's IV
	maskCover  = 48 // bytes masked at most (type byte and headers)
	// relayPayerPairs bounds the pairs one member's packets hold in a relay's meter.
	relayPayerPairs = 64

	maxRelayHops  = MaxMemberPathHops
	probeFast     = time.Second      // the route in use, the ones before it, the best member relays
	probeSlow     = 30 * time.Second // the other member relays
	probeLostAck  = 3                // probes unanswered: the route is down (after probeLostTime)
	probeLostTime = 3 * time.Second
	probeFresh    = 5 * time.Second // a relayed route is usable while acknowledged this recently
	// a destination in use (inUse) and written this recently, or watched:
	// its routes are probed at probeFast; otherwise every probeIdleMin-probeIdleMax and
	// a relayed route is usable on an answer probeIdleFresh old
	probeActive    = 3 * time.Second
	probeCarrying  = 15 * time.Second // the chosen route of one in use, written this recently: the fast pace
	probeIdleMin   = 5 * time.Second
	probeIdleMax   = 10 * time.Second
	probeIdleFresh = 25 * time.Second
	steerEvery     = 250 * time.Millisecond
	destIdle       = 30 * time.Second // a destination neither written nor watched this long is not steered
	bestRelays     = 3
)

// unnamedRoom stands for a room without a node id (a MemoryRoom) in route
// ids and paths: "room:~", "~/@X".
const unnamedRoom = "~"

func roomKey(id string) string {
	if id == unnamedRoom {
		return ""
	}
	return id
}

func roomRouteName(key string) string {
	if key == "" {
		return unnamedRoom
	}
	return key
}

// Route kinds and ids of the paths to a member.
const (
	RouteDirect = "direct"
	RouteRoom   = "room"
	RouteMember = "member"
	RouteCustom = "custom"
)

type linkRoute struct {
	id   string
	kind string
	room string     // room: the node room; custom: the room of the first hop ("" = any line)
	via  []DeviceID // member: [R]; custom: the relays in order
	path string     // custom: as written
}

type routeState struct {
	sent      time.Time // last probe
	ack       time.Time
	rtt       time.Duration
	missed    int
	refused   bool // a relay answered that it refuses (budget, relay off)
	firstSeen time.Time
	health    healthTrack
	stall     stallTrack    // end to end (member_stall.go)
	idleGap   time.Duration // the next idle probe's gap
	fresh     time.Duration // usable on an answer this old (0: probeFresh)
}

func (st *routeState) freshFor() time.Duration {
	if st.fresh == 0 {
		return probeFresh
	}
	return st.fresh
}

type destState struct {
	routes   map[string]*routeState
	failover pathorder.Failover
	chosen   string
	tier     []string
	rr       int
	written  time.Time
	watched  time.Time
	// the connections' QUIC counters at the last sample (member_stall.go)
	stallCounts map[*linkConn]stallCounters
	stallTags   map[*linkConn]map[uint32]congestion.TagCount
	stallChosen string
	stallSince  time.Time
}

type pendingProbe struct {
	device DeviceID
	route  string
	first  DeviceID // the first relay of a member or custom route ("" otherwise)
	sent   time.Time
	stamp  [probeTime]byte
	trail  [probeRoute]byte // trailTag of the relays the answer must name
}

// steering is the member link's per-destination route state.
type steering struct {
	mu       sync.Mutex
	heard    map[DeviceID]time.Time // last authenticated probe or answer from the member through a relay
	dests    map[DeviceID]*destState
	pending  map[[16]byte]pendingProbe
	relay    relayMeter
	keys     map[DeviceID]pairState              // memberPairKey and its mask
	seen     map[DeviceID]map[[16]byte]time.Time // relayed probes' nonces by sender (replay window)
	refusals map[[2]DeviceID]time.Time           // as a relay: last refusal sent per (origin, destination)
	forgotAt time.Time                           // last forgetLocked
	// routes by the tag their packets carry in the loss counters
	routeIDs   map[string]uint32
	routeNames []string
}

type pairState struct {
	key  [32]byte
	mask cipher.Block
}

// Pair keys: a static X25519 agreement of two members' device keys (their
// Ed25519 keys in Montgomery form), bound to the network.

var curve25519P = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))

// montgomeryPublic converts an Ed25519 public key to its X25519 form,
// u = (1+y)/(1-y) mod p.
func montgomeryPublic(public ed25519.PublicKey) ([]byte, bool) {
	if len(public) != ed25519.PublicKeySize {
		return nil, false
	}
	le := [32]byte(public)
	le[31] &= 0x7f
	slices.Reverse(le[:])
	y := new(big.Int).SetBytes(le[:])
	if y.Cmp(curve25519P) >= 0 {
		return nil, false
	}
	one := big.NewInt(1)
	denominator := new(big.Int).Sub(one, y)
	denominator.Mod(denominator, curve25519P)
	if denominator.Sign() == 0 {
		return nil, false
	}
	u := new(big.Int).Add(one, y)
	u.Mul(u, new(big.Int).ModInverse(denominator, curve25519P))
	u.Mod(u, curve25519P)
	out := make([]byte, 32)
	u.FillBytes(out)
	slices.Reverse(out)
	return out, true
}

// memberPairKey is the key only self and peer can compute in network:
// HKDF over X25519(self, peer) with both device ids, in order.
func memberPairKey(network RoomID, self ed25519.PrivateKey, peer DeviceID) ([32]byte, bool) {
	public, ok := parseDevice(peer)
	if !ok || len(self) != ed25519.PrivateKeySize {
		return [32]byte{}, false
	}
	u, ok := montgomeryPublic(public)
	if !ok {
		return [32]byte{}, false
	}
	scalar := sha512.Sum512(self.Seed())
	defer clear(scalar[:])
	private, err := ecdh.X25519().NewPrivateKey(scalar[:32])
	if err != nil {
		return [32]byte{}, false
	}
	remote, err := ecdh.X25519().NewPublicKey(u)
	if err != nil {
		return [32]byte{}, false
	}
	shared, err := private.ECDH(remote)
	if err != nil {
		return [32]byte{}, false
	}
	defer clear(shared)
	own := DeviceID(hex.EncodeToString(self.Public().(ed25519.PublicKey)))
	low, high := min(own, peer), max(own, peer)
	key, err := hkdf.Key(sha256.New, shared, network[:], domain+"member-pair/"+string(low)+"/"+string(high), 32)
	if err != nil {
		return [32]byte{}, false
	}
	return [32]byte(key), true
}

// pairState: this device's pair key with peer and its mask (cached).
func (link *memberLink) pairState(peer DeviceID) (pairState, bool) {
	link.steer.mu.Lock()
	state, ok := link.steer.keys[peer]
	link.steer.mu.Unlock()
	if ok {
		return state, true
	}
	link.current.mu.Lock()
	self, network, allowed := link.current.key, link.current.id.RoomID, link.peerAllowedLocked(peer)
	link.current.mu.Unlock()
	if !allowed {
		return pairState{}, false
	}
	key, ok := memberPairKey(network, self, peer)
	if !ok {
		return pairState{}, false
	}
	maskKey, err := hkdf.Key(sha256.New, key[:], nil, domain+"member-mask", 16)
	if err != nil {
		return pairState{}, false
	}
	block, err := aes.NewCipher(maskKey)
	if err != nil {
		return pairState{}, false
	}
	state = pairState{key: key, mask: block}
	link.steer.mu.Lock()
	if link.steer.keys == nil {
		link.steer.keys = make(map[DeviceID]pairState)
	}
	link.steer.keys[peer] = state
	link.steer.mu.Unlock()
	return state, true
}

// pairKey: this device's pair key with peer.
func (link *memberLink) pairKey(peer DeviceID) ([32]byte, bool) {
	state, ok := link.pairState(peer)
	return state.key, ok
}

// maskRelayed masks (or unmasks) inner, the envelope two members send each
// other through relays, in place: its first bytes (at most maskCover, never
// its last maskSample) are XORed with AES-CTR under the pair's mask key, its
// last maskSample bytes the IV. Those are a QUIC packet's AEAD tag or a
// probe's MAC: unique and unknown to a relay. False when inner is too short
// or peer has no key.
func (link *memberLink) maskRelayed(peer DeviceID, inner []byte) bool {
	if len(inner) <= maskSample {
		return false
	}
	state, ok := link.pairState(peer)
	if !ok {
		return false
	}
	covered := inner[:min(len(inner)-maskSample, maskCover)]
	cipher.NewCTR(state.mask, inner[len(inner)-maskSample:]).XORKeyStream(covered, covered)
	return true
}

// routeTag names a route in probes: the first bytes of its id's hash.
func routeTag(route string) [probeRoute]byte {
	sum := sha256.Sum256([]byte(route))
	return [probeRoute]byte(sum[:probeRoute])
}

// probeTag: the MAC of a probe (kind envProbe) or its answer (envAck) from
// sender to recipient; signed is the body before the MAC.
func probeTag(key [32]byte, kind byte, sender, recipient DeviceID, signed []byte) []byte {
	mac := hmac.New(sha256.New, key[:])
	mac.Write([]byte(domain + "member-probe/"))
	mac.Write([]byte{kind})
	mac.Write(encodeDevice(sender))
	mac.Write(encodeDevice(recipient))
	mac.Write(signed)
	return mac.Sum(nil)[:probeMAC]
}

// probeFrom: body is a probe or answer of kind made by peer for this device.
func (link *memberLink) probeFrom(peer DeviceID, kind byte, body []byte) bool {
	if len(body) < probeSize {
		return false
	}
	key, ok := link.pairKey(peer)
	signed := body[:len(body)-probeMAC]
	return ok && hmac.Equal(body[len(signed):], probeTag(key, kind, peer, link.current.device, signed))
}

// probeBody: a probe or answer of kind for peer with head (nonce, time,
// route) and pad random bytes (nil without a key).
func (link *memberLink) probeBody(peer DeviceID, kind byte, head []byte, pad int) []byte {
	key, ok := link.pairKey(peer)
	if !ok || len(head) != probeHead {
		return nil
	}
	pad = max(pad, 0)
	body := make([]byte, probeHead+pad, probeHead+pad+probeMAC)
	copy(body, head)
	rand.Read(body[probeHead:])
	return append(body, probeTag(key, kind, link.current.device, peer, body)...)
}

// probeEnvelope: a probe (sized like a data envelope) or answer (like an
// acknowledgement) of kind for peer with head (nil without a key).
func (link *memberLink) probeEnvelope(peer DeviceID, kind byte, head []byte) []byte {
	size := smallSize(1 + probeSize)
	body := link.probeBody(peer, kind, head, size-1-probeSize)
	if body == nil {
		return nil
	}
	return append([]byte{kind}, body...)
}

// refusalEnvelope: this device as a relay refuses to carry origin's packets
// to final: [envRefused][final 32][padding][MAC under the pair key with
// origin], sized like a data envelope (nil without a key).
func (link *memberLink) refusalEnvelope(origin, final DeviceID) []byte {
	key, ok := link.pairKey(origin)
	if !ok {
		return nil
	}
	size := smallSize(1 + 32 + probeMAC)
	body := make([]byte, size-1-probeMAC, size-1)
	copy(body, encodeDevice(final))
	rand.Read(body[32:])
	return append([]byte{envRefused}, append(body, probeTag(key, envRefused, link.current.device, origin, body)...)...)
}

// trailTag names the relays a relayed packet traversed, in order (none: a
// packet over a room or direct line).
func trailTag(trail []DeviceID) [probeRoute]byte {
	hash := sha256.New()
	hash.Write([]byte(domain + "member-trail/"))
	for _, relay := range trail {
		hash.Write(encodeDevice(relay))
	}
	return [probeRoute]byte(hash.Sum(nil)[:probeRoute])
}

// answerHead: the head of the answer to a probe with head that traversed
// trail: its nonce and time, and the trail.
func answerHead(head []byte, trail []DeviceID) []byte {
	out := slices.Clone(head[:probeHead])
	tag := trailTag(trail)
	copy(out[probeNonce+probeTime:], tag[:])
	return out
}

// freshProbe: a relayed probe from device with head counts as hearing it
// (then marked heard): its time is within probeWindow of this device's
// clock and its nonce new (then remembered). stale: the time alone failed
// (the two clocks may differ).
func (link *memberLink) freshProbe(device DeviceID, head []byte, now time.Time) (fresh, stale bool) {
	stamp := int64(binary.BigEndian.Uint64(head[probeNonce : probeNonce+probeTime]))
	if offset := now.UnixMilli() - stamp; offset > probeWindow.Milliseconds() || -offset > probeWindow.Milliseconds() {
		return false, true
	}
	nonce := [probeNonce]byte(head[:probeNonce])
	link.steer.mu.Lock()
	defer link.steer.mu.Unlock()
	if link.steer.seen == nil {
		link.steer.seen = make(map[DeviceID]map[[16]byte]time.Time)
	}
	seen := link.steer.seen[device]
	if seen == nil {
		seen = make(map[[16]byte]time.Time)
		link.steer.seen[device] = seen
	}
	if _, replayed := seen[nonce]; replayed {
		return false, false
	}
	if len(seen) >= probeSeenMax {
		forgetSeen(seen, now)
		if len(seen) >= probeSeenMax {
			return false, false
		}
	}
	seen[nonce] = now
	if link.steer.heard == nil {
		link.steer.heard = make(map[DeviceID]time.Time)
	}
	link.steer.heard[device] = now
	return true, false
}

// forgetSeen drops nonces no longer replayable: their probes' times are past
// the window by now (a nonce is kept twice the window from its arrival).
func forgetSeen(seen map[[16]byte]time.Time, now time.Time) {
	for nonce, at := range seen {
		if now.Sub(at) > 2*probeWindow {
			delete(seen, nonce)
		}
	}
}

func (s *steering) forgetLocked(now time.Time) {
	if now.Sub(s.forgotAt) < 5*time.Second {
		return
	}
	s.forgotAt = now
	for device, seen := range s.seen {
		if forgetSeen(seen, now); len(seen) == 0 {
			delete(s.seen, device)
		}
	}
	for pair, at := range s.refusals {
		if now.Sub(at) > refusalInterval {
			delete(s.refusals, pair)
		}
	}
}

func (s *steering) destLocked(device DeviceID) *destState {
	if s.dests == nil {
		s.dests = make(map[DeviceID]*destState)
		s.pending = make(map[[16]byte]pendingProbe)
	}
	dest := s.dests[device]
	if dest == nil {
		dest = &destState{routes: make(map[string]*routeState)}
		s.dests[device] = dest
	}
	return dest
}

func (dest *destState) state(id string) *routeState {
	st := dest.routes[id]
	if st == nil {
		st = &routeState{firstSeen: time.Now()}
		st.health.lateNotSound = true // rooms and relays: an operator may hold answers (member_health.go)
		dest.routes[id] = st
	}
	return st
}

func encodeDevice(device DeviceID) []byte {
	raw, err := hex.DecodeString(string(device))
	if err != nil || len(raw) != 32 {
		return nil
	}
	return raw
}

func decodeDevice(raw []byte) DeviceID { return DeviceID(hex.EncodeToString(raw)) }

// forwardEnvelope wraps inner for the relays: hops are the devices after the
// first relay (the last is the destination), trail the relays passed.
func forwardEnvelope(origin DeviceID, hops, trail []DeviceID, inner []byte) []byte {
	out := append([]byte{envForward}, encodeDevice(origin)...)
	out = append(out, byte(len(hops)))
	for _, hop := range hops {
		out = append(out, encodeDevice(hop)...)
	}
	out = append(out, byte(len(trail)))
	for _, relay := range trail {
		out = append(out, encodeDevice(relay)...)
	}
	return append(out, inner...)
}

func readDevices(data []byte) ([]DeviceID, []byte, bool) {
	if len(data) < 1 {
		return nil, nil, false
	}
	n := int(data[0])
	data = data[1:]
	if n > maxRelayHops || len(data) < 32*n {
		return nil, nil, false
	}
	devices := make([]DeviceID, n)
	for index := range devices {
		devices[index] = decodeDevice(data[32*index : 32*index+32])
	}
	return devices, data[32*n:], true
}

// linkLine is where an envelope arrived: answers to probes go back the same way.
type linkLine struct {
	path  *directPath
	plane *relay
	tag   Tag
	peer  DeviceID    // the member at the other end of the room line
	link  *memberLink // the member link (a room line, a terminated hop)
	// a terminated relay hop: the member link connection to hop
	hop DeviceID
}

func (line linkLine) send(env []byte) {
	if line.hop != "" {
		line.link.queueHop(line.hop, env)
		return
	}
	if line.path != nil {
		if remote := line.path.remoteAddr(); remote != nil {
			line.path.link.writeDirect(line.path, remote, line.path.device, env, false)
		}
	} else if line.plane != nil {
		line.link.writeRoom(line.plane, line.tag, line.peer, env)
	}
}

// writeDirect sends env to device over a direct path, masked for the line.
func (link *memberLink) writeDirect(path *directPath, remote net.Addr, device DeviceID, env []byte, canRelay bool) bool {
	masked := link.lineMasked(device, env)
	return masked != nil && path.writeData(remote, directData, masked, canRelay)
}

// writeRoom sends env to device (tag) through a room, masked for the line.
func (link *memberLink) writeRoom(plane *relay, tag Tag, device DeviceID, env []byte) bool {
	masked := link.lineMasked(device, env)
	if masked == nil {
		return false
	}
	ctx, cancel := context.WithTimeout(plane.packets.ctx, 150*time.Millisecond)
	defer cancel()
	return plane.packets.sendLink(ctx, tag, masked) == nil
}

func (path *directPath) remoteAddr() net.Addr {
	path.mu.Lock()
	defer path.mu.Unlock()
	return path.remote
}

// receiveEnvelope handles one envelope from the member from over line.
func (link *memberLink) receiveEnvelope(line linkLine, from DeviceID, env []byte) {
	if len(env) == 0 {
		return
	}
	body := env[1:]
	switch env[0] {
	case envQUIC:
		if packet := quicPacket(body); packet != nil {
			link.enqueue(from, packet)
		}
	case envProbe:
		if link.probeFrom(from, envProbe, body) {
			if answer := link.probeEnvelope(from, envAck, answerHead(body, nil)); answer != nil {
				line.send(answer)
			}
		}
	case envAck:
		link.ackProbe(from, body, false)
	case envRefused:
		// only the relay itself, holding the pair key with this device, refuses
		if len(body) >= 32+probeMAC && link.probeFrom(from, envRefused, body) {
			link.refuseProbes(from, decodeDevice(body[:32]))
		}
	case envForward:
		link.relayEnvelope(from, body)
	case envForwarded:
		if len(body) < 32 {
			return
		}
		// origin is the last relay's word: trusted only through the pair
		// key with origin (the mask, and the MAC of probes and answers)
		origin := decodeDevice(body[:32])
		trail, inner, ok := readDevices(body[32:])
		if !ok || len(trail) == 0 || trail[len(trail)-1] != from || len(inner) == 0 || !link.peerAllowed(origin) ||
			!link.maskRelayed(origin, inner) {
			return
		}
		switch inner[0] {
		case envQUIC:
			if packet := quicPacket(inner[1:]); packet != nil {
				link.enqueue(origin, packet)
			}
		case envProbe:
			probe := inner[1:]
			if !link.probeFrom(origin, envProbe, probe) {
				return
			}
			// a fresh probe marks origin heard; a replay (a nonce seen) is
			// dropped; one outside the clock window is answered only: its
			// sender's nonce tells it whether the answer is fresh
			fresh, stale := link.freshProbe(origin, probe[:probeHead], time.Now())
			if !fresh && !stale {
				return
			}
			if answer := link.probeEnvelope(origin, envAck, answerHead(probe, trail)); answer != nil {
				back := slices.Clone(trail)
				slices.Reverse(back)
				link.sendRelayed(back, origin, answer)
			}
		case envAck:
			link.ackProbe(origin, inner[1:], true)
		}
	}
}

// relayEnvelope forwards a packet from one member to another as a relay.
func (link *memberLink) relayEnvelope(from DeviceID, body []byte) {
	if len(body) < 32 {
		return
	}
	origin := decodeDevice(body[:32])
	hops, rest, ok := readDevices(body[32:])
	if !ok || len(hops) == 0 {
		return
	}
	trail, inner, ok := readDevices(rest)
	if !ok || len(inner) == 0 || len(hops)+len(trail) >= maxRelayHops {
		return
	}
	if (len(trail) == 0 && from != origin) || (len(trail) != 0 && trail[len(trail)-1] != from) {
		return
	}
	self := link.current.device
	next, final := hops[0], hops[len(hops)-1]
	if slices.Contains(trail, self) || slices.Contains(hops, self) || origin == self {
		return
	}
	link.current.mu.Lock()
	allowed := link.current.cfg.AllowRelay && link.peerAllowedLocked(origin) && link.peerAllowedLocked(next) && link.peerAllowedLocked(final)
	link.current.mu.Unlock()
	// the budget is charged to the member this device authenticated (from):
	// the origin itself on the first hop, else the previous relay
	if !allowed || !link.steer.relay.allow(from, final, len(inner), link.manager.relayBudget()) {
		// the origin's probes cannot be told from its data: it hears that
		// this device refuses its packets to final, once a second at most
		if len(trail) == 0 && link.peerAllowed(origin) && link.refusalDue(origin, final) {
			if refusal := link.refusalEnvelope(origin, final); refusal != nil {
				link.sendLine(origin, "", refusal)
			}
		}
		return
	}
	trail = append(trail, self)
	var env []byte
	if len(hops) == 1 {
		env = append([]byte{envForwarded}, encodeDevice(origin)...)
		env = append(env, byte(len(trail)))
		for _, relay := range trail {
			env = append(env, encodeDevice(relay)...)
		}
		env = append(env, inner...)
	} else {
		env = forwardEnvelope(origin, hops[1:], trail, inner)
	}
	link.sendHop(next, "", env)
}

// refusalDue: as a relay, a refusal to origin for final is due (and noted).
func (link *memberLink) refusalDue(origin, final DeviceID) bool {
	now := time.Now()
	key := [2]DeviceID{origin, final}
	link.steer.mu.Lock()
	defer link.steer.mu.Unlock()
	if now.Sub(link.steer.refusals[key]) < refusalInterval {
		return false
	}
	if link.steer.refusals == nil {
		link.steer.refusals = make(map[[2]DeviceID]time.Time)
	}
	if len(link.steer.refusals) >= 4096 {
		link.steer.forgetLocked(now)
		if len(link.steer.refusals) >= 4096 {
			return false
		}
	}
	link.steer.refusals[key] = now
	return true
}

// relayedEnvelope wraps inner (masked for destination) for relays, the
// first of which hops lists after it; nil when inner cannot be masked.
func (link *memberLink) relayedEnvelope(destination DeviceID, hops []DeviceID, inner []byte) []byte {
	env := forwardEnvelope(link.current.device, hops, nil, inner)
	if !link.maskRelayed(destination, env[len(env)-len(inner):]) {
		return nil
	}
	return env
}

// sendRelayed sends inner to destination through relays (in order).
func (link *memberLink) sendRelayed(relays []DeviceID, destination DeviceID, inner []byte) bool {
	if len(relays) == 0 {
		return false
	}
	hops := append(slices.Clone(relays[1:]), destination)
	env := link.relayedEnvelope(destination, hops, inner)
	return env != nil && link.sendHop(relays[0], "", env)
}

// sendLine sends env to the member device over one line: the given room, or
// a healthy direct path, or the node room relaying to it.
func (link *memberLink) sendLine(device DeviceID, room string, env []byte) bool {
	if room == "" {
		if path, remote, healthy := link.healthyDirect(device); path != nil && healthy && link.writeDirect(path, remote, device, env, true) {
			return true
		}
	}
	link.current.mu.Lock()
	var plane *relay
	var tag Tag
	if room != "" {
		if candidate := link.current.rooms[roomKey(room)]; candidate != nil && !candidate.public && !candidate.assisted {
			if live := candidate.presence[device]; candidate.validPeerLocked(device, live.tag) {
				plane, tag = candidate, live.tag
			}
		}
	} else {
		plane, tag = link.relayLineLocked(device)
	}
	link.current.mu.Unlock()
	if plane == nil {
		return false
	}
	return link.writeRoom(plane, tag, device, env)
}

// sendDirect sends env over the direct path to device: verified (answering
// at the fast cadence) it alone; healthy but not yet re-verified (it was idle
// or standby) both over it and over a relay line until its fast probe is
// answered, one round trip later — QUIC drops the duplicate, and a path that
// died while idle costs nothing.
func (link *memberLink) sendDirect(device DeviceID, env []byte) bool {
	path, remote, verified := link.healthyDirect(device)
	if path == nil {
		return false
	}
	if verified {
		return link.writeDirect(path, remote, device, env, true)
	}
	path.mu.Lock()
	healthy := path.healthyLocked(time.Now())
	path.mu.Unlock()
	if !healthy {
		return false
	}
	direct := link.writeDirect(path, remote, device, env, false)
	relayed := link.sendLine(device, "", env)
	return direct || relayed
}

// sendRoute sends env to device over one of its routes.
func (link *memberLink) sendRoute(device DeviceID, route linkRoute, env []byte) bool {
	switch route.kind {
	case RouteDirect:
		return link.sendDirect(device, env)
	case RouteRoom:
		return link.sendLine(device, route.room, env)
	default:
		if len(route.via) == 0 {
			return false
		}
		hops := append(slices.Clone(route.via[1:]), device)
		relayed := link.relayedEnvelope(device, hops, env)
		return relayed != nil && link.sendHop(route.via[0], route.room, relayed)
	}
}

// ackProbe takes body as device's answer to a probe of this device: only
// the probed member, holding the pair key, can make it, and only for the
// route, nonce and time of the probe. relayed: it came through relays
// (device counts as heard).
func (link *memberLink) ackProbe(device DeviceID, body []byte, relayed bool) {
	if len(body) < probeSize {
		return
	}
	nonce := [probeNonce]byte(body[:probeNonce])
	link.steer.mu.Lock()
	probe, ok := link.steer.pending[nonce]
	link.steer.mu.Unlock()
	// the answer names the relays the probe traversed: a relay skipping a
	// later one of a custom route makes its answer not count
	if !ok || probe.device != device || [probeTime]byte(body[probeNonce:probeNonce+probeTime]) != probe.stamp ||
		[probeRoute]byte(body[probeNonce+probeTime:probeHead]) != probe.trail || !link.probeFrom(device, envAck, body) {
		return
	}
	now := time.Now()
	link.steer.mu.Lock()
	defer link.steer.mu.Unlock()
	if _, ok := link.steer.pending[nonce]; !ok {
		return
	}
	delete(link.steer.pending, nonce)
	if relayed {
		if link.steer.heard == nil {
			link.steer.heard = make(map[DeviceID]time.Time)
		}
		link.steer.heard[device] = now
	}
	dest := link.steer.dests[probe.device]
	if dest == nil {
		return
	}
	st := dest.state(probe.route)
	st.ack, st.rtt, st.missed, st.refused = now, now.Sub(probe.sent), 0, false
	st.health.answered(now, st.rtt)
}

// heardRelayed: a probe or answer from device came through a relay as lately
// as an idle route is probed.
func (link *memberLink) heardRelayed(device DeviceID) bool {
	link.steer.mu.Lock()
	defer link.steer.mu.Unlock()
	return time.Since(link.steer.heard[device]) < probeIdleFresh
}

// warm probes device's routes now and waits (bounded) for one to answer,
// for a first flow to a member reachable only through member relays.
func (link *memberLink) warm(ctx context.Context, device DeviceID) bool {
	// the steering loop probes a watched member's routes every second: a
	// first round lost under load is followed by the next
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	link.steer.mu.Lock()
	link.steer.destLocked(device).watched = time.Now()
	link.steer.mu.Unlock()
	link.steerDevice(device, time.Now())
	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()
	for {
		link.current.mu.Lock()
		reachable := link.reachableLocked(device)
		link.current.mu.Unlock()
		if reachable {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-tick.C:
		}
	}
}

// watch marks device so the steering probes its routes.
func (link *memberLink) watch(device DeviceID) {
	link.steer.mu.Lock()
	defer link.steer.mu.Unlock()
	link.steer.destLocked(device).watched = time.Now()
}

// refuseProbes: the first relay (from) of routes to device refuses to carry
// this device's packets to it; the probes pending on those routes are
// refused.
func (link *memberLink) refuseProbes(from, device DeviceID) {
	link.steer.mu.Lock()
	defer link.steer.mu.Unlock()
	for nonce, probe := range link.steer.pending {
		if probe.device != device || probe.first == "" || probe.first != from {
			continue
		}
		delete(link.steer.pending, nonce)
		if dest := link.steer.dests[probe.device]; dest != nil {
			dest.state(probe.route).refused = true
		}
	}
}

// routesLocked lists the routes to device: direct, each node room this device
// is in, each member allowing relay, then the custom paths (current.mu held).
func (link *memberLink) routesLocked(device DeviceID) []linkRoute {
	current := link.current
	routes := []linkRoute{{id: RouteDirect, kind: RouteDirect}}
	var rooms []string
	for id, plane := range current.rooms {
		if !plane.public && !plane.assisted && plane.packets.ctx.Err() == nil {
			rooms = append(rooms, id)
		}
	}
	slices.Sort(rooms)
	for _, id := range rooms {
		name := roomRouteName(id)
		routes = append(routes, linkRoute{id: RouteRoom + ":" + name, kind: RouteRoom, room: name})
	}
	var relays []DeviceID
	for candidate, record := range current.records {
		if candidate != device && candidate != current.device && current.memberLocked(candidate) && record.Relay.Value == "true" {
			relays = append(relays, candidate)
		}
	}
	slices.Sort(relays)
	for _, relay := range relays {
		routes = append(routes, linkRoute{id: RouteMember + ":" + string(relay), kind: RouteMember, via: []DeviceID{relay}})
	}
	cfg := current.cfg.MemberPaths[string(device)]
	for _, path := range cfg.Custom {
		route := linkRoute{id: RouteCustom + ":" + path, kind: RouteCustom, path: path}
		if room, hops, reason := link.manager.parseCustomPath(current, device, path); reason == "" {
			route.room, route.via = room, hops
		}
		routes = append(routes, route)
	}
	return routes
}

// orderLocked is the effective order of device's routes: the configured
// order, then the rest in their default order (direct, rooms, member
// relays, custom), the preferred group moved first; disabled ones dropped.
func orderRoutes(routes []linkRoute, cfg MemberPathConfig) (order []string, all []string) {
	for _, id := range cfg.Order {
		if slices.ContainsFunc(routes, func(route linkRoute) bool { return route.id == id }) && !slices.Contains(all, id) {
			all = append(all, id)
		}
	}
	for _, route := range routes {
		if !slices.Contains(all, route.id) {
			all = append(all, route.id)
		}
	}
	all = pathorder.Order(all, preferredOf(cfg))
	for _, id := range all {
		if !slices.Contains(cfg.Disabled, id) {
			order = append(order, id)
		}
	}
	return order, all
}

func preferredOf(cfg MemberPathConfig) []string {
	if cfg.Preferred == nil {
		return []string{RouteDirect}
	}
	return cfg.Preferred
}

// routeUsable: whether a route carries packets now, and why not. steerHeld:
// the caller holds steer.mu.
func (link *memberLink) routeUsableLocked(device DeviceID, route linkRoute, st *routeState, now time.Time, steerHeld bool) (bool, string) {
	current := link.current
	if !link.peerAllowedLocked(device) {
		return false, ReasonOffline
	}
	switch route.kind {
	case RouteDirect:
		if link.directUsable(device) {
			return true, ""
		}
		return false, ReasonNoDirect
	case RouteRoom:
		plane := current.rooms[roomKey(route.room)]
		if plane == nil || !plane.validPeerLocked(device, plane.presence[device].tag) {
			return false, ReasonNotInRoom
		}
		if st != nil && st.missed >= probeLostAck && now.Sub(st.ack) >= probeLostTime {
			return false, ReasonProbing
		}
		return true, ""
	default:
		if route.kind == RouteCustom && len(route.via) == 0 {
			return false, ReasonInvalid
		}
		if route.kind == RouteMember {
			relay := route.via[0]
			if !current.memberLocked(relay) || current.records[relay].Relay.Value != "true" {
				return false, ReasonRelayOff
			}
			reachable := false
			if steerHeld {
				reachable = link.reachableSteerLocked(relay)
			} else {
				reachable = link.reachableLocked(relay)
			}
			if !reachable {
				return false, ReasonRelayOffline
			}
		}
		if st == nil || st.ack.IsZero() {
			return false, ReasonProbing
		}
		if now.Sub(st.ack) >= st.freshFor() {
			if st.refused {
				return false, ReasonRelayBudget
			}
			return false, ReasonRelayOffline
		}
		return true, ""
	}
}

// steerLoop probes the routes of the destinations in use and picks each
// one's route (quality) or route set (aggregate).
func (link *memberLink) steerLoop() {
	tick := time.NewTicker(steerEvery)
	defer tick.Stop()
	for {
		select {
		case <-link.ctx.Done():
			return
		case <-tick.C:
		}
		link.steerOnce(time.Now())
	}
}

type steerPlan struct {
	device DeviceID
	routes []linkRoute
	order  []string
	usable map[string]bool
	mode   MemberPathMode
	pref   []string
}

func (link *memberLink) steerOnce(now time.Time) {
	link.steer.mu.Lock()
	var devices []DeviceID
	for device, dest := range link.steer.dests {
		if now.Sub(dest.written) < destIdle || now.Sub(dest.watched) < destIdle {
			devices = append(devices, device)
		}
	}
	for nonce, probe := range link.steer.pending {
		if now.Sub(probe.sent) > probeFresh {
			delete(link.steer.pending, nonce)
		}
	}
	link.steer.forgetLocked(now)
	link.steer.mu.Unlock()
	for _, device := range devices {
		link.sampleStalls(device, now)
		link.steerDevice(device, now)
	}
}

func (link *memberLink) planLocked(device DeviceID, now time.Time, inUse bool) steerPlan {
	cfg := link.current.cfg.MemberPaths[string(device)]
	plan := steerPlan{device: device, routes: link.routesLocked(device), mode: cfg.Mode, pref: preferredOf(cfg), usable: map[string]bool{}}
	plan.order, _ = orderRoutes(plan.routes, cfg)
	link.steer.mu.Lock()
	dest := link.steer.destLocked(device)
	answering := map[string]bool{}
	answered := map[string]time.Time{}
	freshest := time.Time{}
	for _, route := range plan.routes {
		ok, _ := link.routeUsableLocked(device, route, dest.routes[route.id], now, true)
		answering[route.id] = ok
		plan.usable[route.id] = ok && !link.routeDegradedLocked(device, route, dest.routes[route.id], dest.routes)
		// (the direct route is judged by its own path's fast probes)
		if ok && route.kind != RouteDirect && slices.Contains(plan.order, route.id) {
			answered[route.id] = link.lastAnswerSteerLocked(device, route, dest.routes[route.id])
			if answered[route.id].After(freshest) {
				freshest = answered[route.id]
			}
		}
	}
	// in use (probed every second): a route that missed its last two
	// answers while another answered within the last one carries nothing
	// for now (a line blacked out by turns would otherwise hold the
	// connection on whichever route went quiet last)
	if inUse && now.Sub(dest.written) < probeActive && now.Sub(freshest) < probeFast+probeFast/2 {
		for id, at := range answered {
			if now.Sub(at) > 2*probeFast+probeFast/2 {
				plan.usable[id] = false
			}
		}
	}
	sound := false
	for _, route := range plan.routes {
		sound = sound || plan.usable[route.id] && slices.Contains(plan.order, route.id)
	}
	if !sound {
		// every answering route is degraded: the one that answered last
		// carries (by configured order a route blacked out by turns would be
		// taken back while it is out, and the connection would starve)
		best, bestAt := "", time.Time{}
		for _, route := range plan.routes {
			if !answering[route.id] || !slices.Contains(plan.order, route.id) {
				continue
			}
			at := link.lastAnswerSteerLocked(device, route, dest.routes[route.id])
			if best == "" || at.After(bestAt) {
				best, bestAt = route.id, at
			}
		}
		plan.usable = map[string]bool{}
		if best != "" {
			plan.usable[best] = true
		}
	}
	link.steer.mu.Unlock()
	return plan
}

// lastAnswerSteerLocked: when route last answered a probe (the direct
// route: its path's last answer; steer.mu held).
func (link *memberLink) lastAnswerSteerLocked(device DeviceID, route linkRoute, st *routeState) time.Time {
	if route.kind == RouteDirect {
		path, _, _ := link.direct(device)
		if path == nil {
			return time.Time{}
		}
		path.mu.Lock()
		defer path.mu.Unlock()
		return path.ack
	}
	if st == nil {
		return time.Time{}
	}
	return st.ack
}

func (link *memberLink) steerDevice(device DeviceID, now time.Time) {
	inUse := link.inUse(device, now)
	link.current.mu.Lock()
	plan := link.planLocked(device, now, inUse)
	link.current.mu.Unlock()
	usable := func(id string) bool { return plan.usable[id] }
	link.steer.mu.Lock()
	dest := link.steer.destLocked(device)
	dest.failover.Preferred = plan.pref
	before := dest.chosen
	dest.chosen = dest.failover.Pick(now, plan.order, usable)
	if dest.chosen != before {
		defer link.refreshCongestion(device) // (after steer.mu is released)
	}
	dest.tier = pathorder.Tier(plan.order, plan.pref, usable)
	// probes: direct paths probe themselves; rooms and the chosen, earlier
	// and best member relays often while the destination is in use (seldom
	// when idle), the other member relays seldom
	active := inUse && now.Sub(dest.written) < probeActive || now.Sub(dest.watched) < probeActive
	ci := slices.Index(plan.order, dest.chosen)
	var relayed []string
	for _, route := range plan.routes {
		if route.kind == RouteMember {
			relayed = append(relayed, route.id)
		}
	}
	slices.SortFunc(relayed, func(a, b string) int {
		ra, rb := dest.state(a).rtt, dest.state(b).rtt
		if ra == 0 {
			ra = time.Hour
		}
		if rb == 0 {
			rb = time.Hour
		}
		return cmp.Compare(ra, rb)
	})
	var due []linkRoute
	var first []bool
	for _, route := range plan.routes {
		if route.kind == RouteDirect || (route.kind == RouteCustom && len(route.via) == 0) {
			continue
		}
		index := slices.Index(plan.order, route.id)
		interval := probeFast
		if route.kind == RouteMember && route.id != dest.chosen && (ci < 0 || index > ci) &&
			!slices.Contains(dest.tier, route.id) && slices.Index(relayed, route.id) >= bestRelays {
			interval = probeSlow
		}
		if index < 0 { // disabled: still measured for the list, seldom
			interval = probeSlow
		}
		st := dest.state(route.id)
		// the route carrying the destination's traffic stays on the fast pace
		// a while after the last write: an outage silences the flow, the side
		// only answering it (an echo, a download's acknowledgements) has nothing
		// to write, and would otherwise judge its dark route on an old answer
		carrying := inUse && route.id == dest.chosen && now.Sub(dest.written) < probeCarrying
		if interval == probeFast && !active && !carrying {
			// idle: sparse, like a connection's keepalives; a route stays
			// usable on an older answer meanwhile
			if st.idleGap == 0 {
				st.idleGap = durationBetween(probeIdleMin, probeIdleMax)
			}
			interval, st.fresh = st.idleGap, probeIdleFresh
		} else if now.Sub(st.ack) < probeFresh {
			st.fresh = 0 // in use and answering at the fast pace again
		}
		if now.Sub(st.sent) >= interval {
			st.idleGap = 0
			if !st.sent.IsZero() && st.ack.Before(st.sent) {
				st.missed++
				if !st.refused {
					st.health.lost(now)
				}
			}
			first = append(first, st.sent.IsZero())
			st.sent = now
			due = append(due, route)
		}
	}
	link.steer.mu.Unlock()
	for index, route := range due {
		if !first[index] {
			// a route probed before: at a random moment of the next tick, so
			// no line shows the steering's beat
			time.AfterFunc(durationBetween(0, steerEvery), func() { link.sendProbe(device, route) })
			continue
		}
		link.sendProbe(device, route)
	}
}

// sendProbe sends one probe of route to device now.
func (link *memberLink) sendProbe(device DeviceID, route linkRoute) {
	if link.ctx.Err() != nil {
		return
	}
	now := time.Now()
	head := make([]byte, probeHead)
	rand.Read(head[:probeNonce])
	binary.BigEndian.PutUint64(head[probeNonce:], uint64(now.UnixMilli()))
	tag := routeTag(route.id)
	copy(head[probeNonce+probeTime:], tag[:])
	probe := pendingProbe{device: device, route: route.id, sent: now, stamp: [probeTime]byte(head[probeNonce:])}
	if route.kind == RouteMember || route.kind == RouteCustom {
		probe.trail = trailTag(route.via)
		if len(route.via) != 0 {
			probe.first = route.via[0]
		}
	} else {
		probe.trail = trailTag(nil)
	}
	link.steer.mu.Lock()
	if link.steer.pending == nil || len(link.steer.pending) >= 4096 {
		link.steer.mu.Unlock()
		return
	}
	link.steer.pending[[probeNonce]byte(head)] = probe
	link.steer.mu.Unlock()
	if env := link.probeEnvelope(device, envProbe, head); env != nil {
		link.sendRoute(device, route, env)
	}
}

// pickRoute is the route for the next packet to device ("" = no route
// decided: the link falls back to any line). want is a route id from an
// aggregate connection's address.
func (link *memberLink) pickRoute(device DeviceID, want string) (linkRoute, bool) {
	now := time.Now()
	link.steer.mu.Lock()
	dest := link.steer.destLocked(device)
	fresh := !dest.written.IsZero() && now.Sub(dest.written) < destIdle
	dest.written = now
	id := dest.chosen
	if want != "" && slices.Contains(dest.tier, want) {
		id = want
	}
	link.steer.mu.Unlock()
	if !fresh {
		link.steerDevice(device, now) // first use: decide now
		link.steer.mu.Lock()
		id = link.steer.dests[device].chosen
		if want != "" && slices.Contains(link.steer.dests[device].tier, want) {
			id = want
		}
		link.steer.mu.Unlock()
	}
	if id == "" {
		return linkRoute{}, false
	}
	link.current.mu.Lock()
	defer link.current.mu.Unlock()
	for _, route := range link.routesLocked(device) {
		if route.id == id {
			return route, true
		}
	}
	return linkRoute{}, false
}

// aggregateRoute is the route for a new connection to device in aggregate
// mode, rotating over the usable tier; "" when quality applies or the tier
// has one route.
func (link *memberLink) aggregateRoute(device DeviceID) string {
	link.current.mu.Lock()
	mode := link.current.cfg.MemberPaths[string(device)].Mode
	link.current.mu.Unlock()
	if mode != PathAggregate {
		return ""
	}
	link.steerDevice(device, time.Now())
	link.steer.mu.Lock()
	defer link.steer.mu.Unlock()
	dest := link.steer.destLocked(device)
	dest.written = time.Now()
	if len(dest.tier) < 2 {
		return ""
	}
	dest.rr++
	return dest.tier[dest.rr%len(dest.tier)]
}

// splitMemberAddr: "device" or "device|route".
func splitMemberAddr(addr memberAddr) (DeviceID, string) {
	device, route, _ := strings.Cut(string(addr), "|")
	return DeviceID(device), route
}

// relayMeter enforces this device's relay budget per pair and in total. A
// pair is the member that handed this device the packet (authenticated by
// this device) and the destination.
type relayMeter struct {
	mu     sync.Mutex
	total  bucket
	pairs  map[[2]DeviceID]*pairMeter
	payers map[DeviceID]int // pairs created by each member
	window time.Time
}

type pairMeter struct {
	bucket  bucket
	bytes   int64 // in the current 5 s window
	last    int64 // the previous window
	limited time.Time
	payer   DeviceID // the member whose packet created the pair
}

type bucket struct {
	tokens float64
	at     time.Time
}

func (b *bucket) take(now time.Time, kbps int, size int) bool {
	if kbps <= 0 {
		return true
	}
	rate := float64(kbps) * 1000 / 8 // bytes per second
	burst := max(rate/4, 64*1024)
	if b.at.IsZero() {
		b.tokens = burst
	} else {
		b.tokens = min(burst, b.tokens+now.Sub(b.at).Seconds()*rate)
	}
	b.at = now
	if b.tokens < float64(size) {
		return false
	}
	b.tokens -= float64(size)
	return true
}

func pairKey(a, b DeviceID) [2]DeviceID {
	if b < a {
		a, b = b, a
	}
	return [2]DeviceID{a, b}
}

// allow charges size bytes relayed from payer (authenticated) to final.
func (meter *relayMeter) allow(payer, final DeviceID, size int, budget RelayBudget) bool {
	now := time.Now()
	meter.mu.Lock()
	defer meter.mu.Unlock()
	if meter.pairs == nil {
		meter.pairs = make(map[[2]DeviceID]*pairMeter)
		meter.payers = make(map[DeviceID]int)
		meter.window = now
	}
	if now.Sub(meter.window) >= 5*time.Second {
		for key, pair := range meter.pairs {
			pair.last, pair.bytes = pair.bytes, 0
			if pair.last == 0 && now.Sub(pair.limited) > time.Minute {
				delete(meter.pairs, key)
				if meter.payers[pair.payer]--; meter.payers[pair.payer] <= 0 {
					delete(meter.payers, pair.payer)
				}
			}
		}
		meter.window = now
	}
	key := pairKey(payer, final)
	pair := meter.pairs[key]
	if pair == nil {
		if len(meter.pairs) >= 4096 || meter.payers[payer] >= relayPayerPairs {
			return false
		}
		pair = &pairMeter{payer: payer}
		meter.pairs[key] = pair
		meter.payers[payer]++
	}
	if !pair.bucket.take(now, budget.PairKbps, size) || !meter.total.take(now, budget.TotalKbps, size) {
		pair.limited = now
		return false
	}
	pair.bytes += int64(size)
	return true
}
