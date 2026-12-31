package mesh

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/FrankoonG/hy2scale/core/punch"
)

const (
	punchFrame         = 2
	punchRequest       = 1
	punchReply         = 2
	punchHeaderSize    = 1 + 16 + 8
	punchMaxFrame      = 4096
	punchMaxCandidates = punch.MaxCands
	punchMaxActive     = 8
	punchFreshness     = 2 * onlineTTL
	punchRetry         = 12 * time.Second
	punchStandbyRetry  = 30 * time.Second // a member already direct: punch its standby path this often
	punchAnswerRetry   = 10 * time.Second
	punchTimeout       = 30 * time.Second
	punchWindow        = 5 * time.Second
)

// PunchRoom optionally supplies trusted local reflectors and their signalling
// transport. The caller must honor its context; neither input comes from peers.
type PunchRoom interface {
	Room
	PunchReflectors() []punch.Reflector
	PunchReflectorCaller() punch.Caller
}

type punchState struct {
	mu     sync.Mutex
	peers  map[DeviceID]*punchPeer
	active int
}

type punchPeer struct {
	standbyTries int
	failures     []string // why punches failed since the last that did not, as logged
	hard         bool     // the last punch failed on a NAT giving a port per destination
	busy         bool
	next         time.Time
	lastRequest  int64
	pending      *punchPending
}

type punchPending struct {
	tag   Tag
	id    [16]byte
	reply chan punchAnswer
}

// punchAnswer: a target's reply and its ephemeral X25519 key.
type punchAnswer struct {
	reply punch.Reply
	eph   []byte
}

// punchEphSize: the ephemeral X25519 key leading a request's and a reply's
// payload.
const punchEphSize = 32

func (state *punchState) beginLocked(device DeviceID, now time.Time, requestTime int64) *punchPeer {
	if state.active >= punchMaxActive {
		return nil
	}
	peer := state.peers[device]
	if peer == nil {
		if state.peers == nil {
			state.peers = make(map[DeviceID]*punchPeer)
		}
		for other, entry := range state.peers {
			if !entry.busy && !now.Before(entry.next) && entry.lastRequest < now.Add(-punchFreshness).UnixNano() {
				delete(state.peers, other)
			}
		}
		if len(state.peers) >= MaxMembers {
			return nil
		}
		peer = &punchPeer{}
		state.peers[device] = peer
	}
	if peer.busy || now.Before(peer.next) || (requestTime != 0 && requestTime <= peer.lastRequest) {
		return nil
	}
	if requestTime != 0 {
		peer.lastRequest = requestTime
		peer.next = now.Add(punchAnswerRetry)
	} else {
		peer.next = now.Add(punchRetry)
	}
	peer.busy = true
	state.active++
	return peer
}

func (state *punchState) finish(peer *punchPeer) {
	state.mu.Lock()
	defer state.mu.Unlock()
	peer.busy = false
	peer.pending = nil
	if settle := time.Now().Add(2 * time.Second); peer.next.Before(settle) {
		peer.next = settle
	}
	state.active--
}

// memberLink is the network's member link (started on demand).
func (plane *relay) memberLink() *memberLink {
	plane.current.mu.Lock()
	defer plane.current.mu.Unlock()
	return plane.current.linkLocked()
}

func (plane *relay) punchDevice(tag Tag) DeviceID {
	current := plane.current
	current.mu.Lock()
	defer current.mu.Unlock()
	for device, live := range plane.presence {
		if live.tag == tag && device != current.device && plane.validPeerLocked(device, tag) && (!plane.public || !current.nodePeerLocked(device)) {
			return device
		}
	}
	return ""
}

// punchSite: device's private address when this device's directory stream to
// it runs over a connection to one (public_directory_punch.go): both are on
// one site then.
func (plane *relay) punchSite(device DeviceID) []netip.Addr {
	current := plane.current
	current.mu.Lock()
	hop := current.rooms[directoryRoomID(device)]
	current.mu.Unlock()
	if hop == nil {
		return nil
	}
	room, ok := hop.packets.stream.(*directoryLobbyStream)
	if !ok {
		return nil
	}
	remote, ok := room.connection.RemoteAddr().(*net.UDPAddr)
	if !ok {
		return nil
	}
	if ip := remote.AddrPort().Addr().Unmap(); punch.PrivateAddr(ip) {
		return []netip.Addr{ip}
	}
	return nil
}

// punchFailedLocked logs why punches with device fail, each reason once: its
// code only, which names no address and is not the peer's to word.
func (peer *punchPeer) punchFailedLocked(device DeviceID, err error) {
	reason := punch.ReasonCode(err)
	if slices.Contains(peer.failures, reason) {
		return
	}
	peer.failures = append(peer.failures, reason)
	slog.Info("no direct path to a member yet", "member", string(device[:min(len(device), 8)]), "reason", reason)
}

func (plane *relay) punchGatherer(device DeviceID, call punch.Caller) punch.Gatherer {
	own := sync.OnceValue(plane.manager.OwnInterface) // read when it gathers
	gatherer := punch.Gatherer{Call: call, Timeout: 2 * time.Second, AllowLoopback: plane.punchListener() != nil,
		Site: plane.punchSite(device),
		Own:  func(addrs []netip.Addr) bool { return own()(addrs) }}
	if listen := plane.punchListener(); listen != nil {
		gatherer.Listen = func(network string, _ net.IP, _ int) (net.PacketConn, error) {
			if network != "udp4" {
				return nil, net.InvalidAddrError("injected punch listener only supports IPv4")
			}
			socket, err := listen()
			if err != nil {
				return nil, err
			}
			if socket != nil {
				if addr, ok := socket.LocalAddr().(*net.UDPAddr); ok && addr.IP.To4() != nil && addr.Port > 0 && addr.Port <= 65535 {
					return socket, nil
				}
				socket.Close()
			}
			return nil, net.InvalidAddrError("invalid injected punch socket")
		}
	}
	if plane.public {
		return plane.publicPunchGatherer(device, gatherer)
	}
	if gatherer.Listen != nil {
		return gatherer
	}
	if room, ok := plane.manager.room.(PunchRoom); ok {
		if reflectorCall := room.PunchReflectorCaller(); reflectorCall != nil {
			gatherer.Reflectors = room.PunchReflectors()
			gatherer.Call = func(ctx context.Context, path []string, req punch.Msg, timeout time.Duration) (punch.Reply, error) {
				switch req.Op {
				case "probe_token", "probe_result", "probe_back":
					return reflectorCall(ctx, path, req, timeout)
				case "punch":
					if call != nil {
						return call(ctx, path, req, timeout)
					}
				}
				return punch.Reply{}, punch.ErrNoPath
			}
		}
	}
	return gatherer
}

func (plane *relay) punchListener() func() (net.PacketConn, error) {
	if manager, ok := any(plane.manager).(interface {
		directPacketListener() func() (net.PacketConn, error)
	}); ok {
		return manager.directPacketListener()
	}
	return nil
}

func (plane *relay) runPunch(tag Tag) {
	local := plane.packets.stream.Tag()
	if plane.packets.ctx.Err() != nil || tag == (Tag{}) {
		return
	}
	device := plane.punchDevice(tag)
	if device == "" {
		return
	}
	// A member keeps two direct paths, a primary and a standby on another
	// socket, of the other address family when there is one.
	var count int
	var ipv4, ipv6 bool
	var spacing time.Duration
	if link := plane.memberLink(); link != nil {
		spacing = link.punchSpacing(device, time.Now())
		if count, ipv4, ipv6 = link.aliveDirects(device); count > 0 {
			link.rebind(plane, device, tag) // a path outliving its room serves this one
		}
		if count >= directPaths {
			link.rotateDirect(device)
		}
	}
	if count >= directPaths || bytes.Compare(local[:], tag[:]) >= 0 {
		return
	}
	now := time.Now()
	plane.punch.mu.Lock()
	peer := plane.punch.beginLocked(device, now, 0)
	family := ""
	if peer != nil && count > 0 {
		peer.next = now.Add(punchStandbyRetry)
		if peer.standbyTries%2 == 0 && ipv4 != ipv6 {
			family = punch.IPv6
			if ipv6 {
				family = punch.IPv4
			}
		}
		peer.standbyTries++
	} else if peer != nil {
		peer.standbyTries = 0
	}
	if peer != nil && spacing > 0 && peer.next.Before(now.Add(spacing)) {
		peer.next = now.Add(spacing)
	}
	// the birthday method: no direct path yet, a plain punch failed on a
	// hard NAT, allowed here and within this device's limits
	birthday := peer != nil && count == 0 && peer.hard && !plane.manager.directSettings().NoBirthday &&
		plane.manager.birthday.take(device, now)
	plane.punch.mu.Unlock()
	if peer != nil {
		go plane.initiatePunch(device, tag, peer, family, birthday)
	}
}

func (plane *relay) initiatePunch(device DeviceID, tag Tag, peer *punchPeer, family string, birthday bool) {
	defer plane.punch.finish(peer)
	succeeded := false
	if birthday {
		defer func() { plane.manager.birthday.done(device, succeeded) }()
	}
	ctx, cancel := context.WithTimeout(plane.packets.ctx, punchTimeout)
	defer cancel()
	local := plane.packets.stream.Tag()
	var attempt [16]byte
	var nats [2]*punch.NAT // this side's and the target's, as the punch learnt them
	var targetHard string  // the target's hard address, as it signalled it
	// the attempt's ephemeral key: the path key mixes in its DH with the
	// target's (forward secrecy; the room operator and other members are
	// left out)
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return
	}
	var shared []byte
	call := func(ctx context.Context, path []string, req punch.Msg, timeout time.Duration) (punch.Reply, error) {
		id, ok := punchToken(req.Nonce)
		if !ok || req.Op != "punch" || len(path) != 1 || path[0] != device {
			return punch.Reply{}, punch.ErrNoPath
		}
		attempt = id
		req.Cands = plane.punchCandidates(req.Cands, req.Families)
		if len(req.Cands) == 0 {
			return punch.Reply{}, punch.ErrNoPath
		}
		pending := &punchPending{tag: tag, id: id, reply: make(chan punchAnswer, 1)}
		plane.punch.mu.Lock()
		peer.pending = pending
		plane.punch.mu.Unlock()
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		if err := plane.sendPunchWith(ctx, device, tag, punchRequest, id, eph.PublicKey().Bytes(), req); err != nil {
			return punch.Reply{}, err
		}
		select {
		case answer := <-pending.reply:
			reply := answer.reply
			if reply.OK {
				theirs, err := ecdh.X25519().NewPublicKey(answer.eph)
				if err != nil {
					return punch.Reply{}, punch.ErrNoPath
				}
				if shared, err = eph.ECDH(theirs); err != nil {
					return punch.Reply{}, punch.ErrNoPath
				}
			}
			nats = [2]*punch.NAT{req.NAT, reply.NAT}
			if reply.Hard != nil {
				targetHard = reply.Hard.IP
			}
			return reply, nil
		case <-ctx.Done():
			return punch.Reply{}, ctx.Err()
		}
	}
	initiator := punch.Initiator{Name: plane.current.device, Gatherer: plane.punchGatherer(device, call), Birthday: punch.Birthday{Disable: !birthday}}
	result, err := initiator.Punch(ctx, punch.Request{Target: device, Signal: [][]string{{device}}, Family: family, Window: punchWindow})
	if err != nil {
		plane.punch.mu.Lock()
		if family != "" { // the other family failed: try any family next, soon
			peer.next = time.Now()
		}
		peer.punchFailedLocked(device, err)
		if !birthday {
			peer.hard = errors.Is(err, punch.ErrSymmetric) || strings.Contains(err.Error(), "peer_symmetric")
		}
		plane.punch.mu.Unlock()
		return
	}
	succeeded = true
	plane.punch.mu.Lock()
	peer.failures = nil
	plane.punch.mu.Unlock()
	token, ok := punchToken(result.Token)
	if !ok || ctx.Err() != nil || !plane.validPeer(device, tag) || !usablePunchAddr(result.Addr.AddrPort(), plane.punchListener() != nil) ||
		!signalledAddr(result.Addr.AddrPort().Addr(), result.Theirs, targetHard) {
		result.Close()
		return
	}
	key, ok := plane.punchPathKey(device, local, tag, attempt, token, shared)
	link := plane.memberLink()
	if link == nil || !ok {
		result.Close()
		return
	}
	result.Stop()
	link.installDirect(plane, device, local, tag, result.Sock, result.Addr, result.Release, key, natEasy(nats[0]) && natEasy(nats[1]))
}

func (plane *relay) receivePunch(frame Frame) {
	if plane.packets.ctx.Err() != nil || frame.Sender == (Tag{}) || len(frame.Body) < 2 || frame.Body[0] != punchFrame || len(frame.Body) > punchMaxFrame {
		return
	}
	device := plane.punchDevice(frame.Sender)
	if device == "" {
		return
	}
	local := plane.packets.stream.Tag()
	aad := plane.punchAAD(frame.Sender, local)
	aead, ok := plane.punchSignalCipher(device, frame.Sender, local)
	if !ok {
		return
	}
	body, err := aead.Open(nil, nil, frame.Body[1:], aad)
	if err != nil || len(body) <= punchHeaderSize+ed25519.SignatureSize {
		return
	}
	message, signature := body[:len(body)-ed25519.SignatureSize], body[len(body)-ed25519.SignatureSize:]
	public, ok := parseDevice(device)
	if !ok || !ed25519.Verify(public, append(aad, message...), signature) {
		return
	}
	var id [16]byte
	copy(id[:], message[1:17])
	stamp := int64(binary.BigEndian.Uint64(message[17:punchHeaderSize]))
	now := time.Now()
	if id == ([16]byte{}) || stamp < now.Add(-punchFreshness).UnixNano() || stamp > now.Add(onlineTTL).UnixNano() {
		return
	}
	payload := message[punchHeaderSize:]
	if message[0] >= memberReflectRequest && message[0] <= memberReflectResult {
		plane.receiveMemberReflection(device, frame.Sender, message[0], id, stamp, payload)
		return
	}
	ordering := bytes.Compare(frame.Sender[:], local[:])
	if len(payload) <= punchEphSize {
		return
	}
	theirEph := payload[:punchEphSize] // a request's and a reply's ephemeral key
	payload = payload[punchEphSize:]
	switch message[0] {
	case punchRequest:
		var req punch.Msg
		if ordering >= 0 || json.Unmarshal(payload, &req) != nil || req.Op != "punch" || req.P != punch.Version && req.V != punch.Version || req.From != device || req.Nonce != hex.EncodeToString(id[:]) {
			return
		}
		families := make([]string, 0, 2)
		for _, family := range []string{punch.IPv4, punch.IPv6} {
			if slices.Contains(req.Families, family) {
				families = append(families, family)
			}
		}
		candidates := plane.punchCandidates(req.Cands, families)
		if len(candidates) == 0 {
			return
		}
		offered := punch.Msg{Op: "punch", V: punch.Version, From: device, Nonce: req.Nonce, Families: families, Cands: candidates, Public: req.Public, WindowMS: int(punchWindow.Milliseconds())}
		if req.Birthday {
			offered.Birthday, offered.NAT = true, req.NAT
			if req.Hard != nil && plane.hardAddrUsable(req.Hard.IP) {
				offered.Hard = &punch.Hard{IP: req.Hard.IP}
			}
		}
		req = offered
		plane.punch.mu.Lock()
		peer := plane.punch.beginLocked(device, now, stamp)
		plane.punch.mu.Unlock()
		if peer != nil {
			go plane.answerPunch(device, frame.Sender, id, req, slices.Clone(theirEph), peer)
		}
	case punchReply:
		var reply punch.Reply
		if ordering <= 0 || json.Unmarshal(payload, &reply) != nil {
			return
		}
		if reply.OK {
			if _, ok := punchToken(reply.Token); !ok || reply.V != punch.Version {
				return
			}
			reply.Cands = plane.punchCandidates(reply.Cands, []string{punch.IPv4, punch.IPv6})
			if len(reply.Cands) == 0 {
				return
			}
			if reply.Hard != nil && !plane.hardAddrUsable(reply.Hard.IP) {
				reply.Hard = nil
			}
		}
		plane.punch.mu.Lock()
		if peer := plane.punch.peers[device]; peer != nil && peer.pending != nil && peer.pending.tag == frame.Sender && peer.pending.id == id {
			peer.pending.reply <- punchAnswer{reply: reply, eph: slices.Clone(theirEph)}
			peer.pending = nil
		}
		plane.punch.mu.Unlock()
	}
}

func (plane *relay) answerPunch(device DeviceID, tag Tag, id [16]byte, req punch.Msg, theirEph []byte, peer *punchPeer) {
	defer plane.punch.finish(peer)
	if !plane.validPeer(device, tag) || plane.packets.ctx.Err() != nil {
		return
	}
	local := plane.packets.stream.Tag()
	theirs, err := ecdh.X25519().NewPublicKey(theirEph)
	if err != nil {
		return
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return
	}
	shared, err := eph.ECDH(theirs)
	if err != nil {
		return
	}
	// the birthday method when the initiator offers it, allowed here and
	// within this device's limits (the attempt runs on after the answer)
	birthday := req.Birthday && !plane.manager.directSettings().NoBirthday && plane.manager.birthday.take(device, time.Now())
	// the initiator's addresses: its direct path is taken only from these
	hard := ""
	if req.Hard != nil {
		hard = req.Hard.IP
	}
	allowed := signalledIPs(req.Cands, hard)
	target := punch.Target{
		Ctx: plane.packets.ctx, Gatherer: plane.punchGatherer(device, nil), Birthday: punch.Birthday{Disable: !birthday},
		Observed: plane.punchObserved(device, hard, req.Cands),
		Serve: func(sockets []net.PacketConn, token string, _ punch.Msg, _ time.Duration) (<-chan struct{}, error) {
			secret, ok := punchToken(token)
			if !ok || plane.packets.ctx.Err() != nil || !plane.validPeer(device, tag) {
				return nil, punch.ErrNoPath
			}
			key, ok := plane.punchPathKey(device, tag, local, id, secret, shared)
			link := plane.memberLink()
			if link == nil || !ok {
				return nil, punch.ErrNoPath
			}
			listeners := make([]<-chan struct{}, 0, len(sockets))
			for _, socket := range sockets {
				listeners = append(listeners, link.listenDirect(plane, device, local, tag, socket, key, allowed))
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				for _, listener := range listeners {
					<-listener
				}
			}()
			return done, nil
		},
	}
	reply := target.Answer(req)
	reply.Cands = plane.punchCandidates(reply.Cands, req.Families)
	_ = plane.sendPunchWith(plane.packets.ctx, device, tag, punchReply, id, eph.PublicKey().Bytes(), reply)
}

// sendPunch sends a signalling message of kind to device at tag.
func (plane *relay) sendPunch(ctx context.Context, device DeviceID, tag Tag, kind byte, id [16]byte, value any) error {
	return plane.sendPunchWith(ctx, device, tag, kind, id, nil, value)
}

// sendPunchWith is sendPunch with prefix leading the payload (a request's
// and a reply's ephemeral key). Messages are signed by the device key and
// sealed for the pair (punchSignalCipher): no other member and no room
// operator reads them.
func (plane *relay) sendPunchWith(ctx context.Context, device DeviceID, tag Tag, kind byte, id [16]byte, prefix []byte, value any) error {
	if !plane.validPeer(device, tag) {
		return punch.ErrNoPath
	}
	payload, err := json.Marshal(value)
	if err != nil {
		return err
	}
	payload = append(slices.Clone(prefix), payload...)
	aead, ok := plane.punchSignalCipher(device, plane.packets.stream.Tag(), tag)
	if !ok {
		return punch.ErrNoPath
	}
	if 1+punchHeaderSize+len(payload)+ed25519.SignatureSize+aead.Overhead() > punchMaxFrame {
		return ErrRoomFrameTooLarge
	}
	aad := plane.punchAAD(plane.packets.stream.Tag(), tag)
	message := binary.BigEndian.AppendUint64(append([]byte{kind}, id[:]...), uint64(time.Now().UnixNano()))
	message = append(message, payload...)
	message = append(message, ed25519.Sign(plane.current.key, append(aad, message...))...)
	ctx, cancel := context.WithTimeout(ctx, 150*time.Millisecond)
	defer cancel()
	return plane.packets.stream.Send(ctx, tag, aead.Seal([]byte{punchFrame}, nil, message, aad))
}

func (plane *relay) punchAAD(sender, recipient Tag) []byte {
	data := append([]byte(domain+"punch/signal/1/"), plane.wireID.RoomID[:]...)
	return append(append(data, sender[:]...), recipient[:]...)
}

// punchPathKey is the AEAD key of a punched path with device: the DH of
// the attempt's ephemeral keys and the pair key, salted with the token
// (only the two devices hold all three; the ephemeral DH gives forward
// secrecy).
func (plane *relay) punchPathKey(device DeviceID, initiator, target Tag, id, token [16]byte, shared []byte) ([32]byte, bool) {
	pair, ok := plane.punchPair(device)
	if !ok || len(shared) == 0 {
		return [32]byte{}, false
	}
	info := append([]byte(domain+"punch/path/1/"), plane.wireID.RoomID[:]...)
	info = append(append(append(info, initiator[:]...), target[:]...), id[:]...)
	key, err := hkdf.Key(sha256.New, append(slices.Clone(shared), pair...), token[:], string(info), 32)
	if err != nil {
		return [32]byte{}, false
	}
	return [32]byte(key), true
}

// punchSignalCipher seals the signalling from sender to recipient with
// device (the other end): a key of the pair, not the network's frame key.
func (plane *relay) punchSignalCipher(device DeviceID, sender, recipient Tag) (cipher.AEAD, bool) {
	pair, ok := plane.punchPair(device)
	if !ok {
		return nil, false
	}
	info := append(append([]byte(domain+"punch/signal/2/"), sender[:]...), recipient[:]...)
	key, err := hkdf.Key(sha256.New, pair, plane.wireID.RoomID[:], string(info), 32)
	if err != nil {
		return nil, false
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, false
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	return aead, err == nil
}

// punchPair is the pair key of this device and device in the plane's room.
func (plane *relay) punchPair(device DeviceID) ([]byte, bool) {
	return punchPairKey(plane.wireID.RoomID, plane.current.key, plane.current.device, device)
}

// punchPairKey: the pair key of self and peer in room (memberPairKey).
func punchPairKey(room RoomID, key ed25519.PrivateKey, self, peer DeviceID) ([]byte, bool) {
	if self == peer {
		return nil, false
	}
	pair, ok := memberPairKey(room, key, peer)
	if !ok {
		return nil, false
	}
	return pair[:], true
}

func punchToken(value string) (token [16]byte, ok bool) {
	if len(value) != hex.EncodedLen(len(token)) {
		return token, false
	}
	_, err := hex.Decode(token[:], []byte(value))
	return token, err == nil && token != ([16]byte{})
}

func usablePunchAddr(address netip.AddrPort, allowLoopback bool) bool {
	return punch.UsableAddr(address, allowLoopback)
}

// punchCandidates: the usable candidates of families (core/punch's filter:
// at most punchMaxCandidates literal addresses, nothing resolved).
func (plane *relay) punchCandidates(input []punch.Cand, families []string) []punch.Cand {
	return punch.FilterCands(input, families, plane.punchListener() != nil)
}

// signalledIPs: the IPs of a side's signalled candidates and its hard
// address (when it names one).
func signalledIPs(candidates []punch.Cand, hard string) []netip.Addr {
	var out []netip.Addr
	add := func(ip netip.Addr) {
		ip = ip.Unmap().WithZone("")
		if ip.IsValid() && !slices.Contains(out, ip) {
			out = append(out, ip)
		}
	}
	for _, candidate := range candidates {
		if address, err := netip.ParseAddrPort(candidate.Addr); err == nil {
			add(address.Addr())
		}
	}
	if ip, err := netip.ParseAddr(hard); err == nil {
		add(ip)
	}
	return out
}

// signalledAddr: ip is one the other side signalled (a candidate's, or its
// hard address); a punched path is adopted only towards one.
func signalledAddr(ip netip.Addr, candidates []punch.Cand, hard string) bool {
	return slices.Contains(signalledIPs(candidates, hard), ip.Unmap().WithZone(""))
}

// hardAddrUsable: ip, a hard side's address for the birthday method (the
// spray goes to random ports of it), is a usable public address. A hard
// side reports no mapped candidate, only its host ones, so the address is
// the member's own claim; sprays are bounded by the birthday gate.
func (plane *relay) hardAddrUsable(ip string) bool {
	address, err := netip.ParseAddr(ip)
	return err == nil && usablePunchAddr(netip.AddrPortFrom(address, 1), plane.punchListener() != nil)
}

// hardObserved: the address the target's birthday spray may go to for
// device's hard claim: only an address device announced as its own public
// address (signed, and agreed by two observers when it was mapped). Without
// such an announcement there is no spray, so a member can never aim one at a
// third party.
func (plane *relay) hardObserved(device DeviceID, hard string) netip.Addr {
	claim, err := netip.ParseAddr(hard)
	if err != nil || !plane.hardAddrUsable(hard) {
		return netip.Addr{}
	}
	claim = claim.Unmap().WithZone("")
	current := plane.current
	current.mu.Lock()
	known, ok := current.public[device]
	current.mu.Unlock()
	if !ok || claim != known.v4 && claim != known.v6 {
		return netip.Addr{}
	}
	return claim
}

// punchObserved: the initiator's address the birthday method's packets may
// go to. A device that announced its public addresses (signed) is held to
// them: its hard claim only when it is one of them (hardObserved), else
// (it is easy, this side may be hard) the announced address. Without an
// announcement (an embedder not announcing): its own mapping as its
// candidates tell it (a public srflx or map one, else manual, else host);
// a hard claim unless a mapping it tells is at another address. Either way
// one address, at most as often as the device's birthday budget allows
// (manager.birthday).
func (plane *relay) punchObserved(device DeviceID, hard string, cands []punch.Cand) netip.Addr {
	current := plane.current
	current.mu.Lock()
	known, announced := current.public[device]
	current.mu.Unlock()
	announced = announced && (known.v4.IsValid() || known.v6.IsValid())
	if announced {
		if hard != "" {
			return plane.hardObserved(device, hard)
		}
		if known.v4.IsValid() {
			return known.v4
		}
		return known.v6
	}
	var mapped netip.Addr
	for _, kinds := range [][]string{{punch.KindSrflx, punch.KindMap}, {punch.KindManual}, {punch.KindHost}} {
		for _, c := range cands {
			a, err := netip.ParseAddrPort(c.Addr)
			if err != nil || !slices.Contains(kinds, c.Kind) || punch.PrivateAddr(a.Addr()) || !usablePunchAddr(a, plane.punchListener() != nil) {
				continue
			}
			mapped = a.Addr().Unmap().WithZone("")
			break
		}
		if mapped.IsValid() {
			break
		}
	}
	if hard == "" {
		return mapped
	}
	// a hard side tells no mapping of its own (its ports differ per
	// destination): its claim stands, unless a mapping it does tell (srflx,
	// map) is at another address; bounded by the device's birthday budget
	claim, err := netip.ParseAddr(hard)
	if err != nil || !plane.hardAddrUsable(hard) {
		return netip.Addr{}
	}
	claim = claim.Unmap().WithZone("")
	for _, c := range cands {
		if a, err := netip.ParseAddrPort(c.Addr); err == nil && (c.Kind == punch.KindSrflx || c.Kind == punch.KindMap) &&
			!punch.PrivateAddr(a.Addr()) && a.Addr().Unmap().WithZone("") != claim {
			return netip.Addr{}
		}
	}
	return claim
}
