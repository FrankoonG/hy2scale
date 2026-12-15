package mesh

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/json"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/FrankoonG/hy2scale/core/punch"
)

const (
	memberReflectRequest  = 3
	memberReflectOffer    = 4
	memberReflectResult   = 5
	memberReflectParallel = 4
	memberReflectBudget   = 2400 * time.Millisecond
)

type memberReflectState struct {
	mu       sync.Mutex
	clients  map[[16]byte]*memberReflectClient
	requests map[memberReflectRequestKey]memberReflectRequestState
	active   int
	services [2]memberReflectService
}

type memberReflectRequestKey struct {
	device DeviceID
	ipv4   bool
}

type memberReflectRequestState struct {
	stamp int64
	next  time.Time
	busy  bool
}

type memberReflectService struct {
	owner     *publicTransport
	reflector *MemberReflector
	opening   chan struct{}
	retryAt   time.Time
}

type memberReflectClient struct {
	hop               *relay
	peer              DeviceID
	tag               Tag
	offered, complete bool
	inbox             chan<- memberReflectEvent
}

type memberReflectEvent struct {
	client  *memberReflectClient
	message memberReflectMessage
	kind    byte
}

type memberReflectMessage struct {
	Family uint8  `json:"f,omitempty"`
	Addr   string `json:"a,omitempty"`
	Token  []byte `json:"t,omitempty"`
}

func (plane *relay) reflectionCipher(peer DeviceID, sender, receiver Tag, kind byte, id [16]byte) (cipher.AEAD, []byte, error) {
	public, ok := parseDevice(peer)
	if !ok {
		return nil, nil, punch.ErrNoPath
	}
	remote, err := Ed25519ToX25519Public(public)
	if err != nil {
		return nil, nil, err
	}
	seed := plane.current.key.Seed()
	scalar := sha512.Sum512(seed)
	clear(seed)
	local, err := ecdh.X25519().NewPrivateKey(scalar[:32])
	clear(scalar[:])
	if err != nil {
		return nil, nil, err
	}
	shared, err := local.ECDH(remote)
	if err != nil {
		return nil, nil, err
	}
	defer clear(shared)
	aad := append(plane.punchAAD(sender, receiver), kind)
	aad = append(aad, id[:]...)
	key, err := hkdf.Key(sha256.New, shared, plane.wireID.RoomID[:], domain+"member-reflection/pair/1", 32)
	if err != nil {
		return nil, nil, err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	return aead, aad, err
}

func (plane *relay) sendMemberReflection(ctx context.Context, peer DeviceID, tag Tag, kind byte, id [16]byte, message memberReflectMessage) error {
	if ctx.Err() != nil || !plane.reflectionPeer(peer, tag) {
		return punch.ErrNoPath
	}
	body, err := json.Marshal(message)
	if err != nil {
		return err
	}
	aead, aad, err := plane.reflectionCipher(peer, plane.packets.stream.Tag(), tag, kind, id)
	if err != nil {
		return err
	}
	return plane.sendPunch(ctx, peer, tag, kind, id, aead.Seal(nil, nil, body, aad))
}

func (plane *relay) reflectionPeer(peer DeviceID, tag Tag) bool {
	current := plane.current
	current.mu.Lock()
	defer current.mu.Unlock()
	return plane.public && current.dataRoomLocked().RoomID == plane.epochRoom && current.memberLocked(current.device) &&
		!current.nodePeerLocked(peer) && plane.validPeerLocked(peer, tag)
}

func (plane *relay) receiveMemberReflection(peer DeviceID, tag Tag, kind byte, id [16]byte, stamp int64, payload []byte) {
	if !plane.reflectionPeer(peer, tag) {
		return
	}
	state := &plane.reflection
	if kind != memberReflectRequest {
		state.mu.Lock()
		client := state.clients[id]
		state.mu.Unlock()
		if client == nil || client.peer != peer || client.tag != tag {
			return
		}
	}
	var sealed []byte
	if len(payload) > 256 || json.Unmarshal(payload, &sealed) != nil {
		return
	}
	aead, aad, err := plane.reflectionCipher(peer, tag, plane.packets.stream.Tag(), kind, id)
	if err != nil {
		return
	}
	body, err := aead.Open(nil, nil, sealed, aad)
	var message memberReflectMessage
	if err != nil || json.Unmarshal(body, &message) != nil {
		return
	}
	if kind == memberReflectRequest {
		if (message.Family == 4 || message.Family == 6) && message.Addr == "" && len(message.Token) == 0 {
			plane.acceptReflectionRequest(peer, tag, id, stamp, message.Family == 4)
		}
		return
	}
	if message.Family != 0 || kind == memberReflectOffer && (len(message.Token) != 32 || message.Addr == "") || kind == memberReflectResult && len(message.Token) != 0 {
		return
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	client := state.clients[id]
	if client == nil || client.peer != peer || client.tag != tag || client.complete {
		return
	}
	if kind == memberReflectOffer {
		if client.offered {
			return
		}
		client.offered = true
	} else {
		if !client.offered && message.Addr != "" {
			return
		}
		client.complete = true
	}
	client.inbox <- memberReflectEvent{client, message, kind}
}

func (plane *relay) acceptReflectionRequest(peer DeviceID, tag Tag, id [16]byte, stamp int64, ipv4 bool) {
	public := plane.manager.publicLanes.Load()
	if public == nil {
		return
	}
	key := memberReflectRequestKey{peer, ipv4}
	now := time.Now()
	state := &plane.reflection
	state.mu.Lock()
	previous := state.requests[key]
	if state.active >= memberReflectParallel || previous.busy || stamp <= previous.stamp || now.Before(previous.next) {
		state.mu.Unlock()
		return
	}
	if state.requests == nil {
		state.requests = make(map[memberReflectRequestKey]memberReflectRequestState)
	}
	if len(state.requests) >= 2*MaxMembers {
		for item, entry := range state.requests {
			if !entry.busy && entry.stamp < now.Add(-punchFreshness).UnixNano() {
				delete(state.requests, item)
			}
		}
		if len(state.requests) >= 2*MaxMembers {
			state.mu.Unlock()
			return
		}
	}
	entry := memberReflectRequestState{stamp: stamp, next: now.Add(memberReflectBudget), busy: true}
	state.requests[key] = entry
	state.active++
	state.mu.Unlock()
	go func() {
		defer func() {
			state.mu.Lock()
			entry.busy = false
			state.requests[key] = entry
			state.active--
			state.mu.Unlock()
		}()
		ctx, stop := context.WithTimeout(plane.packets.ctx, memberReflectBudget)
		defer stop()
		var result memberReflectMessage
		if reflector := plane.memberReflectionService(ctx, public, ipv4); reflector != nil {
			mapped, err := reflector.Reflect(ctx, peer, tag, func(ctx context.Context, offer MemberReflectionOffer) error {
				return plane.sendMemberReflection(ctx, peer, tag, memberReflectOffer, id, memberReflectMessage{Addr: offer.Endpoint.String(), Token: offer.Token[:]})
			})
			if _, ready := reflector.Endpoint(); err == nil && ready && reflector.allowed(peer, tag) {
				result.Addr = mapped.String()
			}
		}
		if public == plane.manager.publicLanes.Load() {
			_ = plane.sendMemberReflection(ctx, peer, tag, memberReflectResult, id, result)
		}
	}()
}

type memberReflectRoute struct {
	plane *relay
	peer  DeviceID
	tag   Tag
}

func (plane *relay) reflectionRoutes() []memberReflectRoute {
	current := plane.current
	current.mu.Lock()
	defer current.mu.Unlock()
	if !current.memberLocked(current.device) || current.dataRoomLocked().RoomID != plane.epochRoom {
		return nil
	}
	seen := make(map[DeviceID]bool)
	var routes []memberReflectRoute
	for _, hop := range current.rooms {
		if !hop.public || hop.assisted || hop.epochRoom != plane.epochRoom {
			continue
		}
		for peer, live := range hop.presence {
			if peer == current.device || seen[peer] || current.nodePeerLocked(peer) || !hop.validPeerLocked(peer, live.tag) {
				continue
			}
			seen[peer] = true
			routes = append(routes, memberReflectRoute{hop, peer, live.tag})
			if len(routes) == memberReflectParallel {
				return routes
			}
		}
	}
	return routes
}

// gatherMemberReflections asks up to memberReflectParallel members to reflect
// the socket's mapping and returns every valid answer within the budget, each
// as an observation of its member (public_stun.go needs two to agree).
func (plane *relay) gatherMemberReflections(ctx context.Context, socket net.PacketConn, ipv4 bool) []mappingObservation {
	ctx, stop := context.WithTimeout(ctx, memberReflectBudget)
	defer stop()
	family := uint8(6)
	if ipv4 {
		family = 4
	}
	inbox := make(chan memberReflectEvent, 2*memberReflectParallel)
	probed := make(map[*memberReflectClient]bool)
	remaining := 0
	for _, route := range plane.reflectionRoutes() {
		var id [16]byte
		rand.Read(id[:])
		client := &memberReflectClient{hop: route.plane, peer: route.peer, tag: route.tag, inbox: inbox}
		state := &route.plane.reflection
		state.mu.Lock()
		if len(state.clients) >= memberReflectionLimit {
			state.mu.Unlock()
			continue
		}
		if state.clients == nil {
			state.clients = make(map[[16]byte]*memberReflectClient)
		}
		state.clients[id] = client
		state.mu.Unlock()
		defer func() {
			state.mu.Lock()
			delete(state.clients, id)
			state.mu.Unlock()
		}()
		if err := route.plane.sendMemberReflection(ctx, route.peer, route.tag, memberReflectRequest, id, memberReflectMessage{Family: family}); err == nil {
			remaining++
			probed[client] = false
		}
	}
	var observed []mappingObservation
	for remaining > 0 {
		select {
		case <-ctx.Done():
			return observed
		case event := <-inbox:
			sent, active := probed[event.client]
			if !active {
				continue
			}
			addr, err := netip.ParseAddrPort(event.message.Addr)
			valid := err == nil && memberReflectionPublic(addr) && addr.Addr().Is4() == ipv4 && event.client.hop.reflectionPeer(event.client.peer, event.client.tag)
			if event.kind == memberReflectOffer {
				if valid {
					var token [32]byte
					copy(token[:], event.message.Token)
					probed[event.client] = SendMemberReflectionProbe(ctx, socket, MemberReflectionOffer{addr, token}) == nil
				}
				continue
			}
			if sent && valid && ctx.Err() == nil {
				observed = append(observed, mappingObservation{addr, "member/" + string(event.client.peer)})
			}
			delete(probed, event.client)
			remaining--
		}
	}
	return observed
}
