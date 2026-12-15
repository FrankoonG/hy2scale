package mesh

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"
)

// A reflection probe is random-looking: [16 nonce][16 HMAC-SHA256(token,
// nonce)][0..47 random padding]. The token never appears on the wire; the
// reflector matches a probe against its pending tokens (at most
// memberReflectionLimit).
const (
	memberReflectionNonce    = 16
	memberReflectionMAC      = 16
	memberReflectionPadding  = 48
	memberReflectionLifetime = 30 * time.Second
	memberReflectionTimeout  = 4 * time.Second
	memberReflectionLimit    = 32
)

// MemberReflectionOffer is sent only to the requesting member over a confidential,
// authenticated control channel. Token is a one-use bearer challenge, not an identity.
type MemberReflectionOffer struct {
	Endpoint netip.AddrPort
	Token    [32]byte
}

type memberReflectionPending struct {
	deadline time.Time
	observed chan netip.AddrPort
}

// MemberReflector observes UDP sources for authenticated members. It sends no
// UDP replies; callers return the result only over the member control channel.
type MemberReflector struct {
	socket    net.PacketConn
	life      context.Context
	cancel    context.CancelFunc
	endpoint  netip.AddrPort
	allowed   func(DeviceID, Tag) bool
	mutex     sync.Mutex
	pending   map[[32]byte]*memberReflectionPending
	members   map[DeviceID]struct{}
	closeOnce sync.Once
	closeErr  error
}

// OpenMemberReflector takes ownership of a dedicated, unconnected UDP socket,
// including on failure. Choose two trusted STUN witnesses operated independently
// of the member requesting reflection, with different IPs and ports in the
// socket's address family. It requires matching observations on an A/B/A sweep
// on this exact socket. This is sampled mapping evidence, not a guarantee of
// endpoint-independent filtering or reachability from every peer.
//
// The reflector expires 30 seconds after validation and cannot be renewed in
// place. Cancel ctx on network teardown or path change. The concurrent-safe
// allowed callback must check live membership and incarnation for this network.
func OpenMemberReflector(ctx context.Context, socket net.PacketConn, witnesses [2]netip.AddrPort, allowed func(DeviceID, Tag) bool) (*MemberReflector, error) {
	if socket == nil {
		return nil, errors.New("member reflector requires a UDP socket")
	}
	opened := false
	defer func() {
		if !opened {
			_ = socket.Close()
		}
	}()
	local, ok := socket.LocalAddr().(*net.UDPAddr)
	if !ok || local == nil || !local.AddrPort().IsValid() || local.Port < 1 || local.Port > 65535 || allowed == nil {
		return nil, errors.New("invalid member reflector setup")
	}
	ipv4 := local.AddrPort().Addr().Unmap().Is4()
	for index := range witnesses {
		witnesses[index] = memberReflectionAddress(witnesses[index])
		if !memberReflectionPublic(witnesses[index]) || witnesses[index].Addr().Is4() != ipv4 {
			return nil, errors.New("invalid member reflector witness")
		}
	}
	if witnesses[0].Addr() == witnesses[1].Addr() || witnesses[0].Port() == witnesses[1].Port() {
		return nil, errors.New("member reflector requires distinct witness IPs and ports")
	}
	var endpoint netip.AddrPort
	for index, witness := range [...]netip.AddrPort{witnesses[0], witnesses[1], witnesses[0]} {
		mapped, err := ProbeSTUN(ctx, socket, witness)
		if err != nil {
			return nil, err
		}
		mapped = memberReflectionAddress(mapped)
		if !memberReflectionPublic(mapped) || mapped.Addr().Is4() != ipv4 || index != 0 && mapped != endpoint {
			return nil, errors.New("endpoint-independent mapping not observed")
		}
		endpoint = mapped
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	life, cancel := context.WithTimeout(ctx, memberReflectionLifetime)
	reflector := &MemberReflector{socket: socket, life: life, cancel: cancel, endpoint: endpoint, allowed: allowed,
		pending: make(map[[32]byte]*memberReflectionPending), members: make(map[DeviceID]struct{})}
	opened = true
	context.AfterFunc(life, func() { _ = reflector.Close() })
	go reflector.read()
	return reflector, nil
}

// Endpoint reports the observed address only while the validation is fresh.
func (reflector *MemberReflector) Endpoint() (netip.AddrPort, bool) {
	if reflector.life.Err() != nil {
		return netip.AddrPort{}, false
	}
	return reflector.endpoint, true
}

// Close cancels pending observations and releases the owned socket.
func (reflector *MemberReflector) Close() error {
	reflector.closeOnce.Do(func() {
		reflector.cancel()
		reflector.closeErr = reflector.socket.Close()
	})
	return reflector.closeErr
}

// Reflect observes one probe, keyed by a fresh random challenge. The device and
// tag must come from the authenticated control session, not the request body.
// announce must send only to that same member incarnation and honor its context.
func (reflector *MemberReflector) Reflect(ctx context.Context, device DeviceID, tag Tag, announce func(context.Context, MemberReflectionOffer) error) (netip.AddrPort, error) {
	if device == "" || tag == (Tag{}) || announce == nil || !reflector.allowed(device, tag) {
		return netip.AddrPort{}, errors.New("unauthorized member reflection")
	}
	deadline, _ := reflector.life.Deadline()
	ctx, cancel := context.WithDeadline(ctx, memberReflectionEarlier(deadline, time.Now().Add(memberReflectionTimeout)))
	defer cancel()
	stop := context.AfterFunc(reflector.life, cancel)
	defer stop()
	if err := ctx.Err(); err != nil {
		return netip.AddrPort{}, err
	}
	offer := MemberReflectionOffer{Endpoint: reflector.endpoint}
	if _, err := rand.Read(offer.Token[:]); err != nil {
		return netip.AddrPort{}, err
	}
	deadline, _ = ctx.Deadline()
	pending := &memberReflectionPending{deadline: deadline, observed: make(chan netip.AddrPort, 1)}
	reflector.mutex.Lock()
	_, busy := reflector.members[device]
	_, collision := reflector.pending[offer.Token]
	if busy || collision || len(reflector.members) >= memberReflectionLimit || reflector.life.Err() != nil {
		reflector.mutex.Unlock()
		return netip.AddrPort{}, errors.New("member reflection unavailable")
	}
	reflector.members[device] = struct{}{}
	reflector.pending[offer.Token] = pending
	reflector.mutex.Unlock()
	defer func() {
		reflector.mutex.Lock()
		if reflector.pending[offer.Token] == pending {
			delete(reflector.pending, offer.Token)
		}
		delete(reflector.members, device)
		reflector.mutex.Unlock()
	}()
	if err := announce(ctx, offer); err != nil {
		return netip.AddrPort{}, err
	}
	select {
	case <-ctx.Done():
		return netip.AddrPort{}, ctx.Err()
	case observed := <-pending.observed:
		if err := ctx.Err(); err != nil {
			return netip.AddrPort{}, err
		}
		if !reflector.allowed(device, tag) || reflector.life.Err() != nil {
			return netip.AddrPort{}, errors.New("member reflection no longer authorized")
		}
		if err := ctx.Err(); err != nil {
			return netip.AddrPort{}, err
		}
		return observed, nil
	}
}

func (reflector *MemberReflector) read() {
	defer reflector.Close()
	var data [64 << 10]byte
	for reflector.life.Err() == nil {
		size, source, err := reflector.socket.ReadFrom(data[:])
		if err != nil {
			return
		}
		if size < memberReflectionNonce+memberReflectionMAC || size >= memberReflectionNonce+memberReflectionMAC+memberReflectionPadding {
			continue
		}
		udp, ok := source.(*net.UDPAddr)
		if !ok || udp == nil || udp.Port < 1 || udp.Port > 65535 {
			continue
		}
		observed := memberReflectionAddress(udp.AddrPort())
		if !memberReflectionPublic(observed) || observed.Addr().Is4() != reflector.endpoint.Addr().Is4() {
			continue
		}
		nonce, mac := data[:memberReflectionNonce], data[memberReflectionNonce:memberReflectionNonce+memberReflectionMAC]
		reflector.mutex.Lock()
		for token, pending := range reflector.pending {
			if !hmac.Equal(mac, memberReflectionTag(token, nonce)) {
				continue
			}
			delete(reflector.pending, token)
			if time.Now().Before(pending.deadline) {
				pending.observed <- observed
			}
			break
		}
		reflector.mutex.Unlock()
	}
}

// memberReflectionTag: the probe's MAC of nonce under token.
func memberReflectionTag(token [32]byte, nonce []byte) []byte {
	mac := hmac.New(sha256.New, token[:])
	mac.Write([]byte(domain + "member-reflection"))
	mac.Write(nonce)
	return mac.Sum(nil)[:memberReflectionMAC]
}

// SendMemberReflectionProbe sends one UDP probe from the gathering socket. The
// offer must come from the authenticated reflector control session. The caller
// owns the socket and must give this call exclusive use of its write deadline.
func SendMemberReflectionProbe(ctx context.Context, socket net.PacketConn, offer MemberReflectionOffer) (err error) {
	endpoint := memberReflectionAddress(offer.Endpoint)
	if socket == nil || !memberReflectionPublic(endpoint) || offer.Token == ([32]byte{}) {
		return errors.New("invalid member reflection offer")
	}
	local, ok := socket.LocalAddr().(*net.UDPAddr)
	if !ok || local == nil || !local.AddrPort().IsValid() || local.AddrPort().Addr().Unmap().Is4() != endpoint.Addr().Is4() {
		return errors.New("member reflection address family mismatch")
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return err
	}
	deadline, _ := ctx.Deadline()
	if err := socket.SetWriteDeadline(deadline); err != nil {
		return err
	}
	wake := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(wake)
		_ = socket.SetWriteDeadline(time.Now())
	})
	defer func() {
		if !stop() {
			<-wake
		}
		err = errors.Join(err, socket.SetWriteDeadline(time.Time{}))
	}()
	var random [memberReflectionNonce + memberReflectionPadding]byte
	if _, err := rand.Read(random[:]); err != nil {
		return err
	}
	packet := append(random[:memberReflectionNonce:memberReflectionNonce], memberReflectionTag(offer.Token, random[:memberReflectionNonce])...)
	packet = append(packet, random[memberReflectionNonce:memberReflectionNonce+int(random[memberReflectionNonce+memberReflectionPadding-1])%memberReflectionPadding]...)
	count, err := socket.WriteTo(packet, net.UDPAddrFromAddrPort(endpoint))
	if ctxErr := stunContextError(ctx, deadline); ctxErr != nil {
		return ctxErr
	}
	if err == nil && count != len(packet) {
		return io.ErrShortWrite
	}
	return err
}

func memberReflectionAddress(endpoint netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(endpoint.Addr().Unmap(), endpoint.Port())
}

var memberReflectionSharedIPv4 = netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 64}), 10)

func memberReflectionPublic(endpoint netip.AddrPort) bool {
	addr := endpoint.Addr()
	return endpoint.Port() != 0 && addr.Zone() == "" && addr.IsGlobalUnicast() && !addr.IsPrivate() && !memberReflectionSharedIPv4.Contains(addr)
}

func memberReflectionEarlier(first, second time.Time) time.Time {
	if first.Before(second) {
		return first
	}
	return second
}
