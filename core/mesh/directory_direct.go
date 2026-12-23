package mesh

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	mathrand "math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/FrankoonG/hy2scale/core/punch"
	quic "github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
)

const directoryDirectLimit = 4

type directoryDirect struct {
	socket    net.PacketConn
	mu        sync.Mutex // transport, closed
	transport *quic.Transport
	dialed    bool // transport carried a connection already (dial)
	closed    bool
	listener  *quic.Listener
	tls       *tls.Config
	auth      [32]byte // the scope proof's key (openLobbyStream)
	proofMu   sync.Mutex
	proofs    map[Tag]time.Time // dialers' tags proved lately
	held      directoryHeld
	addresses []netip.AddrPort
	hosts     []netip.AddrPort // the interface addresses, of which addresses holds what fits
	// mapped: STUN servers reported the socket's mapping (the first of
	// addresses, see directoryMappings), last at mappedAt; until then remap
	// asks again, at nextRemap
	mapped     bool
	mappedAt   time.Time
	nextRemap  time.Time
	remapDelay time.Duration
}

// Asking the STUN servers again for a direct opened without a mapping: first
// after remapFirst, then at twice the delay each time, up to remapMax.
const (
	remapFirst = 10 * time.Second
	remapMax   = 5 * time.Minute
	remapFresh = 20 * time.Second // a NAT keeps an unused mapping at least this long
	remapEvery = 30 * time.Minute // a mapping is confirmed this often
)

func (manager *Manager) openDirectoryDirect(ctx context.Context, public *publicTransport, scope DHTScope, allowLoopback, listen bool) (*directoryDirect, error) {
	var socket net.PacketConn
	var err error
	if custom := manager.directPacketListener(); custom != nil {
		socket, err = custom()
	} else {
		socket, err = punch.DefaultListen("udp4", net.IPv4zero, 0)
	}
	if err != nil {
		return nil, err
	}
	if socket == nil {
		return nil, net.ErrClosed
	}
	direct := &directoryDirect{socket: socket}
	defer func() {
		if direct.transport == nil || listen && direct.listener == nil {
			direct.close()
		}
	}()
	local, ok := socket.LocalAddr().(*net.UDPAddr)
	if !ok || local.Port <= 0 || local.Port > 65535 {
		return nil, errors.New("invalid directory punch socket")
	}
	direct.addresses = public.directoryMappings(ctx, allowLoopback, func(ctx context.Context, server netip.AddrPort) (netip.AddrPort, error) {
		return ProbeSTUN(ctx, socket, server)
	})
	if len(direct.addresses) != 0 {
		direct.mapped, direct.mappedAt = true, time.Now()
	} else {
		direct.remapDelay = remapFirst
		direct.nextRemap = time.Now().Add(remapFirst)
	}
	add := func(ip netip.Addr) {
		address := netip.AddrPortFrom(ip.Unmap(), uint16(local.Port))
		if address.Addr().Is4() && usablePunchAddr(address, allowLoopback) && !slices.Contains(direct.hosts, address) {
			direct.hosts = append(direct.hosts, address)
		}
	}
	if local.IP.IsUnspecified() {
		for _, ip := range directoryHostAddresses(manager, allowLoopback) {
			add(ip)
		}
	} else {
		add(local.AddrPort().Addr())
	}
	direct.setAddresses(direct.addresses)
	if len(direct.addresses) == 0 || ctx.Err() != nil {
		return nil, errors.New("no directory punch candidates")
	}
	seed := scope.derive("direct/transport", scope.Key[:])
	direct.tls, err = directoryTLS(seed)
	direct.auth = directoryAuth(seed)
	clear(seed[:])
	if err != nil {
		return nil, err
	}
	if listen {
		direct.transport = &quic.Transport{Conn: socket}
		direct.listener, err = direct.transport.Listen(direct.tls, directoryServerQUIC())
		if err != nil {
			return nil, err
		}
	} else {
		// a dialing socket carries one connection: Chrome's zero-length
		// source connection id, as hysteria's client
		direct.transport = &quic.Transport{Conn: socket, ConnectionIDGenerator: quic.ZeroLengthConnectionIDGenerator{}}
	}
	return direct, nil
}

// directoryHostAddresses: the interface addresses an exchange publishes, in
// their order.
func directoryHostAddresses(manager *Manager, allowLoopback bool) []netip.Addr {
	var out []netip.Addr
	for _, ip := range punch.OrderHost(punch.InterfaceIPs(0, manager.OwnInterface())) {
		if ip.Is4() && usablePunchAddr(netip.AddrPortFrom(ip, 1), allowLoopback) && len(out) < directoryDirectLimit && !slices.Contains(out, ip) {
			out = append(out, ip)
		}
	}
	return out
}

// stunAgreeBudget: how long after the first answer further servers are asked
// for one that agrees: silent ones in between take stunMappingBudget each.
const stunAgreeBudget = 4 * time.Second

// directoryMappings: the mapping two STUN servers of different operators agree
// on; without such two, what the servers told, at most two addresses. One
// server alone must not name the only address the peer's packets go to.
func (public *publicTransport) directoryMappings(ctx context.Context, allowLoopback bool, probe func(context.Context, netip.AddrPort) (netip.AddrPort, error)) []netip.AddrPort {
	var observed []mappingObservation
	var first time.Time
	for _, endpoint := range public.catalog.stunServers() {
		if ctx.Err() != nil || len(observed) != 0 && time.Since(first) >= stunAgreeBudget {
			break
		}
		mapped, err := public.askSTUN(ctx, endpoint, true, probe)
		if err != nil || !usablePunchAddr(mapped, allowLoopback) {
			continue
		}
		if len(observed) == 0 {
			first = time.Now()
		}
		observed = append(observed, mappingObservation{mapped, "stun/" + publicOperator(publicEndpointHost(endpoint))})
		if agreed := agreedMappings(observed); len(agreed) != 0 {
			if address, err := netip.ParseAddrPort(agreed[0]); err == nil {
				return []netip.AddrPort{address}
			}
		}
	}
	return unagreedMappings(observed)
}

// setAddresses: mapped (the mappings, or none) first, then the interfaces'.
func (direct *directoryDirect) setAddresses(mapped []netip.AddrPort) {
	addresses := slices.Clone(mapped)
	for _, host := range direct.hosts {
		if len(addresses) < directoryDirectLimit && !slices.Contains(addresses, host) {
			addresses = append(addresses, host)
		}
	}
	direct.addresses = addresses
}

// directoryRDNSET: a relative distinguished name (encoded as a SET).
type directoryRDNSET []directoryATV

type directoryATV struct {
	Type  asn1.ObjectIdentifier
	Value string `asn1:"utf8"`
}

// The directory's direct connection is a hysteria connection to look at: the
// client's Initial is stock hysteria's (apernet quic-go's Chrome parrot,
// ALPN h3 as HTTP/3 sets it, hysteria's windows and timeouts, no SNI to an
// IP), the listener answers as a hysteria server does. Both ends pin the
// scope-derived key; nothing names the scope on the wire.
func directoryTLS(seed [32]byte) (*tls.Config, error) {
	// a P-256 key (a Chrome ClientHello offers no Ed25519 signatures; a
	// hysteria server's certificate is ECDSA or RSA), its scalar derived from
	// the seed
	material := sha256.Sum256(append([]byte(domain+"directory-transport/"), seed[:]...))
	var key *ecdsa.PrivateKey
	for {
		var err error
		if key, err = ecdsa.ParseRawPrivateKey(elliptic.P256(), material[:]); err == nil {
			break
		}
		material = sha256.Sum256(material[:])
	}
	clear(material[:])
	// the certificate of hysteria's own quick start (openssl req -x509 ...
	// -subj "/CN=bing.com" -days 36500): a random serial, that subject, a
	// century of validity from some day in the past year
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 159))
	if err != nil {
		return nil, err
	}
	start := time.Now().Add(-time.Duration(mathrand.N(365*24)) * time.Hour).Truncate(time.Second)
	// as openssl encodes it: the CN a UTF8String; subject and authority key
	// identifiers (SHA-1 of the key) and critical CA:TRUE, in that order
	subject, err := asn1.Marshal([]directoryRDNSET{{{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: "bing.com"}}})
	if err != nil {
		return nil, err
	}
	public, err := key.PublicKey.ECDH()
	if err != nil {
		return nil, err
	}
	keyID := sha1.Sum(public.Bytes()) // of the key's point, as openssl's SKID
	skid, _ := asn1.Marshal(keyID[:])
	akid, _ := asn1.Marshal(struct {
		ID []byte `asn1:"optional,tag:0"`
	}{keyID[:]})
	constraints, _ := asn1.Marshal(struct{ CA bool }{true})
	cert := &x509.Certificate{SerialNumber: serial, RawSubject: subject,
		NotBefore: start, NotAfter: start.AddDate(0, 0, 36500),
		ExtraExtensions: []pkix.Extension{
			{Id: asn1.ObjectIdentifier{2, 5, 29, 14}, Value: skid},
			{Id: asn1.ObjectIdentifier{2, 5, 29, 35}, Value: akid},
			{Id: asn1.ObjectIdentifier{2, 5, 29, 19}, Critical: true, Value: constraints},
		}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, key.Public(), key)
	if err != nil {
		return nil, err
	}
	certificate := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	// the listener's configuration; dial takes the client's from it. No
	// client certificate (a hysteria server asks for none): the dialer pins
	// the listener's key (VerifyPeerCertificate: the Chrome parrot takes no
	// VerifyConnection), and proves the scope inside the connection
	// (openLobbyStream), as hysteria's client authenticates after the
	// handshake
	return &tls.Config{
		InsecureSkipVerify: true, // the dialer pins the scope-derived key, not a DNS identity
		Certificates:       []tls.Certificate{certificate},
		NextProtos:         []string{"h3"},
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("no directory transport certificate")
			}
			peer, err := x509.ParseCertificate(raw[0])
			if err != nil {
				return err
			}
			public, ok := peer.PublicKey.(*ecdsa.PublicKey)
			if !ok || !public.Equal(&key.PublicKey) {
				return errors.New("incorrect directory transport key")
			}
			return nil
		},
	}, nil
}

// directoryClientQUIC: hysteria's client QUIC configuration (core/client),
// with HTTP/3's (one version, no incoming bidirectional streams).
func directoryClientQUIC() *quic.Config {
	return &quic.Config{
		InitialStreamReceiveWindow: 8 << 20, MaxStreamReceiveWindow: 8 << 20,
		InitialConnectionReceiveWindow: 20 << 20, MaxConnectionReceiveWindow: 20 << 20,
		MaxIdleTimeout: 30 * time.Second, KeepAlivePeriod: 10 * time.Second, HandshakeIdleTimeout: 3 * time.Second,
		EnableDatagrams: true, MaxDatagramFrameSize: 1200, OmitMaxDatagramFrameSize: true,
		DisablePathManager: true, ChromeParrot: true,
		MaxIncomingStreams: -1, Versions: []quic.Version{quic.SupportedVersions()[0]},
	}
}

// directoryServerQUIC: hysteria's server QUIC configuration (core/server).
func directoryServerQUIC() *quic.Config {
	return &quic.Config{
		InitialStreamReceiveWindow: 8 << 20, MaxStreamReceiveWindow: 8 << 20,
		InitialConnectionReceiveWindow: 20 << 20, MaxConnectionReceiveWindow: 20 << 20,
		MaxIdleTimeout: 30 * time.Second, MaxIncomingStreams: 1024, HandshakeIdleTimeout: 3 * time.Second,
		EnableDatagrams: true, MaxDatagramFrameSize: 1200, AssumePeerMaxDatagramFrameSize: 1200,
		DisablePathManager: true,
	}
}

// remap asks the STUN servers again, through the transport, when the direct
// was opened without a mapping (no answer then, or no server's name resolved
// within its budget), or when the one it has is due to be confirmed. Without
// it the candidates are only interface addresses for as long as the direct
// lasts (an invitation's exchange: the rest of the day), and a peer behind
// another NAT never reaches them. Called from the goroutine that publishes the
// candidates, before it publishes them; true when they changed.
func (direct *directoryDirect) remap(ctx context.Context, public *publicTransport, allowLoopback bool) bool {
	now := time.Now()
	if direct.mapped && now.Sub(direct.mappedAt) < remapEvery || now.Before(direct.nextRemap) {
		return false
	}
	direct.remapDelay = min(max(2*direct.remapDelay, remapFirst), remapMax)
	direct.nextRemap = now.Add(direct.remapDelay)
	mapped := public.directoryMappings(ctx, allowLoopback, direct.probeSTUN)
	if len(mapped) == 0 {
		return false
	}
	before := direct.addresses
	direct.mapped, direct.mappedAt, direct.remapDelay, direct.nextRemap = true, time.Now(), 0, time.Time{}
	direct.setAddresses(mapped)
	return !slices.Equal(before, direct.addresses)
}

// recheck is remap for when the peer's candidates changed: it is about to use
// this side's mapping, which a NAT has dropped by now if nothing used it.
func (direct *directoryDirect) recheck(ctx context.Context, public *publicTransport, allowLoopback bool) bool {
	if direct.mapped && time.Since(direct.mappedAt) >= remapFresh {
		direct.mappedAt = time.Time{}
	}
	return direct.remap(ctx, public, allowLoopback)
}

// probeSTUN is ProbeSTUN through the transport that owns the socket: the
// request goes out with WriteTo, the answer comes back among the packets QUIC
// does not take (a STUN message's first two bits are zero).
func (direct *directoryDirect) probeSTUN(ctx context.Context, server netip.AddrPort) (netip.AddrPort, error) {
	server = netip.AddrPortFrom(server.Addr().Unmap(), server.Port())
	if server.Port() == 0 || !stunUsableIP(server.Addr()) {
		return netip.AddrPort{}, errors.New("invalid STUN reflector")
	}
	var request [stunHeaderSize]byte
	binary.BigEndian.PutUint16(request[:], stunBindingRequest)
	binary.BigEndian.PutUint32(request[4:], stunCookie)
	if _, err := rand.Read(request[8:]); err != nil {
		return netip.AddrPort{}, err
	}
	destination := net.UDPAddrFromAddrPort(server)
	packet := make([]byte, stunMaxMessage)
	started := time.Now()
	for _, wait := range [...]time.Duration{500 * time.Millisecond, 1500 * time.Millisecond, stunProbeTimeout} {
		if err := ctx.Err(); err != nil {
			return netip.AddrPort{}, err
		}
		if _, err := direct.transport.WriteTo(request[:], destination); err != nil {
			return netip.AddrPort{}, err
		}
		read, stop := context.WithDeadline(ctx, started.Add(wait))
		for read.Err() == nil {
			size, source, err := direct.transport.ReadNonQUICPacket(read, packet)
			if err != nil {
				break
			}
			if addr, ok := source.(*net.UDPAddr); !ok || addr.AddrPort().Addr().Unmap() != server.Addr() || addr.AddrPort().Port() != server.Port() {
				continue
			}
			if mapped := stunMappedAddress(packet[:size], request[:], server.Addr().Is4()); mapped.IsValid() {
				stop()
				return mapped, nil
			}
		}
		stop()
	}
	if err := ctx.Err(); err != nil {
		return netip.AddrPort{}, err
	}
	return netip.AddrPort{}, context.DeadlineExceeded
}

// freshTransport: the dialing socket's transport for one connection. All
// connections of one transport share the zero-length connection id, and
// quic-go drops that id's handler some time after a connection has closed or
// failed: one dialed right after it on the same transport went deaf (a mapped
// address failing at once, then the LAN's).
func (direct *directoryDirect) freshTransport() (*quic.Transport, error) {
	direct.mu.Lock()
	defer direct.mu.Unlock()
	if direct.closed {
		return nil, net.ErrClosed
	}
	if direct.dialed {
		_ = direct.transport.Close() // the socket stays open
		direct.transport = &quic.Transport{Conn: direct.socket, ConnectionIDGenerator: quic.ZeroLengthConnectionIDGenerator{}}
	}
	direct.dialed = true
	return direct.transport, nil
}

// dial: the directory's direct connection to address (its IP as the server
// name: Go sends no SNI for it, as a hysteria client to an IP).
func (direct *directoryDirect) dial(ctx context.Context, address *net.UDPAddr) (*quic.Conn, error) {
	transport, err := direct.freshTransport()
	if err != nil {
		return nil, err
	}
	return transport.Dial(ctx, address, directoryClientTLS(direct.tls, address), directoryClientQUIC())
}

func directoryClientTLS(base *tls.Config, address *net.UDPAddr) *tls.Config {
	return &tls.Config{
		ServerName:            address.IP.String(),
		InsecureSkipVerify:    true,
		VerifyPeerCertificate: base.VerifyPeerCertificate,
		NextProtos:            []string{"h3"},
	}
}

// nudge: what a listener sends towards a dialer to open its own NAT for it:
// a stock hysteria client Initial of its own (a QUIC client starting a
// connection to that address), made by a throwaway dial on a socket that
// only keeps the first datagram.
func (direct *directoryDirect) nudge(address *net.UDPAddr) {
	capture := &initialCapture{first: make(chan []byte, 1), done: make(chan struct{})}
	transport := &quic.Transport{Conn: capture, ConnectionIDGenerator: quic.ZeroLengthConnectionIDGenerator{}}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	go func() {
		_, _ = transport.Dial(ctx, address, directoryClientTLS(direct.tls, address), directoryClientQUIC())
	}()
	var initial []byte
	select {
	case initial = <-capture.first:
	case <-ctx.Done():
	}
	cancel()
	_ = capture.Close() // ends the transport's read loop first
	_ = transport.Close()
	if initial != nil {
		_, _ = direct.transport.WriteTo(initial, address)
	}
}

// initialCapture: a socket that keeps the first datagram written to it and
// sends nothing.
type initialCapture struct {
	first chan []byte
	done  chan struct{}
	once  sync.Once
}

func (capture *initialCapture) WriteTo(data []byte, _ net.Addr) (int, error) {
	select {
	case capture.first <- bytes.Clone(data):
	default:
	}
	return len(data), nil
}

func (capture *initialCapture) ReadFrom([]byte) (int, net.Addr, error) {
	<-capture.done
	return 0, nil, net.ErrClosed
}

func (capture *initialCapture) Close() error {
	capture.once.Do(func() { close(capture.done) })
	return nil
}

func (capture *initialCapture) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4zero}
}

func (capture *initialCapture) SetDeadline(time.Time) error      { return nil }
func (capture *initialCapture) SetReadDeadline(time.Time) error  { return nil }
func (capture *initialCapture) SetWriteDeadline(time.Time) error { return nil }

// DirectoryDirectProbe dials peer from socket as the directory's direct
// connection does, with a throwaway key (tests compare its Initial with
// stock hysteria's).
func DirectoryDirectProbe(ctx context.Context, socket net.PacketConn, peer *net.UDPAddr) error {
	var seed [32]byte
	rand.Read(seed[:])
	config, err := directoryTLS(seed)
	if err != nil {
		return err
	}
	direct := &directoryDirect{socket: socket, tls: config, transport: &quic.Transport{Conn: socket, ConnectionIDGenerator: quic.ZeroLengthConnectionIDGenerator{}}}
	defer direct.transport.Close()
	connection, err := direct.dial(ctx, peer)
	if err == nil {
		_ = connection.CloseWithError(0, "")
	}
	return err
}

// DirectoryDirectListen serves socket as a directory listener of the scope
// whose transport seed is seed does, until ctx ends (tests probe it).
func DirectoryDirectListen(ctx context.Context, socket net.PacketConn, seed [32]byte) error {
	config, err := directoryTLS(seed)
	if err != nil {
		return err
	}
	direct := &directoryDirect{socket: socket, tls: config, auth: directoryAuth(seed), transport: &quic.Transport{Conn: socket}}
	defer direct.transport.Close()
	if direct.listener, err = direct.transport.Listen(direct.tls, directoryServerQUIC()); err != nil {
		return err
	}
	direct.serve(ctx, func(room *directoryLobbyStream) {
		select { // the dialer closes it
		case <-room.connection.Context().Done():
		case <-ctx.Done():
		}
		_ = room.Close()
	})
	return nil
}

// DirectoryDirectMeet dials peer from socket as a member of the scope whose
// transport seed is seed does, and proves the scope (tests).
func DirectoryDirectMeet(ctx context.Context, socket net.PacketConn, peer *net.UDPAddr, seed [32]byte) error {
	config, err := directoryTLS(seed)
	if err != nil {
		return err
	}
	direct := &directoryDirect{socket: socket, tls: config, auth: directoryAuth(seed), transport: &quic.Transport{Conn: socket, ConnectionIDGenerator: quic.ZeroLengthConnectionIDGenerator{}}}
	defer direct.transport.Close()
	connection, err := direct.dial(ctx, peer)
	if err != nil {
		return err
	}
	room, err := direct.openLobbyStream(ctx, connection, false)
	if err != nil {
		_ = connection.CloseWithError(0, "")
		return err
	}
	return room.Close()
}

func directoryAuth(seed [32]byte) [32]byte {
	return sha256.Sum256(append([]byte(domain+"directory-auth/"), seed[:]...))
}

func (direct *directoryDirect) close() {
	direct.mu.Lock()
	defer direct.mu.Unlock()
	direct.closed = true
	if direct.transport != nil {
		_ = direct.transport.Close()
	}
	_ = direct.socket.Close()
}

type directoryLobbyStream struct {
	connection *quic.Conn
	stream     *quic.Stream
	local      Tag
	peer       Tag
}

const (
	directoryProofTime     = 500 * time.Millisecond // a dialer's auth request arrives about this soon after the handshake
	directoryProofWindow   = 5 * time.Minute        // its proof is this fresh (clocks drift)
	directoryHeldLimit     = 256                    // unproved connections a listener keeps
	directoryHeldPerSource = 16                     // of them from one address, past their proof time
	directoryHeldProving   = directoryHeldLimit / 2 // of them from one address or network, still in it
	directoryHeldCloseCode = 0x100                  // H3_NO_ERROR, as an HTTP/3 server closing a connection
	directoryProofSize     = len(Tag{}) + 8 + 32
)

// directoryHeld: the listener's unproved connections, oldest first; past the
// limits (overall, per source, per network of sources) one is closed. The
// per-source and per-network limits close connections past their proof
// time first (strangers, held only as a server would); one still within it
// is closed for its source or network only past directoryHeldProving, so
// members sharing an address with a flooder (a CGNAT) are not closed while
// they prove unless the flood opens directoryHeldProving connections within
// one proof time. A proved connection is no longer held at all.
type directoryHeld struct {
	mu        sync.Mutex
	order     []*directoryHeldConn
	source    map[netip.Addr]int
	aggregate map[netip.Addr]int
}

type directoryHeldConn struct {
	close     func() // closes the connection
	source    netip.Addr
	aggregate netip.Addr
	accepted  time.Time
	gone      bool
}

// directoryHeldPerAggregate: unproved connections from one network of
// sources (an IPv4 /24, an IPv6 /48: one site's many /64s, a host's /56)
const directoryHeldPerAggregate = 64

// directoryAggregate: the network a source belongs to.
func directoryAggregate(ip netip.Addr) netip.Addr {
	ip = ip.Unmap()
	if ip.Is6() {
		return netip.PrefixFrom(ip, 48).Masked().Addr()
	}
	return netip.PrefixFrom(ip, 24).Masked().Addr()
}

// directorySource: what counts as one source: an IPv4 address, an IPv6 /64
// (one host's addresses rotate within it).
func directorySource(ip netip.Addr) netip.Addr {
	ip = ip.Unmap()
	if ip.Is6() {
		ip = netip.PrefixFrom(ip, 64).Masked().Addr()
	}
	return ip
}

func (held *directoryHeld) addConn(connection *quic.Conn) *directoryHeldConn {
	var ip netip.Addr
	if address, ok := connection.RemoteAddr().(*net.UDPAddr); ok {
		ip = address.AddrPort().Addr()
	}
	return held.add(ip, time.Now(), func() { _ = connection.CloseWithError(directoryHeldCloseCode, "") })
}

func (held *directoryHeld) add(ip netip.Addr, now time.Time, close func()) *directoryHeldConn {
	entry := &directoryHeldConn{close: close, source: directorySource(ip), aggregate: directoryAggregate(ip), accepted: now}
	source, aggregate := entry.source, entry.aggregate
	var evict []func()
	held.mu.Lock()
	if held.source == nil {
		held.source, held.aggregate = make(map[netip.Addr]int), make(map[netip.Addr]int)
	}
	if held.source[source] >= directoryHeldPerSource {
		if old := held.oldestLocked(now, func(old *directoryHeldConn) bool { return old.source == source }, held.source[source]); old != nil {
			evict = append(evict, held.removeLocked(old))
		}
	}
	if len(evict) == 0 && held.aggregate[aggregate] >= directoryHeldPerAggregate {
		if old := held.oldestLocked(now, func(old *directoryHeldConn) bool { return old.aggregate == aggregate }, held.aggregate[aggregate]); old != nil {
			evict = append(evict, held.removeLocked(old))
		}
	}
	if len(held.order) >= directoryHeldLimit {
		evict = append(evict, held.removeLocked(held.victimLocked(now)))
	}
	held.order = append(held.order, entry)
	held.source[source]++
	held.aggregate[aggregate]++
	held.mu.Unlock()
	for _, close := range evict {
		close()
	}
	return entry
}

// DirectoryHeldForTest drives a directory listener's admission of
// unproved connections with synthetic sources and times (test only):
// Admit returns the ids of the connections it closed to make room; Prove
// takes one out as proved.
type DirectoryHeldForTest struct {
	held    directoryHeld
	entries map[int]*directoryHeldConn
	closed  []int
}

func NewDirectoryHeldForTest() *DirectoryHeldForTest {
	return &DirectoryHeldForTest{entries: make(map[int]*directoryHeldConn)}
}

func (test *DirectoryHeldForTest) Admit(id int, source netip.Addr, at time.Time) []int {
	test.closed = nil
	test.entries[id] = test.held.add(source, at, func() { test.closed = append(test.closed, id) })
	return test.closed
}

func (test *DirectoryHeldForTest) Prove(id int) {
	if entry, ok := test.entries[id]; ok {
		test.held.remove(entry)
	}
}

// oldestLocked: the oldest connection that matches and is past its proof
// time; when none is, the oldest that matches if count (theirs) has reached
// directoryHeldProving; else nil.
func (held *directoryHeld) oldestLocked(now time.Time, match func(*directoryHeldConn) bool, count int) *directoryHeldConn {
	var first *directoryHeldConn
	for _, old := range held.order {
		if !match(old) {
			continue
		}
		if now.Sub(old.accepted) > directoryProofTime {
			return old
		}
		if first == nil {
			first = old
		}
	}
	if count >= directoryHeldProving {
		return first
	}
	return nil
}

// victimLocked: the connection to close when the listener is full: the
// oldest whose proof time is over (a stranger, held only as a server would);
// when every one is still within it, the oldest from the network of sources
// holding the most (then the source holding the most), so a member's
// connection still proving is not the one closed for a flood from one site.
func (held *directoryHeld) victimLocked(now time.Time) *directoryHeldConn {
	if first := held.order[0]; now.Sub(first.accepted) > directoryProofTime {
		return first
	}
	var victim *directoryHeldConn
	for _, entry := range held.order {
		if victim == nil {
			victim = entry
			continue
		}
		a, b := held.aggregate[entry.aggregate], held.aggregate[victim.aggregate]
		if a > b || a == b && held.source[entry.source] > held.source[victim.source] {
			victim = entry
		}
	}
	return victim
}

func (held *directoryHeld) remove(entry *directoryHeldConn) {
	held.mu.Lock()
	held.removeLocked(entry)
	held.mu.Unlock()
}

func (held *directoryHeld) removeLocked(entry *directoryHeldConn) func() {
	if entry.gone {
		return func() {}
	}
	entry.gone = true
	if i := slices.Index(held.order, entry); i >= 0 {
		held.order = append(held.order[:i], held.order[i+1:]...)
	}
	if held.source[entry.source]--; held.source[entry.source] <= 0 {
		delete(held.source, entry.source)
	}
	if held.aggregate[entry.aggregate]--; held.aggregate[entry.aggregate] <= 0 {
		delete(held.aggregate, entry.aggregate)
	}
	return entry.close
}

// serve answers each of the listener's connections as a hysteria server
// does (directoryConnection) and hands each proved lobby stream to handle,
// which owns its connection. Unproved connections are kept, within the held
// limits, until they idle out.
func (direct *directoryDirect) serve(ctx context.Context, handle func(*directoryLobbyStream)) {
	var running sync.WaitGroup
	defer running.Wait()
	for ctx.Err() == nil {
		connection, err := direct.listener.Accept(ctx)
		if err != nil {
			return
		}
		served := &directoryConnection{direct: direct, connection: connection, entry: direct.held.addConn(connection), handle: handle, running: &running}
		stop := context.AfterFunc(ctx, func() { _ = connection.CloseWithError(0, "") })
		running.Go(func() {
			defer stop()
			server := http3.Server{Handler: served, StreamDispatcher: served.dispatch}
			_ = server.ServeQUICConn(connection)
			direct.held.remove(served.entry)
		})
	}
}

// openLobbyStream proves the scope to the listener and opens the lobby
// stream, as a hysteria client authenticates and opens a TCP stream: an
// HTTP/3 POST to https://hysteria/auth whose Hysteria-Auth header carries
// the proof (the dialer's tag, a timestamp and an HMAC of both under a key
// derived from the scope), answered 233; then a stream of a TCP request's
// frame type, answered as one, after which the listener sends its tag.
func (direct *directoryDirect) openLobbyStream(ctx context.Context, connection *quic.Conn, accept bool) (*directoryLobbyStream, error) {
	if accept {
		return nil, errors.New("a directory listener's lobby streams come from serve")
	}
	result := &directoryLobbyStream{connection: connection}
	rand.Read(result.local[:])
	stamp := binary.BigEndian.AppendUint64(nil, uint64(time.Now().Unix()))
	proof := append(append(append([]byte(nil), result.local[:]...), stamp...), direct.proof(result.local, stamp)...)
	transport := &http3.Transport{Dial: func(context.Context, string, *tls.Config, *quic.Config) (*quic.Conn, error) {
		return connection, nil
	}}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+directoryAuthHost+directoryAuthPath, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Hysteria-Auth", base64.StdEncoding.EncodeToString(proof))
	request.Header.Set("Hysteria-CC-RX", "0")
	request.Header.Set("Hysteria-Padding", directoryPadding(256, 2048))
	response, err := transport.RoundTrip(request)
	if err != nil {
		return nil, err
	}
	_ = response.Body.Close()
	if response.StatusCode != directoryAuthOK {
		return nil, errors.New("directory listener did not take the scope proof")
	}
	stream, err := connection.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	result.stream = stream
	deadline, _ := ctx.Deadline()
	_ = stream.SetDeadline(deadline)
	address, padding := "lobby:0", directoryPadding(64, 512)
	opening := quicVarint(nil, directoryTCPRequest)
	opening = append(quicVarint(opening, uint64(len(address))), address...)
	opening = append(quicVarint(opening, uint64(len(padding))), padding...)
	if _, err := stream.Write(opening); err != nil {
		return nil, err
	}
	// the TCP response: status, message, padding; then the listener's tag
	var status [1]byte
	if _, err := io.ReadFull(stream, status[:]); err != nil || status[0] != 0 {
		return nil, errors.New("directory listener refused the lobby stream")
	}
	for _, limit := range []uint64{2048, 4096} {
		length, rest, err := readQuicVarint(stream, nil)
		if err != nil || length > limit || len(rest) != 0 {
			return nil, errors.New("invalid directory lobby response")
		}
		if _, err := io.CopyN(io.Discard, stream, int64(length)); err != nil {
			return nil, err
		}
	}
	if _, err := io.ReadFull(stream, result.peer[:]); err != nil {
		return nil, err
	}
	_ = stream.SetDeadline(time.Time{})
	if result.peer == (Tag{}) || result.peer == result.local {
		return nil, errors.New("invalid directory stream peer tag")
	}
	return result, nil
}

// proof: the HMAC of a dialer's tag and timestamp under the scope's key.
func (direct *directoryDirect) proof(dialer Tag, stamp []byte) []byte {
	mac := hmac.New(sha256.New, direct.auth[:])
	mac.Write(dialer[:])
	mac.Write(stamp)
	return mac.Sum(nil)
}

// checkProof: value (a Hysteria-Auth header) proves the scope, fresh and
// first seen; the dialer's tag.
func (direct *directoryDirect) checkProof(value string) (Tag, bool) {
	proof, err := base64.StdEncoding.DecodeString(value)
	if err != nil || len(proof) != directoryProofSize {
		return Tag{}, false
	}
	tag := Tag(proof[:16])
	stamp := time.Unix(int64(binary.BigEndian.Uint64(proof[16:24])), 0)
	if !hmac.Equal(proof[24:], direct.proof(tag, proof[16:24])) || time.Since(stamp).Abs() > directoryProofWindow || !direct.firstProof(tag, time.Now()) {
		return Tag{}, false
	}
	return tag, true
}

// firstProof: a dialer's tag not proved before within the proof window (a
// proof cannot be replayed).
func (direct *directoryDirect) firstProof(tag Tag, now time.Time) bool {
	direct.proofMu.Lock()
	defer direct.proofMu.Unlock()
	if direct.proofs == nil {
		direct.proofs = make(map[Tag]time.Time)
	}
	for seen, at := range direct.proofs {
		if now.Sub(at) > 2*directoryProofWindow {
			delete(direct.proofs, seen)
		}
	}
	if _, seen := direct.proofs[tag]; seen || len(direct.proofs) >= 4096 {
		return false
	}
	direct.proofs[tag] = now
	return true
}

func (room *directoryLobbyStream) Tag() Tag     { return room.local }
func (room *directoryLobbyStream) Close() error { return room.connection.CloseWithError(0, "") }

func (room *directoryLobbyStream) Send(ctx context.Context, to Tag, body []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if to != (Tag{}) && to != room.peer {
		return ErrRoomRecipientNotFound
	}
	if len(body) == 0 || len(body) > MemoryRoomMaxFrameSize {
		return ErrRoomFrameTooLarge
	}
	var frame [3]byte
	if to == room.peer {
		frame[0] = 1
	}
	binary.BigEndian.PutUint16(frame[1:], uint16(len(body)))
	_ = room.stream.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := room.stream.Write(append(frame[:], body...))
	return err
}

func (room *directoryLobbyStream) Receive(ctx context.Context) (Frame, error) {
	if err := ctx.Err(); err != nil {
		return Frame{}, err
	}
	var header [3]byte
	if _, err := io.ReadFull(room.stream, header[:]); err != nil {
		return Frame{}, err
	}
	size := int(binary.BigEndian.Uint16(header[1:]))
	if header[0] > 1 || size == 0 || size > MemoryRoomMaxFrameSize {
		return Frame{}, ErrRoomFrameTooLarge
	}
	frame := Frame{Sender: room.peer, Body: make([]byte, size)}
	_, err := io.ReadFull(room.stream, frame.Body)
	return frame, err
}
