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
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	mathrand "math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/FrankoonG/hy2scale/core/punch"
	quic "github.com/apernet/quic-go"
)

const directoryDirectLimit = 4

type directoryDirect struct {
	socket    net.PacketConn
	transport *quic.Transport
	listener  *quic.Listener
	tls       *tls.Config
	auth      [32]byte // the scope proof's key (openLobbyStream)
	proofMu   sync.Mutex
	proofs    map[Tag]time.Time // dialers' tags proved lately
	held      directoryHeld
	addresses []netip.AddrPort
}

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
	for _, endpoint := range public.catalog.ActiveEndpoints() {
		if endpoint.Kind != PublicSTUN || ctx.Err() != nil {
			continue
		}
		mapped, err := discoverPublicMapping(ctx, socket, endpoint.Address, true)
		if err == nil && usablePunchAddr(mapped, allowLoopback) {
			direct.addresses = append(direct.addresses, mapped)
			break
		}
	}
	add := func(ip netip.Addr) {
		address := netip.AddrPortFrom(ip.Unmap(), uint16(local.Port))
		if len(direct.addresses) < directoryDirectLimit && address.Addr().Is4() && usablePunchAddr(address, allowLoopback) && !slices.Contains(direct.addresses, address) {
			direct.addresses = append(direct.addresses, address)
		}
	}
	if local.IP.IsUnspecified() {
		if addresses, err := net.InterfaceAddrs(); err == nil {
			for _, address := range addresses {
				if prefix, err := netip.ParsePrefix(address.String()); err == nil {
					add(prefix.Addr())
				}
			}
		}
	} else {
		add(local.AddrPort().Addr())
	}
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

// dial: the directory's direct connection to address (its IP as the server
// name: Go sends no SNI for it, as a hysteria client to an IP).
func (direct *directoryDirect) dial(ctx context.Context, address *net.UDPAddr) (*quic.Conn, error) {
	return direct.transport.Dial(ctx, address, directoryClientTLS(direct.tls, address), directoryClientQUIC())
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

// directoryControl: the control stream a hysteria server's HTTP/3 opens at
// once: stream type 0, SETTINGS (max field section size 1 MiB, extended
// CONNECT on).
var directoryControl = []byte{0x00, 0x04, 0x07, 0x06, 0x80, 0x10, 0x00, 0x00, 0x08, 0x01}

const (
	directoryProofTime      = 500 * time.Millisecond // a dialer's proof (its first bytes) arrives this soon after the handshake
	directoryProofWindow    = 5 * time.Minute        // and is this fresh (clocks drift)
	directoryHeldLimit      = 256                    // unproved connections a listener keeps
	directoryHeldPerSource  = 16                     // of them from one address
	directoryHeldCloseCode  = 0x100                  // H3_NO_ERROR, as an HTTP/3 server closing a connection
	directoryProofOpeningSz = len(Tag{}) + 8 + 32
)

// errDirectoryUnproved: an accepted connection without the scope's proof.
// It is kept, answered as a hysteria server answers a stranger, until it
// idles out or the listener needs the room (the caller must not close it).
var errDirectoryUnproved = errors.New("directory peer did not prove the scope")

// directoryHeld: the listener's unproved connections, oldest first; past the
// limits (overall, per source, per network of sources) one is closed.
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
		for _, old := range held.order {
			if old.source == source {
				evict = append(evict, held.removeLocked(old))
				break
			}
		}
	} else if held.aggregate[aggregate] >= directoryHeldPerAggregate {
		for _, old := range held.order {
			if old.aggregate == aggregate {
				evict = append(evict, held.removeLocked(old))
				break
			}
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

// serve reads each of the listener's connections for the scope's proof (its
// first bytes, due within the proof time) and hands each proved lobby
// stream to handle, which owns its connection. Unproved connections are kept
// as a hysteria server keeps them, within the held limits.
func (direct *directoryDirect) serve(ctx context.Context, handle func(*directoryLobbyStream)) {
	var running sync.WaitGroup
	defer running.Wait()
	for ctx.Err() == nil {
		connection, err := direct.listener.Accept(ctx)
		if err != nil {
			return
		}
		entry := direct.held.addConn(connection)
		running.Go(func() {
			handshake, cancel := context.WithTimeout(ctx, 5*time.Second)
			room, err := direct.openLobbyStream(handshake, connection, true)
			cancel()
			if errors.Is(err, errDirectoryUnproved) {
				go func() {
					<-connection.Context().Done()
					direct.held.remove(entry)
				}()
				return
			}
			direct.held.remove(entry)
			if err != nil {
				_ = connection.CloseWithError(0, "")
				return
			}
			handle(room)
		})
	}
}

// unanswered: what a listener does with a connection that has not proved
// the scope: what an HTTP/3 server (a hysteria server's) does with requests
// it has no handler for: each request stream's frames skipped until a
// request, answered 404; nothing closed. read is what was taken from stream
// already.
func (direct *directoryDirect) unanswered(connection *quic.Conn, stream *quic.Stream, read []byte) {
	if stream != nil {
		go answerStream(stream, read)
	}
	go func() {
		for {
			next, err := connection.AcceptStream(connection.Context())
			if err != nil {
				return
			}
			go answerStream(next, nil)
		}
	}()
}

// openLobbyStream opens (or accepts) the connection's lobby stream. The
// listener, pinned by its key, says nothing before the dialer has proved it
// holds the scope: the dialer opens with its tag, a timestamp and an HMAC of
// both under a key derived from the scope (fresh within the proof window,
// each tag once); then the listener answers with its tag. Before that the
// listener has sent only what an HTTP/3 server sends at once (its control
// stream); a connection whose proof is late or wrong is answered as a
// stranger (errDirectoryUnproved: the caller must not close it).
func (direct *directoryDirect) openLobbyStream(ctx context.Context, connection *quic.Conn, accept bool) (*directoryLobbyStream, error) {
	if accept {
		if control, err := connection.OpenUniStream(); err == nil {
			_, _ = control.Write(directoryControl)
		}
	}
	var stream *quic.Stream
	var err error
	proofBy := time.Now().Add(directoryProofTime)
	if accept {
		proofCtx, cancel := context.WithDeadline(ctx, proofBy)
		stream, err = connection.AcceptStream(proofCtx)
		cancel()
		if err != nil && ctx.Err() == nil && connection.Context().Err() == nil {
			direct.unanswered(connection, nil, nil)
			return nil, errDirectoryUnproved
		}
	} else {
		stream, err = connection.OpenStreamSync(ctx)
	}
	if err != nil {
		return nil, err
	}
	result := &directoryLobbyStream{connection: connection, stream: stream}
	for {
		// a dialer's opening never reads as an HTTP/3 request
		rand.Read(result.local[:])
		if accept || !directoryHTTP3Request(result.local[:]) {
			break
		}
	}
	deadline, _ := ctx.Deadline()
	_ = stream.SetDeadline(deadline)
	proof := func(dialer Tag, stamp []byte) []byte {
		mac := hmac.New(sha256.New, direct.auth[:])
		mac.Write(dialer[:])
		mac.Write(stamp)
		return mac.Sum(nil)
	}
	if accept {
		_ = stream.SetReadDeadline(proofBy)
		opening := make([]byte, 0, directoryProofOpeningSz)
		var err error
		for len(opening) < directoryProofOpeningSz && err == nil && !directoryHTTP3Request(opening) {
			var n int
			n, err = stream.Read(opening[len(opening):directoryProofOpeningSz])
			opening = opening[:len(opening)+n]
		}
		if len(opening) < directoryProofOpeningSz || directoryHTTP3Request(opening) {
			if connection.Context().Err() != nil {
				return nil, connection.Context().Err()
			}
			direct.unanswered(connection, stream, opening)
			return nil, errDirectoryUnproved
		}
		copy(result.peer[:], opening[:16])
		stamp := time.Unix(int64(binary.BigEndian.Uint64(opening[16:24])), 0)
		if !hmac.Equal(opening[24:], proof(result.peer, opening[16:24])) ||
			time.Since(stamp).Abs() > directoryProofWindow || !direct.firstProof(result.peer, time.Now()) {
			direct.unanswered(connection, stream, opening)
			return nil, errDirectoryUnproved
		}
		_ = stream.SetDeadline(deadline)
		if _, err := stream.Write(result.local[:]); err != nil {
			return nil, err
		}
	} else {
		stamp := binary.BigEndian.AppendUint64(nil, uint64(time.Now().Unix()))
		opening := append(append(append([]byte(nil), result.local[:]...), stamp...), proof(result.local, stamp)...)
		if _, err := stream.Write(opening); err != nil {
			return nil, err
		}
		if _, err := io.ReadFull(stream, result.peer[:]); err != nil {
			return nil, err
		}
	}
	_ = stream.SetDeadline(time.Time{})
	if result.peer == (Tag{}) || result.peer == result.local {
		return nil, errors.New("invalid directory stream peer tag")
	}
	return result, nil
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
