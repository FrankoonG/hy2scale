package mesh

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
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
	cert := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "bing.com"}, Issuer: pkix.Name{CommonName: "bing.com"},
		NotBefore: start, NotAfter: start.AddDate(0, 0, 36500), BasicConstraintsValid: true, IsCA: true}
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
	directoryProofTime   = 1500 * time.Millisecond // a dialer's stream and proof arrive this soon after the handshake
	directoryProofWindow = 5 * time.Minute         // and be this fresh (clocks drift)
	directoryProving     = 16                      // connections a listener waits on for a proof at once
	directoryQueued      = 64                      // and connections waiting (the proof time) for one of those
)

// errDirectoryUnproved: an accepted connection without the scope's proof.
// It is left open, unanswered, to end by idling out: a hysteria server says
// nothing to a request it cannot parse yet and closes nothing.
var errDirectoryUnproved = errors.New("directory peer did not prove the scope")

// serve waits on the listener's connections for the scope's proof, a few at
// once and each for the proof time only (strangers holding connections open
// do not keep a member out), and hands each proved lobby stream to handle,
// which owns its connection. Past the limits a connection is left
// unanswered to idle out.
func (direct *directoryDirect) serve(ctx context.Context, handle func(*directoryLobbyStream)) {
	proving := make(chan struct{}, directoryProving)
	queued := make(chan struct{}, directoryQueued)
	var running sync.WaitGroup
	defer running.Wait()
	for ctx.Err() == nil {
		connection, err := direct.listener.Accept(ctx)
		if err != nil {
			return
		}
		select {
		case queued <- struct{}{}:
		default:
			direct.unanswered(connection, nil, false)
			continue
		}
		running.Go(func() {
			wait := time.NewTimer(directoryProofTime)
			defer wait.Stop()
			select {
			case proving <- struct{}{}:
				<-queued
			case <-wait.C:
				<-queued
				direct.unanswered(connection, nil, false)
				return
			case <-ctx.Done():
				<-queued
				_ = connection.CloseWithError(0, "")
				return
			}
			handshake, cancel := context.WithTimeout(ctx, 5*time.Second)
			room, err := direct.openLobbyStream(handshake, connection, true)
			cancel()
			<-proving
			switch {
			case err == nil:
				handle(room)
			case !errors.Is(err, errDirectoryUnproved):
				_ = connection.CloseWithError(0, "")
			}
		})
	}
}

// unanswered: what a listener does with a connection that has not proved
// the scope: its HTTP/3 control stream (if not sent yet), then the request
// stream read and dropped (an HTTP/3 server skipping what it does not know),
// nothing written and nothing closed until the connection idles out.
func (direct *directoryDirect) unanswered(connection *quic.Conn, stream *quic.Stream, controlSent bool) {
	if !controlSent {
		if control, err := connection.OpenUniStream(); err == nil {
			_, _ = control.Write(directoryControl)
		}
	}
	drain := func(stream *quic.Stream) {
		_ = stream.SetReadDeadline(time.Time{})
		_, _ = io.Copy(io.Discard, stream)
	}
	if stream != nil {
		go drain(stream)
	}
	go func() {
		for {
			next, err := connection.AcceptStream(connection.Context())
			if err != nil {
				return
			}
			go drain(next)
		}
	}()
}

// openLobbyStream opens (or accepts) the connection's lobby stream. The
// listener, pinned by its key, says nothing before the dialer has proved it
// holds the scope: the dialer opens with its tag, a timestamp and an HMAC of
// both under a key derived from the scope (fresh within the proof window,
// each tag once); then the listener answers with its tag. Before that the
// listener has sent only what an HTTP/3 server sends at once (its control
// stream); a connection whose proof is late or wrong is left unanswered
// (errDirectoryUnproved: the caller must not close it).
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
		if err != nil && ctx.Err() == nil {
			direct.unanswered(connection, nil, true)
			return nil, errDirectoryUnproved
		}
	} else {
		stream, err = connection.OpenStreamSync(ctx)
	}
	if err != nil {
		return nil, err
	}
	result := &directoryLobbyStream{connection: connection, stream: stream}
	rand.Read(result.local[:])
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
		var opening [len(Tag{}) + 8 + 32]byte
		_, err := io.ReadFull(stream, opening[:])
		copy(result.peer[:], opening[:16])
		stamp := time.Unix(int64(binary.BigEndian.Uint64(opening[16:24])), 0)
		if err != nil || !hmac.Equal(opening[24:], proof(result.peer, opening[16:24])) ||
			time.Since(stamp).Abs() > directoryProofWindow || !direct.firstProof(result.peer, time.Now()) {
			direct.unanswered(connection, stream, true)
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
