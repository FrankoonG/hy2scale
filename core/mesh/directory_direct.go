package mesh

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	mathrand "math/rand/v2"
	"net"
	"net/netip"
	"slices"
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
	now := time.Now()
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(48 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, key.Public(), key)
	if err != nil {
		return nil, err
	}
	certificate := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	// the listener's configuration; dial takes the client's from it (the
	// Chrome parrot takes no server-side field and no VerifyConnection: the
	// key is pinned in VerifyPeerCertificate, the certificate given by
	// GetClientCertificate, as hysteria's client does)
	return &tls.Config{
		InsecureSkipVerify: true, // Both ends pin the scope-derived ephemeral key, not a DNS identity.
		ClientAuth:         tls.RequireAnyClientCert,
		Certificates:       []tls.Certificate{certificate},
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return &certificate, nil
		},
		NextProtos: []string{"h3"},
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
	config := &tls.Config{
		ServerName:            address.IP.String(),
		InsecureSkipVerify:    true,
		GetClientCertificate:  direct.tls.GetClientCertificate,
		VerifyPeerCertificate: direct.tls.VerifyPeerCertificate,
		NextProtos:            []string{"h3"},
	}
	return direct.transport.Dial(ctx, address, config, directoryClientQUIC())
}

// directoryNudge: what a listener sends towards a dialer to open its own NAT
// for it: shaped as a QUIC stateless reset (a short header and random bytes),
// which a server sends to an unknown connection.
func directoryNudge() []byte {
	nudge := make([]byte, 21+mathrand.N(22))
	rand.Read(nudge)
	nudge[0] = 0x40 | nudge[0]&0x3f
	return nudge
}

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

func openDirectoryLobbyStream(ctx context.Context, connection *quic.Conn, accept bool) (*directoryLobbyStream, error) {
	var stream *quic.Stream
	var err error
	if accept {
		stream, err = connection.AcceptStream(ctx)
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
	if _, err := stream.Write(result.local[:]); err != nil {
		return nil, err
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
