package mesh

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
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
	quic      *quic.Config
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
	key := ed25519.NewKeyFromSeed(seed[:])
	clear(seed[:])
	topic := scope.derive("direct/alpn", scope.Key[:])
	now := time.Now()
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(48 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, key.Public(), key)
	if err != nil {
		return nil, err
	}
	direct.tls = &tls.Config{
		InsecureSkipVerify: true, // Both ends pin the scope-derived ephemeral key, not a DNS identity.
		ClientAuth:         tls.RequireAnyClientCert,
		Certificates:       []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:         []string{hex.EncodeToString(topic[:16])},
		VerifyConnection: func(state tls.ConnectionState) error {
			if !slices.Equal(peerPublic(state), ed25519.PublicKey(key[ed25519.SeedSize:])) {
				return errors.New("incorrect directory transport key")
			}
			return nil
		},
	}
	direct.quic = &quic.Config{MaxIncomingStreams: 1, MaxIncomingUniStreams: -1, HandshakeIdleTimeout: 3 * time.Second, MaxIdleTimeout: 15 * time.Second, DisablePathMTUDiscovery: true}
	direct.transport = &quic.Transport{Conn: socket}
	if listen {
		direct.listener, err = direct.transport.Listen(direct.tls, direct.quic)
		if err != nil {
			return nil, err
		}
	}
	return direct, nil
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
