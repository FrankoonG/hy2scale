package mesh

import (
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync"

	quic "github.com/apernet/quic-go"
)

type memberRelayStream struct {
	*quic.Stream
	local, remote relayAddr
}

func (stream *memberRelayStream) LocalAddr() net.Addr  { return stream.local }
func (stream *memberRelayStream) RemoteAddr() net.Addr { return stream.remote }
func (stream *memberRelayStream) CloseWrite() error    { return stream.Stream.Close() }
func (stream *memberRelayStream) Close() error {
	stream.CancelRead(0)
	return stream.CloseWrite()
}

func (stream *memberRelayStream) abort() {
	stream.CancelRead(1)
	stream.CancelWrite(1)
}

type memberRelayWire struct {
	*tls.Conn
	root *memberRelayStream
}

func (wire *memberRelayWire) Close() error { return wire.root.Close() }

type memberRelayFlow struct {
	*memberRelayWire
	source, target  netip.AddrPort
	udp             bool
	readMu, writeMu sync.Mutex
}

func newMemberRelayFlow(wire *memberRelayWire, source, target netip.AddrPort, udp bool) *memberRelayFlow {
	return &memberRelayFlow{memberRelayWire: wire, source: source, target: target, udp: udp}
}

func (flow *memberRelayFlow) LocalAddr() net.Addr  { return net.UDPAddrFromAddrPort(flow.source) }
func (flow *memberRelayFlow) RemoteAddr() net.Addr { return net.UDPAddrFromAddrPort(flow.target) }

func (flow *memberRelayFlow) Read(buffer []byte) (int, error) {
	if !flow.udp {
		return flow.Conn.Read(buffer)
	}
	flow.readMu.Lock()
	defer flow.readMu.Unlock()
	var header [2]byte
	if _, err := io.ReadFull(flow.Conn, header[:]); err != nil {
		flow.root.abort()
		return 0, err
	}
	size := int(binary.BigEndian.Uint16(header[:]))
	read, err := io.ReadFull(flow.Conn, buffer[:min(size, len(buffer))])
	if err == nil && read < size {
		_, err = io.CopyN(io.Discard, flow.Conn, int64(size-read))
	}
	if err != nil {
		flow.root.abort()
	}
	return read, err
}

func (flow *memberRelayFlow) Write(buffer []byte) (int, error) {
	if !flow.udp {
		return flow.Conn.Write(buffer)
	}
	if len(buffer) > 65535 {
		return 0, ErrRoomFrameTooLarge
	}
	flow.writeMu.Lock()
	defer flow.writeMu.Unlock()
	var header [2]byte
	binary.BigEndian.PutUint16(header[:], uint16(len(buffer)))
	if _, err := flow.Conn.Write(header[:]); err != nil {
		flow.root.abort()
		return 0, err
	}
	written, err := flow.Conn.Write(buffer)
	if err != nil {
		flow.root.abort()
	}
	return written, err
}
