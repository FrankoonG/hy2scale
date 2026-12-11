package mesh

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"net"
	"net/netip"
	"os"
	"time"
)

const (
	stunHeaderSize      = 20
	stunCookie          = 0x2112a442
	stunBindingRequest  = 0x0001
	stunBindingSuccess  = 0x0101
	stunXORMapped       = 0x0020
	stunFingerprint     = 0x8028
	stunFingerprintMask = 0x5354554e
	stunMaxMessage      = 2048
	stunMaxDatagrams    = 64
	stunProbeTimeout    = 2 * time.Second
)

// ProbeSTUN learns an unauthenticated RFC 5389 UDP mapping from one resolved
// reflector, using the supplied unconnected socket. It neither dials nor closes
// a socket. The caller must give it exclusive I/O during candidate gathering,
// before punching starts, with no deadlines to preserve. It may consume other
// datagrams during that phase and clears its deadlines before returning.
// A reported mapping is a candidate, not evidence of peer reachability.
func ProbeSTUN(ctx context.Context, socket net.PacketConn, server netip.AddrPort) (mapped netip.AddrPort, err error) {
	server = netip.AddrPortFrom(server.Addr().Unmap(), server.Port())
	if socket == nil || server.Port() == 0 || !stunUsableIP(server.Addr()) {
		return netip.AddrPort{}, errors.New("invalid STUN socket or reflector")
	}
	ctx, cancel := context.WithTimeout(ctx, stunProbeTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return netip.AddrPort{}, err
	}
	deadline, _ := ctx.Deadline()
	if err := socket.SetWriteDeadline(deadline); err != nil {
		return netip.AddrPort{}, err
	}
	wake := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(wake)
		socket.SetDeadline(time.Now())
	})
	defer func() {
		if !stop() {
			<-wake
		}
		if resetErr := socket.SetDeadline(time.Time{}); resetErr != nil {
			mapped = netip.AddrPort{}
			err = errors.Join(err, resetErr)
		}
	}()

	var request [stunHeaderSize]byte
	binary.BigEndian.PutUint16(request[:], stunBindingRequest)
	binary.BigEndian.PutUint32(request[4:], stunCookie)
	if _, err := rand.Read(request[8:]); err != nil {
		return netip.AddrPort{}, err
	}
	destination := net.UDPAddrFromAddrPort(server)
	// Read the whole UDP datagram to avoid platform-specific truncation errors.
	packet := make([]byte, 64<<10)
	started := time.Now()
	datagrams := 0
	for _, wait := range [...]time.Duration{500 * time.Millisecond, 1500 * time.Millisecond, stunProbeTimeout} {
		if err := stunContextError(ctx, deadline); err != nil {
			return netip.AddrPort{}, err
		}
		written, err := socket.WriteTo(request[:], destination)
		if err != nil {
			if ctxErr := stunContextError(ctx, deadline); ctxErr != nil {
				return netip.AddrPort{}, ctxErr
			}
			return netip.AddrPort{}, err
		}
		if written != len(request) {
			return netip.AddrPort{}, io.ErrShortWrite
		}
		readDeadline := started.Add(wait)
		if deadline.Before(readDeadline) {
			readDeadline = deadline
		}
		if err := socket.SetReadDeadline(readDeadline); err != nil {
			return netip.AddrPort{}, err
		}
		for datagrams < stunMaxDatagrams {
			if err := stunContextError(ctx, deadline); err != nil {
				return netip.AddrPort{}, err
			}
			size, source, err := socket.ReadFrom(packet)
			if errors.Is(err, os.ErrDeadlineExceeded) {
				break
			}
			if err != nil {
				return netip.AddrPort{}, err
			}
			datagrams++
			if err := stunContextError(ctx, deadline); err != nil {
				return netip.AddrPort{}, err
			}
			addr, ok := source.(*net.UDPAddr)
			if !ok || addr == nil || addr.Port != int(server.Port()) || addr.AddrPort().Addr().Unmap() != server.Addr() {
				continue
			}
			if result := stunMappedAddress(packet[:size], request[:], server.Addr().Is4()); result.IsValid() {
				return result, nil
			}
		}
		if datagrams == stunMaxDatagrams {
			return netip.AddrPort{}, errors.New("STUN datagram limit exceeded")
		}
	}
	if err := ctx.Err(); err != nil {
		return netip.AddrPort{}, err
	}
	return netip.AddrPort{}, context.DeadlineExceeded
}

func stunContextError(ctx context.Context, deadline time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	return nil
}

func stunMappedAddress(packet, request []byte, ipv4 bool) netip.AddrPort {
	if len(packet) < stunHeaderSize || len(packet) > stunMaxMessage || len(packet)%4 != 0 ||
		binary.BigEndian.Uint16(packet) != stunBindingSuccess ||
		int(binary.BigEndian.Uint16(packet[2:])) != len(packet)-stunHeaderSize ||
		!bytes.Equal(packet[4:stunHeaderSize], request[4:stunHeaderSize]) {
		return netip.AddrPort{}
	}
	var mapped netip.AddrPort
	for offset := stunHeaderSize; offset < len(packet); {
		kind := binary.BigEndian.Uint16(packet[offset:])
		size := int(binary.BigEndian.Uint16(packet[offset+2:]))
		start := offset + 4
		next := start + ((size + 3) &^ 3)
		if next > len(packet) {
			return netip.AddrPort{}
		}
		value := packet[start : start+size]
		switch kind {
		case stunXORMapped:
			if !mapped.IsValid() {
				mapped = stunDecodeAddress(value, request[4:], ipv4)
				if !mapped.IsValid() {
					return netip.AddrPort{}
				}
			}
		case stunFingerprint:
			if size != 4 || next != len(packet) || binary.BigEndian.Uint32(value) != crc32.ChecksumIEEE(packet[:offset])^stunFingerprintMask {
				return netip.AddrPort{}
			}
		case 0x0001, 0x0008:
		default:
			if kind < 0x8000 {
				return netip.AddrPort{}
			}
		}
		offset = next
	}
	return mapped
}

func stunDecodeAddress(value, mask []byte, ipv4 bool) netip.AddrPort {
	if ipv4 && (len(value) != 8 || value[1] != 1) || !ipv4 && (len(value) != 20 || value[1] != 2) {
		return netip.AddrPort{}
	}
	var raw [16]byte
	for index, octet := range value[4:] {
		raw[index] = octet ^ mask[index]
	}
	ip, _ := netip.AddrFromSlice(raw[:len(value)-4])
	port := binary.BigEndian.Uint16(value[2:]) ^ uint16(stunCookie>>16)
	if port == 0 || ip.Is4In6() || !stunUsableIP(ip) {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(ip, port)
}

func stunUsableIP(ip netip.Addr) bool {
	return ip.IsGlobalUnicast() || ip.IsLoopback()
}
