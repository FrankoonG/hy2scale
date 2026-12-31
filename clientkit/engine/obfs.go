package engine

import (
	"crypto/rand"
	"net"
	"sync"

	hyclient "github.com/apernet/hysteria/core/v2/client"
	"golang.org/x/crypto/blake2b"
)

// Salamander, the obfuscation of plain hysteria 2 servers: every packet is
// an 8-byte random salt followed by the payload XORed with
// BLAKE2b-256(password || salt), repeated.
const (
	salamanderSaltLen = 8
	salamanderKeyLen  = blake2b.Size256
	// SalamanderMinLen: the shortest password hysteria accepts.
	SalamanderMinLen = 4
)

type salamander struct{ psk []byte }

func (s salamander) key(salt []byte) [salamanderKeyLen]byte {
	return blake2b.Sum256(append(append([]byte{}, s.psk...), salt...))
}

// seal writes salt + obfuscated in into out (len(in)+8 bytes).
func (s salamander) seal(in, out, salt []byte) int {
	copy(out, salt[:salamanderSaltLen])
	key := s.key(out[:salamanderSaltLen])
	for i, c := range in {
		out[i+salamanderSaltLen] = c ^ key[i%salamanderKeyLen]
	}
	return len(in) + salamanderSaltLen
}

// open writes the payload of in into out; 0 when in carries none.
func (s salamander) open(in, out []byte) int {
	n := len(in) - salamanderSaltLen
	if n <= 0 || len(out) < n {
		return 0
	}
	key := s.key(in[:salamanderSaltLen])
	for i, c := range in[salamanderSaltLen:] {
		out[i] = c ^ key[i%salamanderKeyLen]
	}
	return n
}

// SalamanderSeal obfuscates one packet with a given salt.
func SalamanderSeal(psk string, salt, payload []byte) []byte {
	out := make([]byte, len(payload)+salamanderSaltLen)
	salamander{psk: []byte(psk)}.seal(payload, out, salt)
	return out
}

// SalamanderConn wraps a packet connection with Salamander.
func SalamanderConn(pc net.PacketConn, psk string) net.PacketConn {
	return &obfsConn{PacketConn: pc, s: salamander{psk: []byte(psk)}}
}

// obfsConn obfuscates what it writes and opens what it reads; a packet
// that does not open is dropped.
type obfsConn struct {
	net.PacketConn
	s    salamander
	rmu  sync.Mutex
	rbuf []byte
	wmu  sync.Mutex
	wbuf []byte
	salt [salamanderSaltLen]byte
}

const obfsBufSize = 2048

func (c *obfsConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	if c.rbuf == nil {
		c.rbuf = make([]byte, obfsBufSize)
	}
	for {
		n, addr, err := c.PacketConn.ReadFrom(c.rbuf)
		if err != nil {
			return 0, addr, err
		}
		if m := c.s.open(c.rbuf[:n], p); m > 0 {
			return m, addr, nil
		}
	}
}

func (c *obfsConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if need := len(p) + salamanderSaltLen; cap(c.wbuf) < need {
		c.wbuf = make([]byte, max(need, obfsBufSize))
	}
	if _, err := rand.Read(c.salt[:]); err != nil {
		return 0, err
	}
	n := c.s.seal(p, c.wbuf[:len(p)+salamanderSaltLen], c.salt[:])
	if _, err := c.PacketConn.WriteTo(c.wbuf[:n], addr); err != nil {
		return 0, err
	}
	return len(p), nil
}

// obfsFactory opens the inner factory's sockets with Salamander on them.
type obfsFactory struct {
	inner hyclient.ConnFactory
	psk   string
}

func (f obfsFactory) New(addr net.Addr) (net.PacketConn, error) {
	pc, err := f.inner.New(addr)
	if err != nil {
		return nil, err
	}
	return SalamanderConn(pc, f.psk), nil
}
