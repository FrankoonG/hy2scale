package portmap

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
	"time"
)

// PCP (RFC 6887): version 2 on the gateway's port 5351. MAP opens an IPv4
// port mapping, or with an IPv6 client address a firewall pinhole. A
// NAT-PMP-only server answers version 0 (errVersion).

const (
	pcpVersion    = 2
	pcpOpAnnounce = 0
	pcpOpMap      = 1
	pcpProtoUDP   = 17

	pcpCannotProvideExternal = 11
)

type pcpError uint8

func (e pcpError) Error() string { return fmt.Sprintf("pcp: result %d", uint8(e)) }

// pcpAddr is a's 16-byte PCP form (IPv4-mapped for IPv4; the unspecified
// IPv4 address is ::ffff:0.0.0.0).
func pcpAddr(a netip.Addr) [16]byte {
	if !a.IsValid() {
		return [16]byte{}
	}
	return a.Unmap().As16()
}

func pcpHeader(op byte, life time.Duration, client netip.Addr) []byte {
	b := make([]byte, 24)
	b[0], b[1] = pcpVersion, op
	binary.BigEndian.PutUint32(b[4:], secs(life))
	a := pcpAddr(client)
	copy(b[8:24], a[:])
	return b
}

// pcpAnnounce checks that a PCP server answers (diagnostics).
func pcpAnnounce(ctx context.Context, src netip.Addr, gw netip.AddrPort) error {
	return exchange(ctx, src, gw, pcpHeader(pcpOpAnnounce, 0, src), func(b []byte) (bool, error) {
		if len(b) < 4 {
			return false, nil
		}
		if b[0] != pcpVersion {
			return false, errVersion
		}
		return b[1] == 0x80|pcpOpAnnounce, nil
	})
}

type pcpGrant struct {
	ext   netip.AddrPort
	life  time.Duration
	epoch uint32
}

// pcpMap sends MAP for internal UDP port in of client (lifetime 0 deletes),
// suggesting ext (zero = none).
func pcpMap(ctx context.Context, client netip.Addr, gw netip.AddrPort, nonce [12]byte, in uint16, ext netip.AddrPort, life time.Duration) (g pcpGrant, err error) {
	req := pcpHeader(pcpOpMap, life, client)
	p := make([]byte, 36)
	copy(p, nonce[:])
	p[12] = pcpProtoUDP
	binary.BigEndian.PutUint16(p[16:], in)
	binary.BigEndian.PutUint16(p[18:], ext.Port())
	sugg := ext.Addr()
	if !sugg.IsValid() && client.Is4() {
		sugg = netip.IPv4Unspecified()
	}
	a := pcpAddr(sugg)
	copy(p[20:], a[:])
	req = append(req, p...)
	err = exchange(ctx, client, gw, req, func(b []byte) (bool, error) {
		if len(b) < 4 {
			return false, nil
		}
		if b[0] != pcpVersion {
			return false, errVersion
		}
		if b[1] != 0x80|pcpOpMap {
			return false, nil
		}
		if r := b[3]; r != 0 && (len(b) < 60 || bytes.Equal(b[24:36], nonce[:])) {
			return false, pcpError(r) // some servers answer errors with the header alone
		}
		if len(b) < 60 || !bytes.Equal(b[24:36], nonce[:]) {
			return false, nil
		}
		if b[36] != pcpProtoUDP || binary.BigEndian.Uint16(b[40:42]) != in {
			return false, nil
		}
		ip := netip.AddrFrom16([16]byte(b[44:60])).Unmap()
		g = pcpGrant{
			ext:   netip.AddrPortFrom(ip, binary.BigEndian.Uint16(b[42:44])),
			life:  time.Duration(binary.BigEndian.Uint32(b[4:8])) * time.Second,
			epoch: binary.BigEndian.Uint32(b[8:12]),
		}
		return true, nil
	})
	if err == nil && life > 0 && (!g.ext.Addr().IsValid() || g.ext.Addr().IsUnspecified() || g.ext.Port() == 0 || g.life == 0) {
		err = fmt.Errorf("pcp: empty grant %v %v", g.ext, g.life)
	}
	return
}
