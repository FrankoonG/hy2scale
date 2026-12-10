package portmap

import (
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
	"time"
)

// NAT-PMP (RFC 6886): UDP to the gateway's port 5351, IPv4 only. The
// mapping's internal address is the request's source address.

const (
	pmpOpExternal = 0
	pmpOpMapUDP   = 1
)

type pmpError uint16

func (e pmpError) Error() string { return fmt.Sprintf("natpmp: result %d", uint16(e)) }

// pmpExternal asks for the external IPv4 address.
func pmpExternal(ctx context.Context, src netip.Addr, gw netip.AddrPort) (ip netip.Addr, epoch uint32, err error) {
	err = exchange(ctx, src, gw, []byte{0, pmpOpExternal}, func(b []byte) (bool, error) {
		if len(b) < 4 || b[1] != 128+pmpOpExternal {
			return false, nil
		}
		if b[0] != 0 {
			return false, errVersion
		}
		if r := binary.BigEndian.Uint16(b[2:4]); r != 0 {
			if r == 1 {
				return false, errVersion
			}
			return false, pmpError(r)
		}
		if len(b) < 12 {
			return false, nil
		}
		epoch = binary.BigEndian.Uint32(b[4:8])
		ip = netip.AddrFrom4([4]byte(b[8:12]))
		return true, nil
	})
	return
}

// pmpMap maps (or, with lifetime 0, deletes) internal UDP port in, asking
// for external port ext. It returns the granted port and lifetime.
func pmpMap(ctx context.Context, src netip.Addr, gw netip.AddrPort, in, ext uint16, life time.Duration) (port uint16, granted time.Duration, epoch uint32, err error) {
	req := make([]byte, 12)
	req[1] = pmpOpMapUDP
	binary.BigEndian.PutUint16(req[4:], in)
	binary.BigEndian.PutUint16(req[6:], ext)
	binary.BigEndian.PutUint32(req[8:], secs(life))
	err = exchange(ctx, src, gw, req, func(b []byte) (bool, error) {
		if len(b) < 4 || b[1] != 128+pmpOpMapUDP {
			return false, nil
		}
		if b[0] != 0 {
			return false, errVersion
		}
		if r := binary.BigEndian.Uint16(b[2:4]); r != 0 {
			if r == 1 {
				return false, errVersion
			}
			return false, pmpError(r)
		}
		if len(b) < 16 || binary.BigEndian.Uint16(b[8:10]) != in {
			return false, nil
		}
		epoch = binary.BigEndian.Uint32(b[4:8])
		port = binary.BigEndian.Uint16(b[10:12])
		granted = time.Duration(binary.BigEndian.Uint32(b[12:16])) * time.Second
		return true, nil
	})
	if err == nil && life > 0 && (port == 0 || granted == 0) {
		err = fmt.Errorf("natpmp: empty grant")
	}
	return
}

func secs(d time.Duration) uint32 {
	s := (d + time.Second - 1) / time.Second
	if s > 1<<31 {
		s = 1 << 31
	}
	return uint32(s)
}
