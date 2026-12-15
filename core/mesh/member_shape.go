package mesh

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"time"
)

// Shapes. A line (a relay, a room's operator, an on-path box) should see
// what a plain QUIC connection shows: full-size packets of one length while
// data flows, small ones (acknowledgements, short writes) otherwise, little
// when idle. So the member link's QUIC packets go as they are (a full one
// is always one length), and every probe, answer, refusal and direct-path
// control packet takes a small, acknowledgement-like size. Probes no longer
// stand in for data: a line dropping part of the data is caught end to end
// (member_stall.go), not by the probes.
const (
	linkQUICMax = 1200 // the member link's QUIC packets (quicRelayConfig: no PMTUD)
	// a full data envelope: [envQUIC][length 2][1200], one length
	fullEnvelope = 1 + 2 + linkQUICMax
	// the largest member-link frame or direct packet taken (a relayed full
	// envelope with its relay header over 8 hops stays below)
	linkFrameMax = 2048
	// control sizes: from the least a packet needs up to smallMax
	smallMax = 120
)

func randomBelow(n int) int {
	if n <= 1 {
		return 0
	}
	var raw [4]byte
	rand.Read(raw[:])
	return int(binary.BigEndian.Uint32(raw[:]) % uint32(n))
}

// randomBetween: uniform in [low, high].
func randomBetween(low, high int) int {
	if high <= low {
		return low
	}
	return low + randomBelow(high-low+1)
}

// durationBetween: uniform in [low, high] (int arithmetic would overflow
// on 32-bit targets past about 2.1 s).
func durationBetween(low, high time.Duration) time.Duration {
	if high <= low {
		return low
	}
	var raw [8]byte
	rand.Read(raw[:])
	return low + time.Duration(binary.BigEndian.Uint64(raw[:])%uint64(high-low+1))
}

// smallSize: a control packet's size, at least least bytes: small, like a
// QUIC acknowledgement or short write.
func smallSize(least int) int {
	return randomBetween(least, max(least, smallMax))
}

// quicEnvelope: a QUIC packet as an envelope, [envQUIC][length 2][packet].
func quicEnvelope(packet []byte) []byte {
	env := make([]byte, 3+len(packet))
	env[0] = envQUIC
	binary.BigEndian.PutUint16(env[1:], uint16(len(packet)))
	copy(env[3:], packet)
	return env
}

// quicPacket: the QUIC packet of a QUIC envelope's body (nil when malformed).
func quicPacket(body []byte) []byte {
	if len(body) < 2 {
		return nil
	}
	n := int(binary.BigEndian.Uint16(body))
	if n == 0 || 2+n > len(body) {
		return nil
	}
	return body[2 : 2+n]
}

// lineMasked: env as sent on a line to the member peer (a room or a direct
// path): a copy masked under their pair key, so neither a room's operator
// nor a member holding the room key sees its type. nil without a key.
func (link *memberLink) lineMasked(peer DeviceID, env []byte) []byte {
	out := append([]byte(nil), env...)
	if !link.maskRelayed(peer, out) {
		return nil
	}
	return out
}

// sleepCtx waits d unless ctx ends first (then false).
func sleepCtx(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
