package mesh

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"time"
)

// Shapes. Nothing an observer of a line (or a relay, or a room's operator)
// sees may tell what a packet is by its length: the member link's QUIC
// packets are padded by a random few bytes, and every probe, answer,
// refusal and direct-path control packet takes a size drawn like a data
// packet's: half of them as large as a full data packet, the rest anywhere
// below. A line that drops full-size packets drops as many probes; one that
// drops the small ones (the acknowledgements) does too.
const (
	linkQUICMax = 1200 // the member link's QUIC packets (quicRelayConfig: no PMTUD)
	dataPadMax  = 63   // random padding of a QUIC envelope
	// a full data envelope: [envQUIC][length 2][1200][padding]
	fullEnvelopeMin = 1 + 2 + linkQUICMax
	fullEnvelopeMax = fullEnvelopeMin + dataPadMax
	// the largest member-link frame or direct packet taken (a relayed full
	// envelope with its relay header over 8 hops stays below)
	linkFrameMax = 2048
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

// dataLikeSize: an envelope size drawn like a data envelope's, at least
// least bytes: half full-size, else uniform below.
func dataLikeSize(least int) int {
	if least >= fullEnvelopeMin || randomBelow(2) == 0 {
		return randomBetween(max(least, fullEnvelopeMin), fullEnvelopeMax)
	}
	return randomBetween(least, fullEnvelopeMin-1)
}

// answerSize: an answer's size (a probe's answer, the direct path's
// acknowledgement), drawn like a QUIC acknowledgement's envelope: small. A
// line dropping the full-size packets one way is caught by the probes of
// that way's sender (half of them full-size); answers stay small so that a
// direction losing only its large packets does not take down the other.
func answerSize(least int) int {
	return randomBetween(least, max(least, answerMax))
}

const answerMax = 160

// quicEnvelope: a QUIC packet as an envelope, [envQUIC][length 2][packet]
// [random padding].
func quicEnvelope(packet []byte) []byte {
	pad := randomBetween(0, dataPadMax)
	env := make([]byte, 3+len(packet)+pad)
	env[0] = envQUIC
	binary.BigEndian.PutUint16(env[1:], uint16(len(packet)))
	copy(env[3:], packet)
	rand.Read(env[3+len(packet):])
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
