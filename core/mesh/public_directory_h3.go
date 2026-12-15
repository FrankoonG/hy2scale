package mesh

import (
	"io"
	mathrand "math/rand/v2"
	"net/http"
	"time"

	quic "github.com/apernet/quic-go"
)

// What a directory listener answers on a connection that has not proved the
// scope: what a hysteria server (no masquerade) answers, an HTTP/3 server
// whose handler is net/http's NotFound, as apernet quic-go's http3 encodes
// it: a request (a HEADERS frame) gets 404 "404 page not found", other
// frames are skipped, nothing is closed.

// hpackHuffman: the HPACK Huffman code (RFC 7541) of the printable ASCII
// characters, code and length in bits.
var hpackHuffman = [0x7f - 0x20]struct {
	code uint32
	bits uint8
}{
	{0x14, 6}, {0x3f8, 10}, {0x3f9, 10}, {0xffa, 12}, {0x1ff9, 13}, {0x15, 6},
	{0xf8, 8}, {0x7fa, 11}, {0x3fa, 10}, {0x3fb, 10}, {0xf9, 8}, {0x7fb, 11},
	{0xfa, 8}, {0x16, 6}, {0x17, 6}, {0x18, 6}, {0x0, 5}, {0x1, 5},
	{0x2, 5}, {0x19, 6}, {0x1a, 6}, {0x1b, 6}, {0x1c, 6}, {0x1d, 6},
	{0x1e, 6}, {0x1f, 6}, {0x5c, 7}, {0xfb, 8}, {0x7ffc, 15}, {0x20, 6},
	{0xffb, 12}, {0x3fc, 10}, {0x1ffa, 13}, {0x21, 6}, {0x5d, 7}, {0x5e, 7},
	{0x5f, 7}, {0x60, 7}, {0x61, 7}, {0x62, 7}, {0x63, 7}, {0x64, 7},
	{0x65, 7}, {0x66, 7}, {0x67, 7}, {0x68, 7}, {0x69, 7}, {0x6a, 7},
	{0x6b, 7}, {0x6c, 7}, {0x6d, 7}, {0x6e, 7}, {0x6f, 7}, {0x70, 7},
	{0x71, 7}, {0x72, 7}, {0xfc, 8}, {0x73, 7}, {0xfd, 8}, {0x1ffb, 13},
	{0x7fff0, 19}, {0x1ffc, 13}, {0x3ffc, 14}, {0x22, 6}, {0x7ffd, 15}, {0x3, 5},
	{0x23, 6}, {0x4, 5}, {0x24, 6}, {0x5, 5}, {0x25, 6}, {0x26, 6},
	{0x27, 6}, {0x6, 5}, {0x74, 7}, {0x75, 7}, {0x28, 6}, {0x29, 6},
	{0x2a, 6}, {0x7, 5}, {0x2b, 6}, {0x76, 7}, {0x2c, 6}, {0x8, 5},
	{0x9, 5}, {0x2d, 6}, {0x77, 7}, {0x78, 7}, {0x79, 7}, {0x7a, 7},
	{0x7b, 7}, {0x7ffe, 15}, {0x7fc, 11}, {0x3ffd, 14}, {0x1ffd, 13},
}

// qpackInt appends i with an n-bit prefix, flags in the first byte.
func qpackInt(dst []byte, n uint, flags byte, i uint64) []byte {
	k := uint64(1)<<n - 1
	if i < k {
		return append(dst, flags|byte(i))
	}
	dst = append(dst, flags|byte(k))
	for i -= k; i >= 128; i >>= 7 {
		dst = append(dst, byte(0x80|i&0x7f))
	}
	return append(dst, byte(i))
}

// qpackHuffman: s (printable ASCII) as a Huffman string literal with its
// 7-bit length prefix.
func qpackHuffman(dst []byte, s string) []byte {
	var encoded []byte
	var acc uint64
	var bits uint
	for _, c := range []byte(s) {
		code := hpackHuffman[c-0x20]
		acc = acc<<code.bits | uint64(code.code)
		bits += uint(code.bits)
		for bits >= 8 {
			bits -= 8
			encoded = append(encoded, byte(acc>>bits))
		}
	}
	if bits > 0 {
		encoded = append(encoded, byte(acc<<(8-bits))|byte(0xff>>bits))
	}
	return append(qpackInt(dst, 7, 0x80, uint64(len(encoded))), encoded...)
}

// directoryNotFound: the response stream of net/http's NotFound from
// quic-go's http3 (its header fields after :status in Go's map order, a
// fresh Date, the small body's Content-Length).
func directoryNotFound(now time.Time) []byte {
	const body = "404 page not found\n"
	fields := [][]byte{
		qpackHuffman([]byte{0x5f, 44 - 15}, "text/plain; charset=utf-8"), // content-type (name 44)
		{0xc0 | 61}, // x-content-type-options: nosniff
		qpackHuffman([]byte{0x50 | 6}, now.UTC().Format(http.TimeFormat)), // date (name 6)
		qpackHuffman([]byte{0x50 | 4}, "19"),                              // content-length (name 4)
	}
	mathrand.Shuffle(len(fields), func(i, j int) { fields[i], fields[j] = fields[j], fields[i] })
	block := []byte{0x00, 0x00, 0xc0 | 27} // prefix; :status 404
	for _, field := range fields {
		block = append(block, field...)
	}
	frame := quicVarint(quicVarint(nil, 0x01), uint64(len(block)))
	frame = append(frame, block...)
	frame = quicVarint(quicVarint(frame, 0x00), uint64(len(body)))
	return append(frame, body...)
}

func quicVarint(dst []byte, i uint64) []byte {
	switch {
	case i < 1<<6:
		return append(dst, byte(i))
	case i < 1<<14:
		return append(dst, 0x40|byte(i>>8), byte(i))
	case i < 1<<30:
		return append(dst, 0x80|byte(i>>24), byte(i>>16), byte(i>>8), byte(i))
	default:
		return append(dst, 0xc0|byte(i>>56), byte(i>>48), byte(i>>40), byte(i>>32), byte(i>>24), byte(i>>16), byte(i>>8), byte(i))
	}
}

// quicVarintPrefix: the value of the varint at the start of b and its
// length (0 when b is too short).
func quicVarintPrefix(b []byte) (uint64, int) {
	if len(b) == 0 {
		return 0, 0
	}
	n := 1 << (b[0] >> 6)
	if len(b) < n {
		return 0, 0
	}
	v := uint64(b[0] & 0x3f)
	for _, c := range b[1:n] {
		v = v<<8 | uint64(c)
	}
	return v, n
}

func readQuicVarint(r io.Reader, first []byte) (uint64, []byte, error) {
	buf := append([]byte(nil), first...)
	for {
		if v, n := quicVarintPrefix(buf); n > 0 {
			return v, buf[n:], nil
		}
		var one [1]byte
		if _, err := io.ReadFull(r, one[:]); err != nil {
			return 0, nil, err
		}
		buf = append(buf, one[:]...)
	}
}

// directoryHTTP3Request: the start of a stream is an HTTP/3 request (its
// first frame a HEADERS frame). A member's proof never begins so.
func directoryHTTP3Request(start []byte) bool {
	v, n := quicVarintPrefix(start)
	return n > 0 && v == 0x01
}

// answerStream: what an HTTP/3 server does with a request stream: frames
// skipped until a HEADERS frame is complete, then the 404; the rest read
// and dropped. read is what was taken from the stream already.
func answerStream(stream *quic.Stream, read []byte) {
	_ = stream.SetReadDeadline(time.Time{})
	defer io.Copy(io.Discard, stream)
	const skipLimit = 1 << 20
	skipped := 0
	for skipped < skipLimit {
		kind, rest, err := readQuicVarint(stream, read)
		if err != nil {
			return
		}
		length, rest, err := readQuicVarint(stream, rest)
		if err != nil || length > skipLimit {
			return
		}
		if uint64(len(rest)) < length {
			if _, err := io.CopyN(io.Discard, stream, int64(length)-int64(len(rest))); err != nil {
				return
			}
			rest = nil
		} else {
			rest = rest[length:]
		}
		read = rest
		skipped += int(length)
		if kind == 0x01 {
			_, _ = stream.Write(directoryNotFound(time.Now()))
			_ = stream.Close()
			return
		}
	}
}
