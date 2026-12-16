package mesh

import (
	"crypto/rand"
	"errors"
	"io"
	mathrand "math/rand/v2"
	"net/http"
	"sync"
	"time"

	quic "github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
)

// A directory listener serves each connection as a hysteria server does:
// quic-go's HTTP/3 server, whose handler answers hysteria's auth request
// (233) when its Hysteria-Auth header proves the scope and anything else
// with net/http's NotFound (a hysteria server without a masquerade), and
// whose stream dispatcher takes a proved client's stream of a TCP request's
// frame type as the lobby stream. A malformed request meets the HTTP/3
// errors of the same server code a stock server runs.
const (
	directoryAuthHost   = "hysteria"
	directoryAuthPath   = "/auth"
	directoryAuthOK     = 233
	directoryTCPRequest = 0x401
)

var errInvalidDirectoryLobby = errors.New("invalid directory lobby request")

type directoryConnection struct {
	direct     *directoryDirect
	connection *quic.Conn
	entry      *directoryHeldConn
	handle     func(*directoryLobbyStream)
	running    *sync.WaitGroup

	mu     sync.Mutex
	peer   Tag // the dialer's tag, once its auth request proved the scope
	proved bool
	lobby  bool // its lobby stream taken
}

func (served *directoryConnection) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	if request.Method == http.MethodPost && request.Host == directoryAuthHost && request.URL.Path == directoryAuthPath {
		served.mu.Lock()
		proved := served.proved
		if !proved {
			if tag, ok := served.direct.checkProof(request.Header.Get("Hysteria-Auth")); ok {
				served.peer, served.proved, proved = tag, true, true
			}
		}
		served.mu.Unlock()
		if proved {
			served.direct.held.remove(served.entry)
			writer.Header().Set("Hysteria-UDP", "true")
			writer.Header().Set("Hysteria-CC-RX", "0")
			writer.Header().Set("Hysteria-Padding", directoryPadding(256, 2048))
			writer.WriteHeader(directoryAuthOK)
			return
		}
	}
	http.NotFound(writer, request)
}

// dispatch: a proved client's first stream of a TCP request's frame type is
// the lobby stream; every other stream is HTTP/3's.
func (served *directoryConnection) dispatch(kind http3.FrameType, stream *quic.Stream, err error) (bool, error) {
	served.mu.Lock()
	take := err == nil && served.proved && !served.lobby && kind == directoryTCPRequest
	if take {
		served.lobby = true
	}
	peer := served.peer
	served.mu.Unlock()
	if !take {
		return false, nil
	}
	served.running.Go(func() {
		room, err := served.direct.acceptLobby(served.connection, stream, peer)
		if err != nil {
			_ = served.connection.CloseWithError(0, "")
			return
		}
		served.handle(room)
	})
	return true, nil
}

// acceptLobby reads the TCP request (frame type, address, padding), answers
// as a hysteria server answers one (status, message, padding), then sends
// this side's tag.
func (direct *directoryDirect) acceptLobby(connection *quic.Conn, stream *quic.Stream, peer Tag) (*directoryLobbyStream, error) {
	_ = stream.SetDeadline(time.Now().Add(10 * time.Second))
	for _, limit := range []uint64{1 << 62, 2048, 4096} { // frame type, address, padding
		value, rest, err := readQuicVarint(stream, nil)
		if err != nil || len(rest) != 0 {
			return nil, errInvalidDirectoryLobby
		}
		if limit == 1<<62 {
			if value != directoryTCPRequest {
				return nil, errInvalidDirectoryLobby
			}
			continue
		}
		if value > limit {
			return nil, errInvalidDirectoryLobby
		}
		if _, err := io.CopyN(io.Discard, stream, int64(value)); err != nil {
			return nil, err
		}
	}
	result := &directoryLobbyStream{connection: connection, stream: stream, peer: peer}
	for result.local == (Tag{}) || result.local == peer {
		rand.Read(result.local[:])
	}
	padding := directoryPadding(128, 1024)
	answer := append([]byte{0}, quicVarint(nil, 0)...)
	answer = append(quicVarint(answer, uint64(len(padding))), padding...)
	answer = append(answer, result.local[:]...)
	if _, err := stream.Write(answer); err != nil {
		return nil, err
	}
	_ = stream.SetDeadline(time.Time{})
	return result, nil
}

// directoryPadding: a hysteria padding header or field of [min, max) bytes.
func directoryPadding(min, max int) string {
	const letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	padding := make([]byte, min+mathrand.N(max-min))
	for i := range padding {
		padding[i] = letters[mathrand.N(len(letters))]
	}
	return string(padding)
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
