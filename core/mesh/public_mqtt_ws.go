package mesh

import (
	"bufio"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
)

// openMQTTWebSocket upgrades stream (TLS already done) to MQTT over
// WebSocket the way eclipse/paho.mqtt.golang does through gorilla/websocket:
// its header names as gorilla writes them (not Go-canonical), subprotocol
// "mqtt", no compression, Go's User-Agent; TLS without ALPN, like gorilla's.
// The MQTT reader takes the frames' payload as one stream (wsStream): an
// oversized PUBLISH is skipped by the MQTT parser as it arrives.
func openMQTTWebSocket(raw net.Conn, stream io.ReadWriteCloser, endpoint *url.URL) (*wsConn, error) {
	var entropy [16]byte
	rand.Read(entropy[:])
	key := base64.StdEncoding.EncodeToString(entropy[:])
	request := &http.Request{Method: "GET", URL: endpoint, Host: endpoint.Host, Header: http.Header{}}
	request.Header["Upgrade"] = []string{"websocket"}
	request.Header["Connection"] = []string{"Upgrade"}
	request.Header["Sec-WebSocket-Key"] = []string{key}
	request.Header["Sec-WebSocket-Version"] = []string{"13"}
	request.Header["Sec-WebSocket-Protocol"] = []string{"mqtt"}
	if err := request.Write(stream); err != nil {
		return nil, err
	}
	source := &wsUpgradeReader{Reader: io.LimitReader(stream, 16<<10)}
	reader := bufio.NewReader(source)
	response, err := http.ReadResponse(reader, request)
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusSwitchingProtocols {
		return nil, fmt.Errorf("WebSocket upgrade rejected (HTTP %d)", response.StatusCode)
	}
	if !wsAccepted(response, key) || !wsExactHeader(response.Header.Values("Sec-WebSocket-Protocol"), "mqtt") ||
		len(response.Header.Values("Sec-WebSocket-Extensions")) != 0 {
		return nil, errors.New("invalid WebSocket upgrade response")
	}
	source.Reader = stream
	return &wsConn{raw: raw, reader: reader, writer: stream, closer: stream, pongs: make(chan string, 1)}, nil
}

type wsUpgradeReader struct{ io.Reader }

func wsAccepted(response *http.Response, key string) bool {
	accept := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return response.ProtoMajor == 1 && response.ProtoMinor == 1 &&
		wsHasToken(response.Header.Values("Connection"), "upgrade") &&
		wsHasToken(response.Header.Values("Upgrade"), "websocket") &&
		wsExactHeader(response.Header.Values("Sec-WebSocket-Accept"), base64.StdEncoding.EncodeToString(accept[:]))
}

func wsHasToken(values []string, token string) bool {
	for _, value := range values {
		for item := range strings.SplitSeq(value, ",") {
			if strings.EqualFold(strings.TrimSpace(item), token) {
				return true
			}
		}
	}
	return false
}

func wsExactHeader(values []string, value string) bool {
	if value == "" {
		return len(values) == 0
	}
	return len(values) == 1 && values[0] == value
}
