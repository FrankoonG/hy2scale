package mesh

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"net"
	"sync"
	"time"
)

const (
	directData = iota
	directProbe
	directAck
	directControl
	directLost = 3 * time.Second
)

type directPath struct {
	parent      *relayPacketConn
	tag         Tag
	socket      net.PacketConn
	aead        cipher.AEAD
	done        chan struct{}
	mu          sync.Mutex
	remote      net.Addr
	ack         time.Time
	latency     time.Duration
	sent        time.Time
	nonce       [16]byte
	dataFailure time.Time
}

func (conn *relayPacketConn) installDirect(tag Tag, socket net.PacketConn, remote net.Addr, release func(), key [32]byte) {
	conn.startDirect(tag, socket, remote, release, key)
}

func (conn *relayPacketConn) listenDirect(tag Tag, socket net.PacketConn, key [32]byte) <-chan struct{} {
	return conn.startDirect(tag, socket, nil, nil, key)
}

func (conn *relayPacketConn) startDirect(tag Tag, socket net.PacketConn, remote net.Addr, release func(), key [32]byte) <-chan struct{} {
	block, _ := aes.NewCipher(key[:])
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		panic(err)
	}
	path := &directPath{parent: conn, tag: tag, socket: socket, aead: aead, remote: remote, done: make(chan struct{})}
	conn.mu.Lock()
	accepted := conn.ctx.Err() == nil && len(conn.paths[tag]) < 4 && len(conn.paths) < 128
	if accepted {
		conn.paths[tag] = append(conn.paths[tag], path)
		conn.pathWorkers.Add(1)
	}
	conn.mu.Unlock()
	if !accepted {
		socket.Close()
		if release != nil {
			release()
		}
		close(path.done)
		return path.done
	}
	go path.run(release)
	return path.done
}

func (path *directPath) run(release func()) {
	defer path.parent.pathWorkers.Done()
	defer close(path.done)
	if release != nil {
		defer release()
	}
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		path.readLoop()
	}()
	defer func() {
		path.socket.Close()
		<-readDone
		conn := path.parent
		conn.mu.Lock()
		for index, item := range conn.paths[path.tag] {
			if item == path {
				paths := conn.paths[path.tag]
				conn.paths[path.tag] = append(paths[:index], paths[index+1:]...)
				break
			}
		}
		if len(conn.paths[path.tag]) == 0 {
			delete(conn.paths, path.tag)
		}
		conn.mu.Unlock()
	}()
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	started := time.Now()
	for {
		now := time.Now()
		path.mu.Lock()
		ack, remote := path.ack, path.remote
		if remote != nil {
			if path.sent.IsZero() || now.Sub(path.sent) > time.Second {
				rand.Read(path.nonce[:])
				path.sent = now
			}
		}
		nonce := path.nonce
		path.mu.Unlock()
		if (ack.IsZero() && now.Sub(started) >= 10*time.Second) || (!ack.IsZero() && now.Sub(ack) >= directLost) {
			return
		}
		if remote != nil {
			path.write(remote, directProbe, nonce[:])
		}
		select {
		case <-path.parent.ctx.Done():
			return
		case <-readDone:
			return
		case <-tick.C:
		}
	}
}

func directAAD(sender, recipient Tag) []byte {
	return append(append([]byte(domain+"direct/"), sender[:]...), recipient[:]...)
}

func (path *directPath) write(remote net.Addr, kind byte, data []byte) error {
	body := path.aead.Seal(nil, nil, append([]byte{kind}, data...), directAAD(path.parent.stream.Tag(), path.tag))
	_, err := path.socket.WriteTo(body, remote)
	return err
}

func (path *directPath) writeData(remote net.Addr, data []byte, canRelay bool) bool {
	path.mu.Lock()
	inCooldown := time.Since(path.dataFailure) < directLost
	path.mu.Unlock()
	if canRelay && inCooldown {
		return false
	}
	err := path.write(remote, directData, data)
	path.mu.Lock()
	if err != nil {
		path.dataFailure = time.Now()
	} else if time.Since(path.dataFailure) >= directLost || !canRelay {
		path.dataFailure = time.Time{}
	}
	path.mu.Unlock()
	return err == nil
}

func (path *directPath) readLoop() {
	buffer := make([]byte, 1500)
	for {
		n, remote, err := path.socket.ReadFrom(buffer)
		if err != nil {
			return
		}
		data, err := path.aead.Open(nil, nil, buffer[:n], directAAD(path.tag, path.parent.stream.Tag()))
		if err != nil || len(data) == 0 {
			continue
		}
		kind, body := data[0], data[1:]
		path.mu.Lock()
		if path.remote == nil && kind == directProbe && len(body) == len(path.nonce) {
			path.remote = remote
		}
		if path.remote == nil || path.remote.String() != remote.String() {
			path.mu.Unlock()
			continue
		}
		if kind == directAck && !path.sent.IsZero() && bytes.Equal(body, path.nonce[:]) {
			path.ack = time.Now()
			path.latency = path.ack.Sub(path.sent)
			path.sent = time.Time{}
		}
		path.mu.Unlock()
		switch kind {
		case directProbe:
			if len(body) == len(path.nonce) {
				path.write(remote, directAck, body)
			}
		case directData:
			path.parent.enqueue(path.tag, body)
		case directControl:
			if len(body) > 0 && len(body) <= publicBodyLimit && body[0] == memberHelpFrame {
				path.parent.offerMemberHelp(Frame{Sender: path.tag, Body: body})
			}
		}
	}
}

func (conn *relayPacketConn) direct(tag Tag) (*directPath, net.Addr, time.Duration) {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	for _, path := range conn.paths[tag] {
		path.mu.Lock()
		remote, ack, latency := path.remote, path.ack, path.latency
		path.mu.Unlock()
		if remote != nil && time.Since(ack) < directLost {
			return path, remote, latency
		}
	}
	return nil, nil, 0
}

func (conn *relayPacketConn) outboundDirect(tag Tag) (time.Duration, bool) {
	path, _, latency := conn.direct(tag)
	if path == nil {
		return 0, false
	}
	path.mu.Lock()
	defer path.mu.Unlock()
	return latency, conn.controlOnly || path.dataFailure.IsZero()
}
