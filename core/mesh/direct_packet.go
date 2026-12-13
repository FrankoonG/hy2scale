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
	directRoom // a packet of the signalling room's own QUIC
	directLost = 3 * time.Second
)

// directPath is a punched UDP path to one member. It belongs to the network's
// member link, not to the room that signalled it, so closing or rotating that
// room leaves it up. local and tag are the two room tags of the punch and bind
// its AEAD; plane and roomTag are the room whose own QUIC and member-help
// frames may also use it, rebound to a newer room when that one is gone.
type directPath struct {
	link        *memberLink
	device      DeviceID
	local, tag  Tag
	plane       *relay
	roomTag     Tag
	public      bool // signalled through public rendezvous: ends when the device turns it off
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

func (link *memberLink) installDirect(plane *relay, device DeviceID, local, tag Tag, socket net.PacketConn, remote net.Addr, release func(), key [32]byte) {
	link.startDirect(plane, device, local, tag, socket, remote, release, key)
}

func (link *memberLink) listenDirect(plane *relay, device DeviceID, local, tag Tag, socket net.PacketConn, key [32]byte) <-chan struct{} {
	return link.startDirect(plane, device, local, tag, socket, nil, nil, key)
}

func (link *memberLink) startDirect(plane *relay, device DeviceID, local, tag Tag, socket net.PacketConn, remote net.Addr, release func(), key [32]byte) <-chan struct{} {
	block, _ := aes.NewCipher(key[:])
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		panic(err)
	}
	path := &directPath{link: link, device: device, local: local, tag: tag, plane: plane, roomTag: tag, public: plane != nil && plane.public, socket: socket, aead: aead, remote: remote, done: make(chan struct{})}
	link.mu.Lock()
	accepted := link.ctx.Err() == nil && device != "" && len(link.paths[device]) < 4 && len(link.paths) < 128
	if accepted {
		link.paths[device] = append(link.paths[device], path)
		link.pathWorkers.Add(1)
	}
	link.mu.Unlock()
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
	link := path.link
	defer link.pathWorkers.Done()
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
		link.mu.Lock()
		for index, item := range link.paths[path.device] {
			if item == path {
				paths := link.paths[path.device]
				link.paths[path.device] = append(paths[:index], paths[index+1:]...)
				break
			}
		}
		if len(link.paths[path.device]) == 0 {
			delete(link.paths, path.device)
		}
		link.mu.Unlock()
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
		nonce, public := path.nonce, path.public
		path.mu.Unlock()
		if (ack.IsZero() && now.Sub(started) >= 10*time.Second) || (!ack.IsZero() && now.Sub(ack) >= directLost) || !link.peerAllowed(path.device) ||
			public && !link.manager.publicActive() {
			return
		}
		if remote != nil {
			path.write(remote, directProbe, nonce[:])
		}
		select {
		case <-link.ctx.Done():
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
	body := path.aead.Seal(nil, nil, append([]byte{kind}, data...), directAAD(path.local, path.tag))
	_, err := path.socket.WriteTo(body, remote)
	return err
}

func (path *directPath) writeData(remote net.Addr, kind byte, data []byte, canRelay bool) bool {
	path.mu.Lock()
	inCooldown := time.Since(path.dataFailure) < directLost
	path.mu.Unlock()
	if canRelay && inCooldown {
		return false
	}
	err := path.write(remote, kind, data)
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
		data, err := path.aead.Open(nil, nil, buffer[:n], directAAD(path.tag, path.local))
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
		plane, roomTag := path.plane, path.roomTag
		path.mu.Unlock()
		switch kind {
		case directProbe:
			if len(body) == len(path.nonce) {
				path.write(remote, directAck, body)
			}
		case directData:
			path.link.enqueue(path.device, body)
		case directRoom:
			if plane != nil && plane.packets.ctx.Err() == nil {
				plane.packets.enqueue(roomTag, body)
			}
		case directControl:
			if plane != nil && plane.packets.ctx.Err() == nil &&
				len(body) > 0 && len(body) <= publicBodyLimit && body[0] == memberHelpFrame {
				plane.packets.offerMemberHelp(Frame{Sender: roomTag, Body: body})
			}
		}
	}
}

// direct returns a live path to device (acknowledged within directLost).
func (link *memberLink) direct(device DeviceID) (*directPath, net.Addr, time.Duration) {
	if link == nil {
		return nil, nil, 0
	}
	link.mu.Lock()
	defer link.mu.Unlock()
	for _, path := range link.paths[device] {
		path.mu.Lock()
		remote, ack, latency := path.remote, path.ack, path.latency
		path.mu.Unlock()
		if remote != nil && time.Since(ack) < directLost {
			return path, remote, latency
		}
	}
	return nil, nil, 0
}

// roomDirect is a live path signalled by plane to the member holding tag
// there: the room's own QUIC uses it as before.
func (link *memberLink) roomDirect(plane *relay, tag Tag) (*directPath, net.Addr) {
	if link == nil {
		return nil, nil
	}
	link.mu.Lock()
	defer link.mu.Unlock()
	for _, paths := range link.paths {
		for _, path := range paths {
			path.mu.Lock()
			remote, ack, matches := path.remote, path.ack, path.plane == plane && path.roomTag == tag
			path.mu.Unlock()
			if matches && remote != nil && time.Since(ack) < directLost {
				return path, remote
			}
		}
	}
	return nil, nil
}

// rebind attaches device's paths whose room is gone to plane, where device
// holds tag: both ends see the member in that room and rebind alike.
func (link *memberLink) rebind(plane *relay, device DeviceID, tag Tag) {
	if link == nil {
		return
	}
	link.mu.Lock()
	defer link.mu.Unlock()
	for _, path := range link.paths[device] {
		path.mu.Lock()
		if path.plane == nil || path.plane.packets.ctx.Err() != nil {
			path.plane, path.roomTag, path.public = plane, tag, plane.public
		}
		path.mu.Unlock()
	}
}

// planeDirect is a live path to device signalled by plane (member-help frames
// over it reach that room only).
func (link *memberLink) planeDirect(plane *relay, device DeviceID) (*directPath, net.Addr) {
	if link == nil {
		return nil, nil
	}
	link.mu.Lock()
	defer link.mu.Unlock()
	for _, path := range link.paths[device] {
		path.mu.Lock()
		remote, ack, matches := path.remote, path.ack, path.plane == plane
		path.mu.Unlock()
		if matches && remote != nil && time.Since(ack) < directLost {
			return path, remote
		}
	}
	return nil, nil
}

func (link *memberLink) outboundDirect(device DeviceID) (time.Duration, bool) {
	path, _, latency := link.direct(device)
	if path == nil {
		return 0, false
	}
	path.mu.Lock()
	defer path.mu.Unlock()
	return latency, path.dataFailure.IsZero()
}
