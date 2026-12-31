package mesh

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

const (
	dhtTableLimit       = 256
	dhtSeedLimit        = 32
	dhtRateLimit        = 2048
	dhtOperationTimeout = 25 * time.Second
	dhtQueryTimeout     = 2 * time.Second
	dhtPutTimeout       = 10 * time.Second
	dhtNodeInterval     = 201 * time.Millisecond
	dhtNodeLifetime     = 24 * time.Hour
	dhtVoteLifetime     = 10 * time.Minute
)

var ErrDHTBusy = errors.New("DHT operation capacity reached")

// DHTNode is an observed routing contact. Persisted contacts expire one day
// after their last valid response.
type DHTNode struct {
	ID   [20]byte
	Addr netip.AddrPort
	Seen time.Time
}

type DHTOptions struct {
	Bootstrap    []netip.AddrPort
	AllowPrivate bool
	// Routing callbacks must be safe across directory instances. Replacing a
	// runtime can overlap an old instance's final save with a new load. A
	// shared store should merge contacts by address and latest Seen timestamp.
	LoadRoutingTable func() ([]DHTNode, error)
	SaveRoutingTable func([]DHTNode) error
	Now              func() time.Time
}

type dhtTransaction struct {
	addr netip.AddrPort
	id   [4]byte // as several common clients use (8 bytes was unusual)
}

type dhtVote struct {
	addr netip.AddrPort
	seen time.Time
}

// dhtPublication is this device's last put of a target.
type dhtPublication struct {
	at      time.Time
	busy    bool // a put is under way
	value   []byte
	changes int // puts of a changed value within DHTRepublishInterval of the one before
}

// dhtContent is a record's plain value, how to read one found (false: not
// this writer's), and whether two values say the same.
type dhtContent struct {
	value []byte
	read  func(DHTRecord) ([]byte, bool)
	same  func(left, right []byte) bool
}

type dhtObservation struct {
	sequence int64
	digest   [32]byte
	seen     time.Time
}

// DHTDirectory is a BEP 43 read-only IPv4 client: it never serves requests, but
// can publish to other nodes. It does not claim inbound public reachability
// based on reflected addresses. Its socket is owned exclusively by the directory.
type DHTDirectory struct {
	conn          atomic.Pointer[net.UDPConn] // replaced by Rebind
	id            atomic.Pointer[[20]byte]      // likewise
	permitPrivate bool
	now           func() time.Time
	save          func([]DHTNode) error
	saveMu        sync.Mutex
	sendMu        sync.Mutex
	closeOnce     sync.Once
	closeErr      error
	closing       chan struct{} // Close was called
	done          chan struct{}
	operations    chan struct{}

	mu         sync.Mutex
	seeds      []netip.AddrPort
	table      map[netip.AddrPort]DHTNode
	votes      map[netip.Addr]dhtVote
	nextSend   map[netip.Addr]time.Time
	pending    map[dhtTransaction]chan dhtDict
	publishing map[[20]byte]dhtPublication
	observed   map[[20]byte]dhtObservation
}

// NewDHTDirectory opens a local UDP socket and restores optional routing state.
// No network traffic is sent until an explicit operation is called.
func NewDHTDirectory(options DHTOptions) (*DHTDirectory, error) {
	now := options.Now
	if now == nil {
		now = time.Now
	}
	directory := &DHTDirectory{
		permitPrivate: options.AllowPrivate, now: now, save: options.SaveRoutingTable,
		closing: make(chan struct{}), done: make(chan struct{}), operations: make(chan struct{}, 4),
		table: make(map[netip.AddrPort]DHTNode), votes: make(map[netip.Addr]dhtVote),
		nextSend: make(map[netip.Addr]time.Time), pending: make(map[dhtTransaction]chan dhtDict),
		publishing: make(map[[20]byte]dhtPublication), observed: make(map[[20]byte]dhtObservation),
	}
	directory.renew()
	directory.AddBootstrap(options.Bootstrap...)
	if options.LoadRoutingTable != nil {
		nodes, err := options.LoadRoutingTable()
		if err != nil {
			return nil, err
		}
		instant := now()
		for _, node := range nodes {
			node.Addr = dhtNormalize(node.Addr)
			if directory.usable(node.Addr) && node.ID != ([20]byte{}) && !node.Seen.After(instant) && instant.Sub(node.Seen) < dhtNodeLifetime {
				directory.remember(node)
			}
		}
	}
	conn, err := listenDHT()
	if err != nil {
		return nil, err
	}
	directory.conn.Store(conn)
	go directory.readLoop()
	return directory, nil
}

func listenDHT() (*net.UDPConn, error) {
	listen := net.ListenConfig{Control: publicControl}
	conn, err := listen.ListenPacket(context.Background(), "udp4", ":0")
	if err != nil {
		return nil, err
	}
	return conn.(*net.UDPConn), nil
}

// renew takes a new node ID.
func (directory *DHTDirectory) renew() {
	var id [20]byte
	rand.Read(id[:])
	directory.id.Store(&id)
}

// Rebind moves the directory to a new socket (see SetPublicControl), under a
// new node ID: who sees the device in two networks is not told by it that it
// is the same one. What was asked from the old socket goes unanswered.
func (directory *DHTDirectory) Rebind() error {
	directory.sendMu.Lock()
	defer directory.sendMu.Unlock()
	select {
	case <-directory.closing:
		return net.ErrClosed
	default:
	}
	conn, err := listenDHT()
	if err != nil {
		return err
	}
	directory.renew()
	directory.mu.Lock()
	clear(directory.votes) // of the old socket's address
	directory.mu.Unlock()
	return directory.conn.Swap(conn).Close()
}

func dhtNormalize(addr netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
}

func (directory *DHTDirectory) usable(addr netip.AddrPort) bool {
	if !directory.permitPrivate {
		return usableDHTBootstrap(addr)
	}
	return validDHTContact(addr)
}

func validDHTContact(addr netip.AddrPort) bool {
	ip := addr.Addr()
	return addr.Port() != 0 && ip.Is4() && (ip.IsLoopback() || ip.IsGlobalUnicast())
}

func usableDHTBootstrap(addr netip.AddrPort) bool {
	ip := addr.Addr()
	if !ip.Is4() || addr.Port() == 0 {
		return false
	}
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	octets := ip.As4()
	return octets[0] != 0 && octets[0] < 224 && !(octets[0] == 100 && octets[1]&192 == 64) && !(octets[0] == 198 && octets[1]&254 == 18)
}

// AddBootstrap adds numeric contacts from an authenticated peer or invite.
// Unresponsive contacts never become persisted routing nodes.
func (directory *DHTDirectory) AddBootstrap(addrs ...netip.AddrPort) {
	directory.mu.Lock()
	defer directory.mu.Unlock()
	for _, addr := range addrs {
		if len(directory.seeds) == dhtSeedLimit {
			break
		}
		addr = dhtNormalize(addr)
		if !directory.usable(addr) {
			continue
		}
		duplicate := false
		for _, known := range directory.seeds {
			duplicate = duplicate || known == addr
		}
		if !duplicate {
			directory.seeds = append(directory.seeds, addr)
		}
	}
}

func (directory *DHTDirectory) remember(node DHTNode) {
	if previous, ok := directory.table[node.Addr]; ok {
		if previous.Seen.After(node.Seen) {
			return
		}
	} else if len(directory.table) == dhtTableLimit {
		var oldest DHTNode
		for _, existing := range directory.table {
			if !oldest.Addr.IsValid() || existing.Seen.Before(oldest.Seen) {
				oldest = existing
			}
		}
		if oldest.Seen.After(node.Seen) {
			return
		}
		delete(directory.table, oldest.Addr)
	}
	directory.table[node.Addr] = node
}

func (directory *DHTDirectory) RoutingTable() []DHTNode {
	now := directory.now()
	directory.mu.Lock()
	defer directory.mu.Unlock()
	nodes := make([]DHTNode, 0, len(directory.table))
	for _, node := range directory.table {
		if now.Sub(node.Seen) < dhtNodeLifetime {
			nodes = append(nodes, node)
		}
	}
	sort.Slice(nodes, func(left, right int) bool { return nodes[left].Addr.Compare(nodes[right].Addr) < 0 })
	return nodes
}

// SaveRoutingTable invokes the optional persistence callback with a detached snapshot.
func (directory *DHTDirectory) SaveRoutingTable() error {
	if directory.save == nil {
		return nil
	}
	directory.saveMu.Lock()
	defer directory.saveMu.Unlock()
	return directory.save(directory.RoutingTable())
}

// Close stops the socket and saves observed routing state.
func (directory *DHTDirectory) Close() error {
	directory.closeOnce.Do(func() {
		directory.sendMu.Lock()
		close(directory.closing)
		directory.conn.Load().Close()
		directory.sendMu.Unlock()
		<-directory.done
		directory.closeErr = directory.SaveRoutingTable()
	})
	return directory.closeErr
}

func dhtCompactAddr(raw []byte) netip.AddrPort {
	if len(raw) != 6 {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte(raw[:4])), binary.BigEndian.Uint16(raw[4:]))
}

// ExternalAddr reports a fresh strict majority from at least two different
// responder IPs. The result describes this UDP socket, not a punching socket.
func (directory *DHTDirectory) ExternalAddr() (netip.AddrPort, bool) {
	now := directory.now()
	directory.mu.Lock()
	defer directory.mu.Unlock()
	total := 0
	counts := make(map[netip.AddrPort]int)
	for ip, vote := range directory.votes {
		if now.Sub(vote.seen) >= dhtVoteLifetime {
			delete(directory.votes, ip)
			continue
		}
		total++
		counts[vote.addr]++
	}
	for addr, count := range counts {
		if count >= 2 && count > total/2 {
			return addr, true
		}
	}
	return netip.AddrPort{}, false
}

func (directory *DHTDirectory) readLoop() {
	defer close(directory.done)
	var buffer [65536]byte
	for {
		conn := directory.conn.Load()
		count, source, err := conn.ReadFromUDPAddrPort(buffer[:])
		if err != nil && count == 0 && directory.conn.Load() != conn {
			continue // Rebind
		}
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			if count != 0 {
				continue
			}
			return
		}
		if count > dhtMaxPacket {
			continue
		}
		packet, err := dhtDecode(bytes.Clone(buffer[:count]))
		if err != nil || len(packet.bytes("t")) != 4 {
			continue
		}
		kind := string(packet.bytes("y"))
		if kind != "r" && kind != "e" {
			continue
		}
		reply, _ := packet["r"].(dhtDict)
		if kind == "r" && (len(reply.bytes("id")) != 20 || ([20]byte(reply.bytes("id")) == [20]byte{})) {
			continue
		}
		transaction := dhtTransaction{addr: dhtNormalize(source), id: [4]byte(packet.bytes("t"))}
		now := directory.now()
		directory.mu.Lock()
		if result, pending := directory.pending[transaction]; pending {
			delete(directory.pending, transaction)
			if kind == "r" {
				if readOnly, _ := packet["ro"].(int64); readOnly != 1 {
					directory.remember(DHTNode{ID: [20]byte(reply.bytes("id")), Addr: transaction.addr, Seen: now})
				}
				reported := dhtCompactAddr(packet.bytes("ip"))
				if directory.usable(reported) {
					if len(directory.votes) >= dhtTableLimit {
						for ip, vote := range directory.votes {
							if now.Sub(vote.seen) >= dhtVoteLifetime {
								delete(directory.votes, ip)
							}
						}
					}
					if _, known := directory.votes[transaction.addr.Addr()]; known || len(directory.votes) < dhtTableLimit {
						directory.votes[transaction.addr.Addr()] = dhtVote{addr: reported, seen: now}
					}
				}
			} else {
				reply = nil
			}
			result <- reply
		}
		directory.mu.Unlock()
	}
}

func (directory *DHTDirectory) query(ctx context.Context, addr netip.AddrPort, method string, args dhtDict) dhtDict {
	transaction := dhtTransaction{addr: addr}
	rand.Read(transaction.id[:])
	result := make(chan dhtDict, 1)
	directory.mu.Lock()
	if _, collision := directory.pending[transaction]; collision {
		directory.mu.Unlock()
		return nil
	}
	directory.pending[transaction] = result
	directory.mu.Unlock()
	defer func() {
		directory.mu.Lock()
		delete(directory.pending, transaction)
		directory.mu.Unlock()
	}()
	id := directory.id.Load()
	args["id"] = id[:]
	// no "v": claiming a client (libtorrent) whose other traits (BEP 42 node
	// id, not read-only) this directory does not have would stand out more
	// than a read-only node (BEP 43) without a version
	packet := dhtEncode(nil, dhtDict{"t": transaction.id[:], "y": "q", "q": method, "a": args, "ro": int64(1)})
	if len(packet) > dhtMaxPacket || ctx.Err() != nil {
		return nil
	}
	if err := directory.send(ctx, addr, id, packet); err != nil {
		return nil
	}
	timeout := dhtQueryTimeout
	if method == "put" {
		timeout = dhtPutTimeout
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case reply := <-result:
		return reply
	case <-timer.C:
	case <-ctx.Done():
	case <-directory.done:
	}
	return nil
}

// send sends packet, made for the node ID id, in its turn; not from a socket
// that came with another ID meanwhile (Rebind).
func (directory *DHTDirectory) send(ctx context.Context, endpoint netip.AddrPort, id *[20]byte, packet []byte) error {
	ip := endpoint.Addr()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		directory.sendMu.Lock()
		if directory.id.Load() != id {
			directory.sendMu.Unlock()
			return net.ErrClosed
		}
		now := time.Now()
		delay := directory.nextSend[ip].Sub(now)
		if delay <= 0 {
			if len(directory.nextSend) >= dhtRateLimit {
				for addr, until := range directory.nextSend {
					if !until.After(now) {
						delete(directory.nextSend, addr)
					}
				}
			}
			if len(directory.nextSend) >= dhtRateLimit {
				directory.sendMu.Unlock()
				return ErrDHTBusy
			}
			if err := ctx.Err(); err != nil {
				directory.sendMu.Unlock()
				return err
			}
			_, err := directory.conn.Load().WriteToUDPAddrPort(packet, endpoint)
			directory.nextSend[ip] = time.Now().Add(dhtNodeInterval)
			directory.sendMu.Unlock()
			return err
		}
		directory.sendMu.Unlock()
		timer := time.NewTimer(delay)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-directory.done:
			timer.Stop()
			return net.ErrClosed
		}
	}
}
