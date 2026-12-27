package msess

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// Mode selects the subflow scheduler.
type Mode uint8

const (
	ModeSelector Mode = 1 // quality: one active subflow, lossless switch
	ModeBond     Mode = 2 // aggregate (before 1.5.0): every subflow carries data
	// ModeAdaptive: aggregate — the ingress decides which subflows carry
	// data and how fast (fSched); light flows take one path like quality,
	// bulk flows move to and spread over the others (adaptive.go).
	ModeAdaptive Mode = 3
)

// Tunables. Variables so tests can shrink the time scales.
var (
	Window       = 8 << 20               // max unacked bytes per direction (= a relay stream's window)
	SegmentSize  = 16 << 10              // DATA payload
	AckEvery     = 64 << 10              // ACK after this many delivered bytes...
	AckDelay     = 20 * time.Millisecond // ...or this long after the first undelivered ACK
	PingBusy     = 50 * time.Millisecond // per-subflow PING while data is in flight
	PingIdle     = 10 * time.Second      // PING on an idle subflow
	DeadMin      = 3 * time.Second       // floor for "no PONG" subflow death
	OrphanBudget = 15 * time.Second      // default grace: no live subflow for this long → abort
	LingerBudget = 90 * time.Second      // closed but not drained for this long → abort
	WriteTimeout = 30 * time.Second      // a subflow write stuck this long is dead

	PacketQueue = 1 << 20           // bytes of datagrams buffered per direction (oldest dropped)
	PacketPing  = time.Second       // per-subflow PING while a packet session is active
	PacketIdle  = 180 * time.Second // packet session without any datagram for this long → closed

	// StreamIdle: a stream session without data in either direction for this
	// long is reset by whichever side notices first (the 10 min idle limit
	// of plain relay streams). PINGs keep a session's paths alive, so without
	// it a connection whose user and target both went quiet — or whose target
	// ignores the user's FIN — would hold its target socket forever.
	StreamIdle = 10 * time.Minute
)

// What a peer may make this end hold beside the bytes counted above. An
// honest peer stays far below them.
const (
	// maxSegments: separate pieces of data waiting for what comes before
	// them (small ones in a row are joined). Each new one may move them all.
	maxSegments = 16 << 10
	// maxCtrl: control frames waiting to be written to one subflow.
	maxCtrl = 4 << 10
	// dgramCost: what a waiting datagram counts beside its bytes.
	dgramCost = 32
	// maxPeerSubflows: subflows of one session here. The peer opens at most
	// MaxSubflows; the rest are those whose end was not noticed yet.
	maxPeerSubflows = 64
)

// ErrAborted is returned after the session was reset by either side.
var ErrAborted = errors.New("msess: session aborted")

type span struct {
	off uint64
	n   int
}

type oooSeg struct {
	off  uint64
	data []byte
}

type pingRec struct {
	at      time.Time
	written uint64
}

type subflow struct {
	s     *session
	id    uint32
	path  string
	conn  net.Conn
	br    *bufio.Reader
	ctrl  [][]byte // queued control frames (guarded by s.mu)
	ackAt int      // where in ctrl the queued ACK is, plus 1 (0 = none)
	infl  []span   // DATA spans written here and not yet acked
	txSeq uint32
	rxSeq uint32

	written   uint64 // DATA payload bytes written
	pongMark  uint64 // written-watermark proven delivered by the latest PONG
	rateMark  uint64 // pongMark at the start of the current rate interval
	rateAt    time.Time
	pings     map[uint32]pingRec
	pingSeq   uint32
	lastPing  time.Time
	capPinged uint64 // written-watermark covered by the last cap-hit PING
	srtt      time.Duration
	minRTT    time.Duration
	lastRTT   [3]time.Duration // the latest PING round trips (lastRTTn of them)
	lastRTTn  int
	rate      float64 // bytes/s, decaying max of PONG-proven delivery rate
	added     time.Time
	lastRx    time.Time // last frame received

	dead     bool
	retiring bool
	// selector (selector.go): when it stopped being the data carrier, and
	// whether it holds one of the process's standby slots
	idleSince time.Time
	standby   atomic.Bool
	// adaptive (adaptive.go): this end may send DATA on it (carry), at most
	// capRate bytes/s (0 = no cap; a token bucket)
	carry   bool
	capRate float64
	capTok  float64
	capAt   time.Time
	// what the peer was last told (client side)
	toldCarry bool
	toldCap   float64
	told      bool
	// the path's shared in-flight bound (gate.go)
	gate      *gate
	gateHeld  int64
	gateToken uint64
	toldGate  uint64
	toldLimit int64
	// suspect: it stopped answering while others still do; what it held was
	// sent again elsewhere and it gets no new DATA until a PING sent after
	// suspectAt is answered (multi-carrier sessions; suspectLocked)
	suspect   bool
	suspectAt time.Time
}

// oldestPingLocked: when the oldest unanswered PING was sent (zero: none).
func (sf *subflow) oldestPingLocked() time.Time {
	var oldest time.Time
	for _, r := range sf.pings {
		if oldest.IsZero() || r.at.Before(oldest) {
			oldest = r.at
		}
	}
	return oldest
}

// SuspectMin: the shortest silence (oldest PING unanswered) that makes a
// carrier suspect.
var SuspectMin = 400 * time.Millisecond

// suspectAfter: how long sf may leave its oldest PING unanswered before it
// counts as suspect — a few of its RTTs, plus draining what it holds (its
// PINGs queue behind its own data).
func (sf *subflow) suspectAfter() time.Duration {
	d := max(SuspectMin, 3*sf.minRTT, 2*sf.srtt)
	if sf.rate > 0 {
		d += time.Duration(1.5 * float64(sf.inflight()) / sf.rate * float64(time.Second))
	}
	return d
}

// overdueLocked: sf holds data and its oldest PING is past suspectAfter.
func (sf *subflow) overdueLocked(now time.Time) bool {
	o := sf.oldestPingLocked()
	return !o.IsZero() && len(sf.infl) > 0 && now.Sub(o) > sf.suspectAfter()
}

// answering: sf's oldest PING (if any) is within its own expected time.
func (sf *subflow) answering(now time.Time) bool {
	o := sf.oldestPingLocked()
	return o.IsZero() || now.Sub(o) <= sf.suspectAfter()
}

// releaseStandby frees the subflow's standby slot (once).
func (sf *subflow) releaseStandby() {
	if sf.standby.CompareAndSwap(true, false) {
		standbyLive.Add(-1)
	}
}

func (sf *subflow) inflight() uint64 { return sf.written - sf.pongMark }

// capacity: in-flight bytes this subflow may hold, ≈ two rounds of its
// proven delivery rate. Keeps a subflow's own queue (and thus PING
// latency) short so death detection and migration stay fast. In-flight is
// released only by PONGs (one per PingBusy), so a round must span the PING
// interval: otherwise the rate estimate (≤ cap per interval) and the cap
// hold each other down.
func (sf *subflow) capacity() uint64 {
	rtt := sf.minRTT
	if rtt <= 0 {
		rtt = 50 * time.Millisecond
	}
	c := uint64(2 * sf.rate * (rtt + PingBusy + 50*time.Millisecond).Seconds())
	if c < 128<<10 {
		c = 128 << 10
	}
	if c > uint64(Window) {
		c = uint64(Window)
	}
	return c
}

// deadline: how long the oldest outstanding PING may stay unanswered.
func (sf *subflow) deadline() time.Duration {
	d := 3 * sf.srtt
	if sf.rate > 0 {
		d += time.Duration(float64(sf.inflight()) / sf.rate * float64(time.Second))
	}
	if d < DeadMin {
		d = DeadMin
	}
	return d
}

type session struct {
	mu   sync.Mutex
	cond *sync.Cond

	id       [16]byte
	mode     Mode
	isServer bool
	logf     func(string, ...any)
	onEvent  func(ev string, sf *subflow) // path manager hook (client side)
	// server side, for diagnostics: who opened it (Label) and its target
	src, target string

	// send
	sq       ring // bytes [sBase, sBase+sq.Len())
	sBase    uint64
	sNext    uint64 // first never-sent offset
	retx     []span // ascending, need (re)sending
	wFin     bool
	finOff   uint64
	finOn    *subflow
	finAcked bool
	lastAdv  time.Time // sBase last advanced
	rescueAt uint64    // sBase value last rescued (^0 = none)

	// receive
	rq        ring   // in-order, undelivered; its first byte is offset rRead
	rRead     uint64 // delivered to consumer == our ACK
	ooo       []oooSeg
	oooBytes  int
	peerFin   bool
	peerFinAt uint64
	rDiscard  bool
	ackSent   uint64
	ackFlags  byte
	ackDue    time.Time
	reAck     bool // the carrier of our last ACK may have died with it

	subs      []*subflow
	gates     *gateTable // exit side: the ingress's path gates (gate.go)
	nextSub   uint32
	active    *subflow          // selector data carrier
	canSwitch bool              // client: the exit takes fMode (Conn.Retarget)
	pathBytes map[string]uint64 // payload bytes per path, both directions (live view)

	// packet (datagram) sessions: UDP flows. Unreliable by design — only the
	// carrier survives path changes and the exit keeps one target socket.
	packet     bool
	dgOut      [][]byte
	dgOutBytes int
	dgIn       [][]byte
	dgInBytes  int
	lastDgram  time.Time
	lastData   time.Time // stream data written by the app or received

	closed    bool // app closed its side
	closedAt  time.Time
	dead      bool
	err       error
	noSubFrom time.Time
	orphan    time.Duration // 0 = OrphanBudget; path manager may shorten
	done      chan struct{}

	rDeadline, wDeadline time.Time
	rTimer, wTimer       *time.Timer

	// memory budget (budget.go); all zero without one on either side
	bud        *Budget
	heldOut    int64     // counted into bud: to send,
	heldIn     int64     // received (or the window announced)
	rwnd       int       // the receive window (tuneWindowLocked)...
	rwAt       time.Time // ...judged since, from this offset
	rwFrom     uint64
	lastIn     time.Time // stream data received
	wFull      int       // writers waiting for room in sq
	wndEnd     uint64    // end of the receive window last announced
	wndSerial  uint32
	peerWnd    bool // the peer announced a window:
	peerEnd    uint64
	peerSerial uint32
}

func newSession(id [16]byte, mode Mode, isServer bool, logf func(string, ...any)) *session {
	s := &session{id: id, mode: mode, isServer: isServer, logf: logf, done: make(chan struct{}), pathBytes: map[string]uint64{},
		noSubFrom: time.Now(), lastAdv: time.Now(), lastData: time.Now(), rescueAt: ^uint64(0)}
	s.cond = sync.NewCond(&s.mu)
	if s.logf == nil {
		s.logf = func(string, ...any) {}
	}
	if !isServer {
		clientLive.Add(1)
	}
	go s.manage()
	return s
}

func (s *session) sidShort() string { return fmt.Sprintf("%x", s.id[:4]) }

// ---------------------------------------------------------------- app side

func (s *session) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.packet {
		return s.writeDgramLocked(p)
	}
	n := 0
	for len(p) > 0 {
		lim := s.sendLimitLocked()
		for !s.dead && !s.wFin && s.sq.Len() >= lim {
			if !s.wDeadline.IsZero() && !time.Now().Before(s.wDeadline) {
				return n, os.ErrDeadlineExceeded
			}
			s.wFull++
			s.cond.Wait()
			s.wFull--
			lim = s.sendLimitLocked()
		}
		if s.dead {
			return n, s.errLocked()
		}
		if s.wFin {
			return n, net.ErrClosed
		}
		if !s.wDeadline.IsZero() && !time.Now().Before(s.wDeadline) {
			return n, os.ErrDeadlineExceeded
		}
		k := lim - s.sq.Len()
		if k > len(p) {
			k = len(p)
		}
		s.lastData = time.Now()
		s.sq.push(p[:k], lim)
		s.accountLocked()
		p = p[k:]
		n += k
		s.cond.Broadcast()
	}
	return n, nil
}

func (s *session) Read(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.packet {
		return s.readDgramLocked(p)
	}
	for s.rq.Len() == 0 {
		if s.peerFin && s.rRead >= s.peerFinAt {
			return 0, io.EOF
		}
		if s.dead {
			return 0, s.errLocked()
		}
		if s.rDiscard {
			return 0, net.ErrClosed
		}
		if !s.rDeadline.IsZero() && !time.Now().Before(s.rDeadline) {
			return 0, os.ErrDeadlineExceeded
		}
		s.cond.Wait()
	}
	n := s.rq.read(p)
	s.rRead += uint64(n)
	if s.bud != nil {
		s.tuneWindowLocked(time.Now())
	}
	s.maybeAckLocked(false)
	return n, nil
}

func (s *session) writeDgramLocked(p []byte) (int, error) {
	if s.dead || s.closed {
		return 0, s.errLocked()
	}
	if len(p) > 0xFFFF-hdrLen-4 {
		return 0, errors.New("msess: datagram too large")
	}
	s.dgOut = append(s.dgOut, append([]byte(nil), p...))
	s.dgOutBytes += len(p) + dgramCost
	for lim := s.packetLimitLocked(s.heldOut); s.dgOutBytes > lim && len(s.dgOut) > 1; { // no path yet: keep the newest
		s.dgOutBytes -= len(s.dgOut[0]) + dgramCost
		s.dgOut = s.dgOut[1:]
	}
	s.accountLocked()
	s.lastDgram = time.Now()
	s.cond.Broadcast()
	return len(p), nil
}

func (s *session) readDgramLocked(p []byte) (int, error) {
	for len(s.dgIn) == 0 {
		if s.dead || s.closed {
			return 0, s.errLocked()
		}
		if !s.rDeadline.IsZero() && !time.Now().Before(s.rDeadline) {
			return 0, os.ErrDeadlineExceeded
		}
		s.cond.Wait()
	}
	d := s.dgIn[0]
	s.dgIn = s.dgIn[1:]
	s.dgInBytes -= len(d) + dgramCost
	s.accountLocked()
	return copy(p, d), nil
}

// CloseWrite ends our direction after everything written so far.
func (s *session) CloseWrite() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.wFin {
		s.wFin = true
		s.finOff = s.sBase + uint64(s.sq.Len())
		s.cond.Broadcast()
	}
	return nil
}

// Close ends the app's use: pending writes are still delivered (like
// TCP), further inbound data is discarded, and the session tears down
// once both directions are complete or LingerBudget passes.
func (s *session) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	if s.packet { // no FIN for datagrams: tell the exit to drop its socket
		s.closed = true
		s.abortLocked(net.ErrClosed, true)
		return nil
	}
	s.closed = true
	s.closedAt = time.Now()
	if !s.wFin {
		s.wFin = true
		s.finOff = s.sBase + uint64(s.sq.Len())
	}
	s.rDiscard = true
	if s.rq.Len() > 0 {
		s.rRead += uint64(s.rq.Len())
		s.rq.reset()
		s.accountLocked()
	}
	s.maybeAckLocked(true)
	s.cond.Broadcast()
	return nil
}

func (s *session) SetReadDeadline(t time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rDeadline = t
	s.rTimer = s.armLocked(s.rTimer, t)
	return nil
}

func (s *session) SetWriteDeadline(t time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.wDeadline = t
	s.wTimer = s.armLocked(s.wTimer, t)
	return nil
}

func (s *session) armLocked(tm *time.Timer, t time.Time) *time.Timer {
	if tm != nil {
		tm.Stop()
	}
	if t.IsZero() {
		return nil
	}
	return time.AfterFunc(time.Until(t), func() {
		s.mu.Lock()
		s.cond.Broadcast()
		s.mu.Unlock()
	})
}

func (s *session) errLocked() error {
	if s.err != nil {
		return s.err
	}
	return ErrAborted
}

// abort resets the session (both sides) with err.
func (s *session) abort(err error) {
	s.mu.Lock()
	s.abortLocked(err, true)
	s.mu.Unlock()
}

func (s *session) abortLocked(err error, tellPeer bool) {
	if s.dead {
		return
	}
	s.dead = true
	s.err = err
	s.releaseLocked()
	if tellPeer {
		msg := []byte(err.Error())
		if len(msg) > 512 {
			msg = msg[:512]
		}
		for _, sf := range s.subs {
			sf.queueCtrl(fRst, msg)
		}
	}
	subs := append([]*subflow(nil), s.subs...) // killLocked edits s.subs in place
	s.cond.Broadcast()
	close(s.done)
	// give writers a moment to flush the RST, then drop the carriers
	go func() {
		time.Sleep(200 * time.Millisecond)
		for _, sf := range subs {
			sf.conn.Close()
		}
	}()
}

// ---------------------------------------------------------------- subflows

// attach adds a connected subflow (handshake already done).
func (s *session) attach(conn net.Conn, br *bufio.Reader, id uint32, path string) *subflow {
	sf := &subflow{s: s, id: id, path: path, conn: conn, br: br, pings: map[uint32]pingRec{},
		added: time.Now(), rateAt: time.Now(), idleSince: time.Now()}
	s.mu.Lock()
	if s.dead {
		s.mu.Unlock()
		conn.Close()
		return nil
	}
	if s.isServer && len(s.subs) >= maxPeerSubflows {
		s.dropQuietestLocked()
	}
	s.subs = append(s.subs, sf)
	if s.mode == ModeSelector && s.active == nil && !s.isServer {
		s.active = sf
	}
	if s.isServer && s.mode == ModeSelector && s.active == nil {
		s.active = sf
	}
	if s.mode == ModeAdaptive {
		// the opening subflow carries; a joined one waits for the ingress
		// (client: its path manager; exit: an fSched from the ingress)
		if s.isServer {
			sf.carry = id == 1
		} else {
			if s.active == nil {
				s.active = sf
			}
			// the exit's default: only the opening subflow carries
			sf.told, sf.toldCarry = true, id == 1
			sf.carry = sf.toldCarry
			if s.active == sf {
				s.schedLocked(sf, true, 0, false)
			}
		}
	}
	s.noSubFrom = time.Time{}
	sf.queuePingLocked(time.Now())
	if s.bud != nil && !s.packet && s.wndSerial == 0 {
		s.maybeAckLocked(true) // the window, before the peer's first data
	}
	s.cond.Broadcast()
	s.mu.Unlock()
	go sf.readLoop()
	go sf.writeLoop()
	return sf
}

// dropQuietestLocked ends the subflow nothing came over for the longest.
func (s *session) dropQuietestLocked() {
	var q *subflow
	var since time.Time
	for _, sf := range s.subs {
		at := sf.lastRx
		if at.Before(sf.added) {
			at = sf.added
		}
		if q == nil || at.Before(since) {
			q, since = sf, at
		}
	}
	if q != nil {
		s.killLocked(q, errors.New("too many subflows"))
	}
}

func (sf *subflow) queueCtrl(typ byte, payload []byte) {
	b := appendHdr(make([]byte, 0, hdrLen+len(payload)), typ, 0, len(payload))
	sf.ctrl = append(sf.ctrl, append(b, payload...))
}

// queueAckLocked queues an ACK in place of one still waiting: the newest
// says all the older ones do.
func (sf *subflow) queueAckLocked(p []byte) {
	if i := sf.ackAt; i > 0 {
		sf.queueCtrl(fAck, p)
		last := len(sf.ctrl) - 1
		sf.ctrl[i-1], sf.ctrl[last] = sf.ctrl[last], nil
		sf.ctrl = sf.ctrl[:last]
		return
	}
	sf.queueCtrl(fAck, p)
	sf.ackAt = len(sf.ctrl)
}

func (sf *subflow) queuePingLocked(now time.Time) {
	sf.pingSeq++
	var p [12]byte
	binary.BigEndian.PutUint32(p[:4], sf.pingSeq)
	binary.BigEndian.PutUint64(p[4:], uint64(now.UnixNano()))
	sf.queueCtrl(fPing, p[:])
	sf.lastPing = now
	// the watermark is taken when the PING is actually written (writeLoop)
	sf.pings[sf.pingSeq] = pingRec{at: now, written: ^uint64(0)}
	if len(sf.pings) > 64 {
		oldest := uint32(0)
		first := true
		for id := range sf.pings {
			if first || id < oldest {
				oldest, first = id, false
			}
		}
		delete(sf.pings, oldest)
	}
}

// kill drops a subflow and requeues everything it had in flight.
func (s *session) killLocked(sf *subflow, why error) {
	if sf.dead {
		return
	}
	sf.dead = true
	sf.setGateLocked(nil, 0)
	for _, sp := range sf.infl {
		s.requeueLocked(sp)
	}
	sf.infl = nil
	if s.finOn == sf {
		s.finOn = nil
	}
	for i, x := range s.subs {
		if x == sf {
			s.subs = append(s.subs[:i], s.subs[i+1:]...)
			break
		}
	}
	if s.active == sf {
		s.active = nil
		if s.isServer && s.mode == ModeSelector {
			// the exit carries on with another subflow until the ingress
			// names one (fRole): the ingress may not know this one was its
			// carrier here (a choice dropped across a mode switch)
			for _, o := range s.subs {
				if !o.dead && !o.retiring {
					s.active = o
					break
				}
			}
		}
	}
	if len(s.subs) == 0 && s.noSubFrom.IsZero() {
		// The path stopped working when it last delivered anything, not when
		// its death was noticed (up to PingIdle+deadline later on an idle
		// session): the grace counts from then.
		s.noSubFrom = time.Now()
		if !sf.lastRx.IsZero() && sf.lastRx.Before(s.noSubFrom) {
			s.noSubFrom = sf.lastRx
		}
	}
	s.reAck = true
	go sf.conn.Close()
	if !s.dead && !errors.Is(why, errStandbyDrop) {
		s.logf("[msess] %s: subflow %d (%s) down: %v", s.sidShort(), sf.id, sf.path, why)
	}
	s.cond.Broadcast()
	if s.onEvent != nil && !s.dead {
		s.onEvent("down", sf)
	}
}

func (s *session) kill(sf *subflow, why error) {
	s.mu.Lock()
	s.killLocked(sf, why)
	s.mu.Unlock()
}

// requeueLocked schedules sp (clipped to unacked) for retransmission.
func (s *session) requeueLocked(sp span) {
	end := sp.off + uint64(sp.n)
	if end <= s.sBase {
		return
	}
	if sp.off < s.sBase {
		sp = span{s.sBase, int(end - s.sBase)}
	}
	i := sort.Search(len(s.retx), func(i int) bool { return s.retx[i].off >= sp.off })
	s.retx = append(s.retx, span{})
	copy(s.retx[i+1:], s.retx[i:])
	s.retx[i] = sp
}

// eligibleLocked: may sf carry DATA now?
func (s *session) eligibleLocked(sf *subflow) bool {
	if sf.dead || sf.retiring {
		return false
	}
	switch s.mode {
	case ModeSelector:
		return s.active == sf
	case ModeAdaptive:
		if sf.suspect {
			return false
		}
		if sf.carry {
			return true
		}
		// nothing that answers carries (the carrier died or went silent
		// with its last fSched, or its successor's fSched is still on the
		// way): any answering subflow does
		for _, o := range s.subs {
			if o.carry && !o.dead && !o.suspect {
				return false
			}
		}
		return true
	}
	return !sf.suspect
}

// suspectLocked: sf, a carrier of a multi-carrier session, stopped
// answering while another subflow still answers. Everything it holds is
// sent again on the others at once (instead of a segment per rescue round
// until its death after seconds) and it gets nothing new until it answers a
// PING sent from now on; then it carries again. A silent path thus costs
// about its own detection time, whatever the cause — a blackout, a choked
// hop, a burst of loss or a long queue.
func (s *session) suspectLocked(sf *subflow, now time.Time, why string) {
	if sf.suspect || sf.dead || (s.mode != ModeBond && s.mode != ModeAdaptive) || s.packet {
		return
	}
	other := false
	for _, o := range s.subs {
		if o != sf && !o.dead && !o.retiring && !o.suspect && o.answering(now) {
			other = true
			break
		}
	}
	if !other {
		return // the last one answering stays: its death is the deadline's
	}
	sf.suspect, sf.suspectAt = true, now
	moved := uint64(0)
	for _, sp := range sf.infl {
		s.requeueLocked(sp)
		moved += uint64(sp.n)
	}
	sf.infl = nil
	if s.finOn == sf {
		s.finOn = nil
	}
	sf.queuePingLocked(now) // its answer clears the suspicion
	s.logf("[msess] %s: subflow %d (%s) suspect: %s, %d KiB sent again", s.sidShort(), sf.id, sf.path, why, moved>>10)
	s.cond.Broadcast()
	if s.onEvent != nil && !s.dead {
		s.onEvent("suspect", sf)
	}
}

// capOKLocked: sf's rate cap (if any) lets it send n more bytes now.
func (sf *subflow) capOKLocked(now time.Time) bool {
	if sf.capRate <= 0 {
		return true
	}
	burst := max(2*float64(SegmentSize), sf.capRate/10)
	if !sf.capAt.IsZero() {
		sf.capTok = min(burst, sf.capTok+sf.capRate*now.Sub(sf.capAt).Seconds())
	} else {
		sf.capTok = burst
	}
	sf.capAt = now
	return sf.capTok > 0
}

// nextDataLocked picks the next DATA span for sf, or ok=false.
func (s *session) nextDataLocked(sf *subflow) (span, bool) {
	if !s.eligibleLocked(sf) || sf.inflight() >= sf.capacity() || !sf.capOKLocked(time.Now()) ||
		sf.gate != nil && !sf.gate.open(s.cond) {
		return span{}, false
	}
	for len(s.retx) > 0 {
		sp := s.retx[0]
		end := sp.off + uint64(sp.n)
		if end <= s.sBase {
			s.retx = s.retx[1:]
			continue
		}
		if sp.off < s.sBase {
			sp = span{s.sBase, int(end - s.sBase)}
		}
		if sp.n > SegmentSize {
			s.retx[0] = span{sp.off + uint64(SegmentSize), sp.n - SegmentSize}
			sp.n = SegmentSize
		} else {
			s.retx = s.retx[1:]
		}
		return sp, true
	}
	end := s.sendEndLocked()
	if s.sNext < s.sBase {
		s.sNext = s.sBase
	}
	if s.sNext < end {
		n := s.sBase + uint64(s.sq.Len()) - s.sNext
		if n > uint64(SegmentSize) {
			n = uint64(SegmentSize)
		}
		if n = s.fitWindowLocked(n); n == 0 {
			return span{}, false
		}
		sp := span{s.sNext, int(n)}
		s.sNext += n
		return sp, true
	}
	return span{}, false
}

// capPingLocked: data waits on this subflow's in-flight cap and no PING has
// been sent since its last DATA. In-flight is released only by PONGs, so
// this makes the release RTT-clocked instead of waiting for the PING timer.
func (sf *subflow) capPingLocked() bool {
	s := sf.s
	full := sf.inflight() >= sf.capacity() || sf.gate != nil && sf.inflight() > 0 && sf.gate.inflight.Load() >= sf.gate.limit.Load()
	if sf.capPinged == sf.written || !full || !s.eligibleLocked(sf) {
		return false
	}
	if len(s.retx) == 0 && s.sNext >= s.sendEndLocked() {
		return false // nothing waiting
	}
	sf.capPinged = sf.written
	sf.queuePingLocked(time.Now())
	return true
}

func (s *session) needFinLocked(sf *subflow) bool {
	return s.wFin && !s.finAcked && s.finOn == nil && len(s.retx) == 0 &&
		s.sNext >= s.finOff && s.eligibleLocked(sf)
}

func (sf *subflow) writeLoop() {
	s := sf.s
	var buf []byte
	if s.bud == nil { // else once there is data
		buf = make([]byte, 0, hdrLen+12+SegmentSize)
	}
	for {
		s.mu.Lock()
		var out []byte
		var pingIDs []uint32
		for {
			if sf.dead {
				s.mu.Unlock()
				return
			}
			if len(sf.ctrl) > 0 {
				for _, c := range sf.ctrl {
					if c[1] == fPing {
						pingIDs = append(pingIDs, binary.BigEndian.Uint32(c[hdrLen:]))
					}
					sf.txSeq++
					binary.BigEndian.PutUint32(c[2:6], sf.txSeq)
					out = append(out, c...)
				}
				sf.ctrl, sf.ackAt = sf.ctrl[:0], 0
				break
			}
			if s.dead {
				s.mu.Unlock()
				return
			}
			if s.packet {
				if len(s.dgOut) > 0 && s.eligibleLocked(sf) {
					d := s.dgOut[0]
					s.dgOut = s.dgOut[1:]
					s.dgOutBytes -= len(d) + dgramCost
					s.accountLocked()
					sf.txSeq++
					buf = appendHdr(buf[:0], fDgram, sf.txSeq, 4+len(d))
					s.pathBytes[sf.path] += uint64(len(d))
					buf = binary.BigEndian.AppendUint32(buf, dataCRC(0, d))
					out = append(buf, d...)
					break
				}
				s.cond.Wait()
				continue
			}
			if sp, ok := s.nextDataLocked(sf); ok {
				sf.txSeq++
				buf = appendHdr(buf[:0], fData, sf.txSeq, 12+sp.n)
				buf = binary.BigEndian.AppendUint64(buf, sp.off)
				buf = append(buf, 0, 0, 0, 0) // CRC, filled below
				buf = s.sq.appendTo(buf, int(sp.off-s.sBase), sp.n)
				binary.BigEndian.PutUint32(buf[len(buf)-sp.n-4:], dataCRC(sp.off, buf[len(buf)-sp.n:]))
				out = buf
				sf.infl = append(sf.infl, sp)
				sf.written += uint64(sp.n)
				if sf.capRate > 0 {
					sf.capTok -= float64(sp.n)
				}
				sf.gateSentLocked(sp.n)
				s.pathBytes[sf.path] += uint64(sp.n)
				break
			}
			if sf.capPingLocked() {
				continue // blocked on capacity: a PING now releases it one RTT later
			}
			if s.needFinLocked(sf) {
				var p [8]byte
				binary.BigEndian.PutUint64(p[:], s.finOff)
				sf.txSeq++
				out = append(appendHdr(nil, fFin, sf.txSeq, 8), p[:]...)
				s.finOn = sf
				break
			}
			s.cond.Wait()
		}
		for _, id := range pingIDs {
			if r, ok := sf.pings[id]; ok {
				r.written = sf.written
				sf.pings[id] = r
			}
		}
		s.mu.Unlock()
		sf.conn.SetWriteDeadline(time.Now().Add(WriteTimeout))
		if _, err := sf.conn.Write(out); err != nil {
			s.kill(sf, fmt.Errorf("write: %w", err))
			return
		}
	}
}

func (sf *subflow) readLoop() {
	s := sf.s
	defer sf.releaseStandby() // the subflow ends with its read loop, however it ends
	buf := make([]byte, 12+SegmentSize)
	for {
		f, err := readFrame(sf.br, buf)
		if err != nil {
			s.kill(sf, fmt.Errorf("read: %w", err))
			return
		}
		s.mu.Lock()
		sf.lastRx = time.Now()
		sf.rxSeq++
		if f.fseq != sf.rxSeq {
			// a lossy bridge rebind on an old intermediate hop spliced the
			// stream: this carrier can't be trusted any more
			s.killLocked(sf, fmt.Errorf("frame seq %d, want %d", f.fseq, sf.rxSeq))
			s.mu.Unlock()
			return
		}
		if err := s.handleFrameLocked(sf, f); err != nil {
			s.killLocked(sf, err)
			s.mu.Unlock()
			return
		}
		s.mu.Unlock()
	}
}

func (s *session) handleFrameLocked(sf *subflow, f frame) error {
	p := f.payload
	switch f.typ {
	case fData:
		if len(p) < 12 {
			return errBadFrame
		}
		off, data := binary.BigEndian.Uint64(p), p[12:]
		if binary.BigEndian.Uint32(p[8:12]) != dataCRC(off, data) {
			return errors.New("DATA checksum mismatch")
		}
		s.pathBytes[sf.path] += uint64(len(data))
		s.onDataLocked(off, data)
		if s.bud != nil {
			now := time.Now()
			s.lastIn = now
			s.tuneWindowLocked(now)
			if s.windowMovedLocked() {
				s.maybeAckLocked(true)
			}
		}
		if s.oooBytes > Window+SegmentSize || s.rq.Len() > Window+SegmentSize {
			return errors.New("receive window exceeded")
		}
		if len(s.ooo) > maxSegments {
			return errors.New("too many pieces out of order")
		}
	case fAck:
		if len(p) < 9 {
			return errBadFrame
		}
		if len(p) >= ackExtLen {
			s.onWindowLocked(binary.BigEndian.Uint64(p), binary.BigEndian.Uint32(p[9:]), binary.BigEndian.Uint32(p[13:]))
		}
		s.onAckLocked(binary.BigEndian.Uint64(p), p[8])
	case fPing:
		if len(p) < 12 {
			return errBadFrame
		}
		if len(sf.ctrl) >= maxCtrl {
			return errors.New("PINGs without reading the answers")
		}
		sf.queueCtrl(fPong, append([]byte(nil), p[:12]...))
		s.cond.Broadcast()
	case fPong:
		if len(p) < 12 {
			return errBadFrame
		}
		sf.onPongLocked(binary.BigEndian.Uint32(p[:4]))
	case fFin:
		if len(p) < 8 {
			return errBadFrame
		}
		off := binary.BigEndian.Uint64(p)
		if s.peerFin && off != s.peerFinAt {
			return errors.New("conflicting FIN")
		}
		s.peerFin, s.peerFinAt = true, off
		s.maybeAckLocked(true)
		s.cond.Broadcast()
	case fRst:
		s.abortLocked(fmt.Errorf("%w: peer: %s", ErrAborted, string(p)), false)
	case fDgram:
		if len(p) < 4 {
			return errBadFrame
		}
		d := p[4:]
		if binary.BigEndian.Uint32(p[:4]) != dataCRC(0, d) {
			return errors.New("DGRAM checksum mismatch")
		}
		if !s.packet {
			return errors.New("DGRAM on a stream session")
		}
		s.pathBytes[sf.path] += uint64(len(d))
		s.dgIn = append(s.dgIn, append([]byte(nil), d...))
		s.dgInBytes += len(d) + dgramCost
		for lim := s.packetLimitLocked(s.heldIn); s.dgInBytes > lim && len(s.dgIn) > 1; {
			s.dgInBytes -= len(s.dgIn[0]) + dgramCost
			s.dgIn = s.dgIn[1:]
		}
		s.accountLocked()
		s.lastDgram = time.Now()
		s.cond.Broadcast()
	case fSched:
		if len(p) < 5 {
			return errBadFrame
		}
		if s.mode != ModeAdaptive {
			return nil // sent on another subflow before a switch away from adaptive
		}
		sf.carry = p[0]&schedCarry != 0
		sf.capRate = float64(binary.BigEndian.Uint32(p[1:5]))
		if token, limit, ok := schedGate(p); ok && token != 0 && s.gates != nil {
			if sf.gateToken != token {
				sf.setGateLocked(s.gates.acquire(token), token)
			}
			sf.gate.limit.Store(limit)
		} else {
			sf.setGateLocked(nil, 0)
		}
		if !sf.carry && p[0]&schedRequeue != 0 {
			for _, sp := range sf.infl {
				s.requeueLocked(sp)
			}
			sf.infl = nil
		}
		s.cond.Broadcast()
	case fMode:
		if len(p) < 1 || !s.isServer {
			return errBadFrame
		}
		if m := Mode(p[0]); m != s.mode {
			if m != ModeSelector && m != ModeAdaptive || s.mode == ModeBond {
				return fmt.Errorf("msess: no switch from mode %d to %d", s.mode, m)
			}
			s.switchModeLocked(m, sf)
		}
	case fRole:
		if len(p) < 1 {
			return errBadFrame
		}
		if s.isServer && s.mode == ModeSelector && p[0] == 1 && s.active != sf {
			if old := s.active; old != nil {
				for _, sp := range old.infl {
					s.requeueLocked(sp)
				}
				old.infl = nil
			}
			s.active = sf
			s.cond.Broadcast()
		}
	}
	return nil
}

// switchModeLocked moves the session to mode m (Conn.Retarget; the exit on
// fMode) with act as its only carrier: what the others hold is sent again
// on it (the receiver drops what arrives twice). The ingress's path manager
// then spreads it again as the new mode does.
func (s *session) switchModeLocked(m Mode, act *subflow) {
	s.mode = m
	for _, o := range s.subs {
		if o.dead {
			continue
		}
		if o != act {
			for _, sp := range o.infl {
				s.requeueLocked(sp)
			}
			o.infl = nil
		}
		o.suspect = false
		switch m {
		case ModeSelector:
			o.carry = false
			o.setGateLocked(nil, 0)
		case ModeAdaptive:
			o.carry = o == act
			o.told, o.toldCarry = true, o.carry // as the exit now has it
		}
	}
	s.active = act
	if s.finOn != nil && s.finOn != act {
		s.finOn = nil
	}
	s.reAck = true
	s.cond.Broadcast()
}

func (s *session) onDataLocked(off uint64, data []byte) {
	s.lastData = time.Now()
	end := off + uint64(len(data))
	next := s.rRead + uint64(s.rq.Len())
	if end <= next || len(data) == 0 {
		// a retransmission of delivered bytes: the sender missed our ACK
		if s.ackDue.IsZero() {
			s.ackDue = time.Now()
		}
		s.reAck = true
		return
	}
	if off <= next {
		s.appendInOrderLocked(data[next-off:])
		// pull now-contiguous out-of-order segments
		for len(s.ooo) > 0 {
			next = s.rRead + uint64(s.rq.Len())
			sg := s.ooo[0]
			if sg.off > next {
				break
			}
			s.ooo = s.ooo[1:]
			s.oooBytes -= len(sg.data)
			if e := sg.off + uint64(len(sg.data)); e > next {
				s.appendInOrderLocked(sg.data[next-sg.off:])
			}
		}
		s.cond.Broadcast()
		return
	}
	i := sort.Search(len(s.ooo), func(i int) bool { return s.ooo[i].off >= off })
	if i < len(s.ooo) && s.ooo[i].off == off && len(s.ooo[i].data) >= len(data) {
		return // duplicate
	}
	if i > 0 {
		p := &s.ooo[i-1]
		pe := p.off + uint64(len(p.data))
		if pe >= end {
			return // duplicate
		}
		// small pieces in a row become one, so that a sender of small
		// frames is not taken for one that scatters them (maxSegments)
		if pe >= off && len(p.data)+int(end-pe) <= SegmentSize {
			p.data = append(p.data, data[pe-off:]...)
			s.oooBytes += int(end - pe)
			return
		}
	}
	seg := oooSeg{off, append([]byte(nil), data...)}
	if i < len(s.ooo) && s.ooo[i].off == off {
		s.oooBytes += len(data) - len(s.ooo[i].data)
		s.ooo[i] = seg
		return
	}
	s.ooo = append(s.ooo, oooSeg{})
	copy(s.ooo[i+1:], s.ooo[i:])
	s.ooo[i] = seg
	s.oooBytes += len(data)
}

func (s *session) appendInOrderLocked(b []byte) {
	if s.rDiscard {
		s.rRead += uint64(len(b))
		s.maybeAckLocked(false)
		return
	}
	lim := Window
	if s.bud != nil { // grow in smaller steps; more is taken all the same
		lim = max(s.rwnd, s.rq.Len()+s.rq.Len()/4)
	}
	s.rq.push(b, lim+2*SegmentSize)
}

func (s *session) onAckLocked(next uint64, flags byte) {
	if next > s.sBase {
		end := s.sBase + uint64(s.sq.Len())
		if next > end {
			next = end // never ack beyond what we sent
		}
		s.sq.drop(int(next - s.sBase))
		s.sBase = next
		s.accountLocked()
		s.lastAdv = time.Now()
		for _, sf := range s.subs {
			k := 0
			for k < len(sf.infl) && sf.infl[k].off+uint64(sf.infl[k].n) <= next {
				k++
			}
			sf.infl = sf.infl[k:]
		}
		s.cond.Broadcast()
	}
	if flags&ackFinDelivered != 0 && s.wFin && next >= s.finOff && !s.finAcked {
		s.finAcked = true
		s.cond.Broadcast()
	}
}

func (sf *subflow) onPongLocked(id uint32) {
	r, ok := sf.pings[id]
	if !ok {
		return
	}
	now := time.Now()
	// drop this and every older ping (streams are FIFO)
	for k := range sf.pings {
		if k <= id {
			delete(sf.pings, k)
		}
	}
	rtt := now.Sub(r.at)
	if sf.srtt == 0 {
		sf.srtt = rtt
	} else {
		sf.srtt = (7*sf.srtt + rtt) / 8
	}
	sf.lastRTT[sf.lastRTTn%len(sf.lastRTT)] = rtt
	sf.lastRTTn++
	if sf.suspect && !r.at.Before(sf.suspectAt) {
		sf.suspect = false
		sf.s.logf("[msess] %s: subflow %d (%s) answers again after %s", sf.s.sidShort(), sf.id, sf.path,
			now.Sub(sf.suspectAt).Round(time.Millisecond))
	}
	if sf.minRTT == 0 || rtt < sf.minRTT {
		sf.minRTT = rtt
	}
	if r.written != ^uint64(0) {
		if r.written > sf.pongMark {
			sf.gateDoneLocked(int64(r.written - sf.pongMark))
			sf.pongMark = r.written
		} else {
			sf.rateMark, sf.rateAt = sf.pongMark, now // nothing new: idle is not slowness
		}
		// PONGs can arrive every RTT (cap-hit PINGs): sample over ≥ 5 ms
		if dt := now.Sub(sf.rateAt).Seconds(); dt >= 0.005 && sf.pongMark > sf.rateMark {
			sample := float64(sf.pongMark-sf.rateMark) / dt
			sf.rate *= math.Pow(0.95, dt/0.05) // decaying max filter: -5% per 50 ms
			if sample > sf.rate {
				sf.rate = sample
			}
			sf.rateMark, sf.rateAt = sf.pongMark, now
		}
	}
	sf.s.cond.Broadcast()
}

// maybeAckLocked queues an ACK when enough was delivered or force.
func (s *session) maybeAckLocked(force bool) {
	var flags byte
	if s.peerFin && s.rRead >= s.peerFinAt {
		flags |= ackFinDelivered
	}
	pending := s.rRead - s.ackSent
	if s.reAck || s.windowMovedLocked() {
		force = true
	}
	if pending == 0 && flags == s.ackFlags && !force {
		return
	}
	if !force && pending < uint64(AckEvery) && flags == s.ackFlags {
		if s.ackDue.IsZero() {
			s.ackDue = time.Now().Add(AckDelay)
		}
		return
	}
	sf := s.ackCarrierLocked()
	if sf == nil {
		return // resent on the next subflow via the manager
	}
	p := binary.BigEndian.AppendUint64(make([]byte, 0, ackExtLen), s.rRead)
	p = append(p, flags)
	p = s.appendWindowLocked(p)
	sf.queueAckLocked(p)
	// multi-carrier: the same ACK on a second subflow too, so one path going
	// silent never holds the sender's window until its death is noticed
	if s.mode == ModeBond || s.mode == ModeAdaptive {
		if sf2 := s.ackCarrierLocked(sf); sf2 != nil {
			sf2.queueAckLocked(p)
		}
	}
	s.ackSent, s.ackFlags, s.ackDue, s.reAck = s.rRead, flags, time.Time{}, false
	s.cond.Broadcast()
}

// ackCarrierLocked: the subflow for an ACK (other than not): the selector's
// carrier, else the live subflow with the lowest RTT among those that
// answer and — while data arrives — still deliver.
func (s *session) ackCarrierLocked(not ...*subflow) *subflow {
	if len(not) == 0 && s.active != nil && !s.active.dead && s.mode != ModeAdaptive && s.mode != ModeBond {
		return s.active
	}
	now := time.Now()
	var newest time.Time
	for _, sf := range s.subs {
		if !sf.dead && sf.lastRx.After(newest) {
			newest = sf.lastRx
		}
	}
	quiet := func(sf *subflow) bool { // silent while others deliver
		return newest.Sub(sf.lastRx) > max(SuspectMin, 3*sf.srtt) && now.Sub(newest) < SuspectMin
	}
	var best *subflow
	bestRank := 0
	for _, sf := range s.subs {
		if sf.dead || len(not) > 0 && sf == not[0] {
			continue
		}
		rank := 0 // 0 answers and delivers, 1 quiet, 2 suspect
		switch {
		case sf.suspect:
			rank = 2
		case quiet(sf):
			rank = 1
		}
		if best == nil || rank < bestRank || rank == bestRank && sf.srtt > 0 && (best.srtt == 0 || sf.srtt < best.srtt) {
			best, bestRank = sf, rank
		}
	}
	if len(not) > 0 && bestRank > 0 {
		return nil // no healthy second
	}
	return best
}

// ---------------------------------------------------------------- manager

// manage runs timers: 50 ms while anything is in flight, 500 ms when the
// session is idle (thousands of idle sessions must stay cheap).
func (s *session) manage() {
	t := time.NewTimer(50 * time.Millisecond)
	defer t.Stop()
	if !s.isServer {
		defer clientLive.Add(-1)
	}
	for {
		select {
		case <-s.done:
			return
		case now := <-t.C:
			s.mu.Lock()
			s.tickLocked(now)
			busy := s.busyLocked(now)
			s.mu.Unlock()
			if busy {
				t.Reset(50 * time.Millisecond)
			} else {
				t.Reset(500 * time.Millisecond)
			}
		}
	}
}

func (s *session) busyLocked(now time.Time) bool {
	if s.packet && (len(s.dgOut) > 0 || now.Sub(s.lastDgram) < 5*time.Second) {
		return true
	}
	if s.sq.Len() > 0 || len(s.retx) > 0 || len(s.ooo) > 0 || s.rRead != s.ackSent || !s.ackDue.IsZero() ||
		s.reAck || (s.wFin && !s.finAcked) || len(s.subs) == 0 || s.closed {
		return true
	}
	for _, sf := range s.subs {
		if len(sf.pings) > 0 || now.Sub(sf.added) < 5*time.Second {
			return true
		}
	}
	return false
}

func (s *session) tickLocked(now time.Time) {
	if s.dead {
		return
	}
	busy := s.sq.Len() > 0 || len(s.retx) > 0 || (s.wFin && !s.finAcked)
	for _, sf := range append([]*subflow(nil), s.subs...) {
		// death: oldest unanswered PING too old
		var oldest time.Time
		for _, r := range sf.pings {
			if oldest.IsZero() || r.at.Before(oldest) {
				oldest = r.at
			}
		}
		if !oldest.IsZero() && now.Sub(oldest) > sf.deadline() {
			s.killLocked(sf, fmt.Errorf("no PONG for %s", now.Sub(oldest).Round(time.Millisecond)))
			continue
		}
		if !oldest.IsZero() && len(sf.infl) > 0 && now.Sub(oldest) > sf.suspectAfter() {
			s.suspectLocked(sf, now, fmt.Sprintf("no PONG for %s", now.Sub(oldest).Round(time.Millisecond)))
		}
		iv := PingIdle
		switch {
		case s.packet && (now.Sub(s.lastDgram) < 10*time.Second || now.Sub(sf.added) < 5*time.Second):
			iv = PacketPing // a datagram flow is live: keep death detection fast, cheaply
		case !s.packet && (busy || sf.inflight() > 0 || now.Sub(sf.added) < 5*time.Second):
			iv = PingBusy
		}
		if now.Sub(sf.lastPing) >= iv {
			sf.queuePingLocked(now)
			s.cond.Broadcast()
		}
	}
	s.tuneWindowLocked(now)
	// ACK timer / an ACK that found no carrier earlier
	if (!s.ackDue.IsZero() && !now.Before(s.ackDue)) || s.rRead != s.ackSent || s.reAck || s.windowMovedLocked() {
		s.maybeAckLocked(true)
	}
	if s.bud != nil {
		if s.wFull > 0 && s.sq.Len() < s.sendLimitLocked() {
			s.cond.Broadcast() // other sessions left room
		}
		if now.Sub(s.lastData) > time.Second {
			if s.sq.Len() == 0 {
				s.sq.reset()
			}
			if s.rq.Len() == 0 {
				s.rq.reset()
			}
			s.accountLocked()
		}
	}
	// FIN carrier died before the FIN was confirmed: FIN again
	if s.finOn != nil && s.finOn.dead {
		s.finOn = nil
	}
	if s.mode == ModeBond || s.mode == ModeAdaptive {
		s.rescueLocked(now)
	}
	if s.mode == ModeAdaptive && busy {
		for _, sf := range s.subs {
			if sf.carry && (sf.capRate > 0 || sf.gate != nil) {
				s.cond.Broadcast() // a capped or gated carrier may send again
				break
			}
		}
	}
	// completion
	if s.finAcked && s.peerFin && s.rRead >= s.peerFinAt && s.ackFlags&ackFinDelivered != 0 && s.ackSent >= s.peerFinAt {
		s.finishLocked()
		return
	}
	// The app closed its side entirely and everything it wrote has been
	// delivered: whatever the peer still sends would only be discarded, so
	// reset instead of pulling it across (TCP close() semantics).
	if s.closed && s.finAcked && !(s.peerFin && s.rRead >= s.peerFinAt) {
		s.abortLocked(errors.New("closed by application"), true)
		return
	}
	if s.packet && now.Sub(s.lastDgram) > PacketIdle {
		s.abortLocked(fmt.Errorf("%w: idle", ErrAborted), true)
		return
	}
	if !s.packet && now.Sub(s.lastData) > StreamIdle {
		s.abortLocked(fmt.Errorf("%w: no data for %s", ErrAborted, StreamIdle), true)
		return
	}
	if s.closed && now.Sub(s.closedAt) > LingerBudget {
		s.abortLocked(fmt.Errorf("%w: linger budget", ErrAborted), true)
		return
	}
	if len(s.subs) == 0 && !s.noSubFrom.IsZero() && now.Sub(s.noSubFrom) > s.orphanBudgetLocked() {
		s.abortLocked(fmt.Errorf("%w: no path for %s", ErrAborted, s.orphanBudgetLocked()), false)
		return
	}
	if s.onEvent != nil {
		s.onEvent("tick", nil)
	}
}

// orphanBudget can be shortened by the client path manager (another exit
// is available, so waiting the full budget helps nobody).
func (s *session) orphanBudgetLocked() time.Duration {
	if s.orphan > 0 {
		return s.orphan
	}
	return OrphanBudget
}

// Grace bounds: how long a session may outlive its last path.
const (
	MinGrace = 3 * time.Second
	MaxGrace = 300 * time.Second
)

// ClampGrace maps a configured grace (0 = default) into [MinGrace, MaxGrace].
func ClampGrace(d time.Duration) time.Duration {
	switch {
	case d <= 0:
		return OrphanBudget
	case d < MinGrace:
		return MinGrace
	case d > MaxGrace:
		return MaxGrace
	}
	return d
}

// rescueLocked duplicates the segment holding back the window on a faster
// subflow once it has waited well past the fastest subflow's RTT.
func (s *session) rescueLocked(now time.Time) {
	if s.sBase == s.rescueAt || s.sq.Len() == 0 {
		return
	}
	var fastest time.Duration
	for _, sf := range s.subs {
		if sf.srtt > 0 && (fastest == 0 || sf.srtt < fastest) {
			fastest = sf.srtt
		}
	}
	wait := 3 * fastest
	if wait < 300*time.Millisecond {
		wait = 300 * time.Millisecond
	}
	if now.Sub(s.lastAdv) < wait {
		return
	}
	for _, sf := range s.subs {
		for _, sp := range sf.infl {
			if sp.off <= s.sBase && s.sBase < sp.off+uint64(sp.n) {
				// the carrier holding the window back is itself behind on its
				// PINGs: everything it holds goes elsewhere, not a segment per
				// round
				if o := sf.oldestPingLocked(); !o.IsZero() && now.Sub(o) > max(SuspectMin/2, 2*sf.srtt) {
					s.suspectLocked(sf, now, fmt.Sprintf("holds the window, no PONG for %s", now.Sub(o).Round(time.Millisecond)))
					if sf.suspect {
						s.rescueAt = s.sBase
						return
					}
				}
				s.requeueLocked(sp)
				s.rescueAt = s.sBase
				s.cond.Broadcast()
				return
			}
		}
	}
}

func (s *session) finishLocked() {
	if s.dead {
		return
	}
	s.dead = true
	s.err = io.EOF
	s.releaseLocked()
	subs := append([]*subflow(nil), s.subs...) // killLocked edits s.subs in place
	s.cond.Broadcast()
	close(s.done)
	go func() {
		// let the final ACK drain before closing carriers
		time.Sleep(200 * time.Millisecond)
		for _, sf := range subs {
			sf.conn.Close()
		}
	}()
}

// ---------------------------------------------------------------- stats

// SubflowStat is a point-in-time view of one subflow.
type SubflowStat struct {
	ID       uint32
	Path     string
	SRTT     time.Duration
	RateBps  float64
	Inflight uint64
	Active   bool
}

func (s *session) subflowStats() []SubflowStat {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]SubflowStat, 0, len(s.subs))
	for _, sf := range s.subs {
		out = append(out, SubflowStat{ID: sf.id, Path: sf.path, SRTT: sf.srtt, RateBps: sf.rate,
			Inflight: sf.inflight(), Active: s.active == sf})
	}
	return out
}
