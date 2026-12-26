package msess

import (
	"encoding/binary"
	"sync/atomic"
	"time"
)

// Budget bounds the memory a group of sessions buffers: what is written and
// not yet acknowledged, received and not yet read, out of order, and
// waiting datagrams. A session without one (the default) keeps the fixed
// Window per direction.
//
// Each queue may grow to half of what the others leave of the budget, so one
// busy stream gets up to half of it, n equally greedy ones 1/(n+1) each, and
// streams that drain leave the room to the others. No queue is held below
// budgetFloor: with very many streams the total may pass the budget.
//
// The send side needs nobody's help. The receive side is announced to the
// peer with every ACK (appendWindowLocked), and what is announced counts as
// held: it may all arrive before the peer hears of less. So a window starts
// small and grows only while the app reads as fast as it fills
// (tuneWindowLocked). A peer that does not know the announcement still sends
// up to Window per stream.
type Budget struct {
	total int64
	used  atomic.Int64
}

const (
	// MinBudget: a smaller budget is raised to it.
	MinBudget = 1 << 20
	// budgetFloor: a queue may always grow to this.
	budgetFloor = 32 << 10
	// windowStart: the first receive window; windowIdle: one without data
	// for this long goes back to budgetFloor, which is not counted.
	windowStart = 256 << 10
	windowIdle  = 3 * time.Second
	// ackExtLen: an ACK with a receive window: next(8) flags(1) window(4)
	// serial(4). Receivers since the first release read the first 9 bytes
	// and ignore the rest.
	ackExtLen = 17
)

// NewBudget returns a budget of n bytes (at least MinBudget).
func NewBudget(n int) *Budget { return &Budget{total: int64(max(n, MinBudget))} }

// Used is what the budget's sessions hold now.
func (b *Budget) Used() int64 { return b.used.Load() }

// share is what one queue may hold now, of which own is counted already.
func (b *Budget) share(own int64) int {
	return int(min(max((b.total-b.used.Load()+own)/2, budgetFloor), int64(Window)))
}

var processBudget atomic.Pointer[Budget]

// SetMemoryLimit gives every session opened or accepted from now on one
// common budget of n bytes; n <= 0 removes it (the default). For processes
// with a hard memory limit; a DialConfig or ServerConfig with its own Budget
// is not affected.
func SetMemoryLimit(n int) {
	if n <= 0 {
		processBudget.Store(nil)
		return
	}
	processBudget.Store(NewBudget(n))
}

// orProcess: b, else the process's budget (nil = none).
func (b *Budget) orProcess() *Budget {
	if b != nil {
		return b
	}
	return processBudget.Load()
}

// readerSize: the read buffer of one carrier.
func (b *Budget) readerSize() int {
	if b != nil {
		return 4 << 10 // payloads are read past it, straight into the frame buffer
	}
	return 32 << 10
}

// setBudgetLocked puts a new session under b (nil = none).
func (s *session) setBudgetLocked(b *Budget) {
	s.bud = b
	s.sq.tight, s.rq.tight = b != nil, b != nil
	if b != nil && !s.packet {
		s.rwnd, s.rwAt, s.lastIn = min(windowStart, b.share(0)), time.Now(), time.Now()
		s.accountLocked()
	}
}

// accountLocked brings the budget up to date with what the session holds.
func (s *session) accountLocked() {
	if s.bud == nil {
		return
	}
	var out, in int64
	if !s.dead { // a dead session's rest is read or dropped soon
		out = int64(len(s.sq.buf) + s.dgOutBytes)
		in = int64(len(s.rq.buf) + s.oooBytes + s.dgInBytes)
		if s.rwnd > budgetFloor && !s.rDiscard {
			in = max(in, int64(s.rwnd))
		}
	}
	if out != s.heldOut || in != s.heldIn {
		s.bud.used.Add(out - s.heldOut + in - s.heldIn)
		s.heldOut, s.heldIn = out, in
	}
}

// tuneWindowLocked sets the receive window: doubled when the app took half
// of it within about a round trip (the window, not the app, was the limit),
// back to the floor once nothing arrives, and never above the queue's share.
func (s *session) tuneWindowLocked(now time.Time) {
	if s.bud == nil || s.packet || s.dead {
		return
	}
	w := s.rwnd
	if s.rRead-s.rwFrom >= uint64(w)/2 {
		var rtt time.Duration
		for _, sf := range s.subs {
			rtt = max(rtt, sf.srtt)
		}
		if now.Sub(s.rwAt) <= rtt*3/2+50*time.Millisecond {
			w *= 2
		}
		s.rwAt, s.rwFrom = now, s.rRead
	}
	if now.Sub(s.lastIn) > windowIdle && s.rq.Len() == 0 && len(s.ooo) == 0 {
		w = budgetFloor
	}
	s.rwnd = min(w, s.bud.share(s.heldIn))
	s.accountLocked()
}

// releaseLocked: the session is dead: what it had to send is dropped now.
func (s *session) releaseLocked() {
	if s.bud == nil {
		return
	}
	s.sq.reset()
	s.retx, s.ooo, s.oooBytes = nil, nil, 0
	s.accountLocked()
}

// sendLimitLocked: how much the send queue may hold now.
func (s *session) sendLimitLocked() int {
	if s.bud == nil {
		return Window
	}
	return s.bud.share(s.heldOut)
}

// packetLimitLocked: the same for a datagram queue that has held counted.
func (s *session) packetLimitLocked(held int64) int {
	if s.bud == nil {
		return PacketQueue
	}
	return min(PacketQueue, s.bud.share(held))
}

// recvWindowLocked: the window announced to the peer, counted from rRead.
func (s *session) recvWindowLocked() int {
	if s.rDiscard {
		return Window // nothing of it is kept
	}
	return s.rwnd
}

// windowMovedLocked: the end of the receive window is a quarter of it away
// from what the peer was told.
func (s *session) windowMovedLocked() bool {
	if s.bud == nil || s.packet || s.dead {
		return false
	}
	w := uint64(s.recvWindowLocked())
	end := s.rRead + w
	return end > s.wndEnd+w/4 || end+w/4 < s.wndEnd
}

// appendWindowLocked adds the receive window to an ACK's payload.
func (s *session) appendWindowLocked(p []byte) []byte {
	if s.bud == nil || s.packet {
		return p
	}
	w := s.recvWindowLocked()
	s.wndSerial++
	s.wndEnd = s.rRead + uint64(w)
	p = binary.BigEndian.AppendUint32(p, uint32(w))
	return binary.BigEndian.AppendUint32(p, s.wndSerial)
}

// onWindowLocked: the peer takes w bytes from offset next on. Two carriers
// may bring the same ACK, or an older one late: the newest serial counts.
// The end may move back; what was sent past it stays sent.
func (s *session) onWindowLocked(next uint64, w, serial uint32) {
	if s.peerWnd && int32(serial-s.peerSerial) <= 0 {
		return
	}
	end := min(next, s.sBase+uint64(s.sq.Len())) + uint64(w)
	open := !s.peerWnd || end > s.peerEnd
	s.peerWnd, s.peerSerial, s.peerEnd = true, serial, end
	if open {
		s.cond.Broadcast()
	}
}

// sendEndLocked: the end of what may be sent now — written by the app, and
// within the peer's window when it announced one.
func (s *session) sendEndLocked() uint64 {
	end := s.sBase + uint64(s.sq.Len())
	if s.peerWnd {
		end = min(end, max(s.peerEnd, s.sBase))
	}
	return end
}

// fitWindowLocked: how much of a new segment of n bytes at sNext may go now.
// A window with little room left is not filled with crumbs, unless nothing
// is out whose ACK would open it.
func (s *session) fitWindowLocked(n uint64) uint64 {
	if !s.peerWnd {
		return n
	}
	var room uint64
	if s.peerEnd > s.sNext {
		room = s.peerEnd - s.sNext
	}
	if n <= room {
		return n
	}
	if room >= uint64(SegmentSize)/2 || s.sNext == s.sBase {
		return room
	}
	return 0
}
