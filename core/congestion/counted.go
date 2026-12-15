package congestion

import (
	"sync"
	"sync/atomic"

	quic "github.com/apernet/quic-go"
	qcongestion "github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
)

// LossCounter counts the packets a connection's controller saw sent and
// declared lost (quic's own counters count losses only for its built-in
// controller), in all and per Tag: each packet is counted under the tag set
// when it was sent, its loss too, however much later it is declared.
type LossCounter struct {
	Sent, Lost atomic.Uint64
	// Tag labels the packets sent from now on (the owner's choice: a route).
	Tag atomic.Uint32

	mu sync.Mutex
	// changes: the packet number from which each tag was used, oldest first
	// (packet numbers rise; the tag changes seldom): a few bytes per change
	// rather than a slot per packet in flight
	changes []tagChange
	counts  map[uint32]*TagCount
}

// TagCount: packets sent and lost under one tag.
type TagCount struct{ Sent, Lost uint64 }

type tagChange struct {
	from qcongestion.PacketNumber
	tag  uint32
}

// lossChanges: tag changes remembered (a loss is declared within a few
// round trips; the owner changes the tag at most about once a second).
const lossChanges = 32

func (counter *LossCounter) sent(number qcongestion.PacketNumber) {
	counter.Sent.Add(1)
	tag := counter.Tag.Load()
	counter.mu.Lock()
	defer counter.mu.Unlock()
	if last := len(counter.changes) - 1; last < 0 || counter.changes[last].tag != tag {
		if len(counter.changes) >= lossChanges {
			counter.changes = append(counter.changes[:0], counter.changes[1:]...)
		}
		counter.changes = append(counter.changes, tagChange{from: number, tag: tag})
	}
	counter.countLocked(tag).Sent++
}

func (counter *LossCounter) lost(number qcongestion.PacketNumber) {
	counter.Lost.Add(1)
	counter.mu.Lock()
	defer counter.mu.Unlock()
	tag := counter.Tag.Load()
	for index := len(counter.changes) - 1; index >= 0; index-- {
		if counter.changes[index].from <= number {
			tag = counter.changes[index].tag
			break
		}
	}
	counter.countLocked(tag).Lost++
}

func (counter *LossCounter) countLocked(tag uint32) *TagCount {
	if counter.counts == nil {
		counter.counts = make(map[uint32]*TagCount)
	}
	count := counter.counts[tag]
	if count == nil {
		count = &TagCount{}
		counter.counts[tag] = count
	}
	return count
}

// Tags: the counts so far per tag.
func (counter *LossCounter) Tags() map[uint32]TagCount {
	counter.mu.Lock()
	defer counter.mu.Unlock()
	out := make(map[uint32]TagCount, len(counter.counts))
	for tag, count := range counter.counts {
		out[tag] = *count
	}
	return out
}

// counted wraps a controller, counting into counter.
type counted struct {
	qcongestion.CongestionControl
	counter *LossCounter
}

type countedEx struct {
	counted
	ex qcongestion.CongestionControlEx
}

func countedController(cc qcongestion.CongestionControl, counter *LossCounter) qcongestion.CongestionControl {
	if counter == nil {
		return cc
	}
	base := counted{CongestionControl: cc, counter: counter}
	if ex, ok := cc.(qcongestion.CongestionControlEx); ok {
		return &countedEx{counted: base, ex: ex}
	}
	return &base
}

func (c *counted) OnPacketSent(sentTime monotime.Time, bytesInFlight qcongestion.ByteCount, packetNumber qcongestion.PacketNumber, bytes qcongestion.ByteCount, isRetransmittable bool) {
	// only a packet that is acknowledged can be declared lost: one carrying
	// acknowledgements alone counts neither way
	if isRetransmittable {
		c.counter.sent(packetNumber)
	}
	c.CongestionControl.OnPacketSent(sentTime, bytesInFlight, packetNumber, bytes, isRetransmittable)
}

func (c *counted) OnCongestionEvent(number qcongestion.PacketNumber, lostBytes qcongestion.ByteCount, priorInFlight qcongestion.ByteCount) {
	// quic signals ECN congestion this way too, with no bytes lost: no
	// packet was lost
	if lostBytes > 0 {
		c.counter.lost(number)
	}
	c.CongestionControl.OnCongestionEvent(number, lostBytes, priorInFlight)
}

// OnCongestionEvent: a controller with the Ex form hears of each lost packet
// twice, once here and once in OnCongestionEventEx's list: counted there only.
func (c *countedEx) OnCongestionEvent(number qcongestion.PacketNumber, lostBytes qcongestion.ByteCount, priorInFlight qcongestion.ByteCount) {
	c.CongestionControl.OnCongestionEvent(number, lostBytes, priorInFlight)
}

func (c *countedEx) OnCongestionEventEx(priorInFlight qcongestion.ByteCount, eventTime monotime.Time, ackedPackets []qcongestion.AckedPacketInfo, lostPackets []qcongestion.LostPacketInfo) {
	for _, packet := range lostPackets {
		c.counter.lost(packet.PacketNumber)
	}
	c.ex.OnCongestionEventEx(priorInFlight, eventTime, ackedPackets, lostPackets)
}

func setCounted(conn *quic.Conn, cc qcongestion.CongestionControl, counter []*LossCounter) {
	if len(counter) != 0 {
		cc = countedController(cc, counter[0])
	}
	conn.SetCongestionControl(cc)
}
