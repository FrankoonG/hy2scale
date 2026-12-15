package congestion

import (
	"sync/atomic"

	quic "github.com/apernet/quic-go"
	qcongestion "github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
)

// LossCounter counts the packets a connection's controller saw sent and
// declared lost (quic's own counters count losses only for its built-in
// controller).
type LossCounter struct {
	Sent, Lost atomic.Uint64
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
	c.counter.Sent.Add(1)
	c.CongestionControl.OnPacketSent(sentTime, bytesInFlight, packetNumber, bytes, isRetransmittable)
}

func (c *counted) OnCongestionEvent(number qcongestion.PacketNumber, lostBytes qcongestion.ByteCount, priorInFlight qcongestion.ByteCount) {
	c.counter.Lost.Add(1)
	c.CongestionControl.OnCongestionEvent(number, lostBytes, priorInFlight)
}

func (c *countedEx) OnCongestionEventEx(priorInFlight qcongestion.ByteCount, eventTime monotime.Time, ackedPackets []qcongestion.AckedPacketInfo, lostPackets []qcongestion.LostPacketInfo) {
	c.counter.Lost.Add(uint64(len(lostPackets)))
	c.ex.OnCongestionEventEx(priorInFlight, eventTime, ackedPackets, lostPackets)
}

func setCounted(conn *quic.Conn, cc qcongestion.CongestionControl, counter []*LossCounter) {
	if len(counter) != 0 {
		cc = countedController(cc, counter[0])
	}
	conn.SetCongestionControl(cc)
}
