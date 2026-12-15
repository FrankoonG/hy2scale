// Package congestion: BBR and Brutal congestion controllers for the QUIC
// connections core opens itself (member links, room planes).
//
// bbr, brutal and common are hysteria core v2.14.0's internal/congestion
// (MIT, LICENSE-hysteria.md), with the change described in
// third_party/hysteria-core/HY2SCALE.md (no PROBE_RTT on a steady
// app-limited connection). Keep the two copies in step.
package congestion

import (
	"fmt"

	"github.com/FrankoonG/hy2scale/core/congestion/bbr"
	"github.com/FrankoonG/hy2scale/core/congestion/brutal"
	quic "github.com/apernet/quic-go"
	qcongestion "github.com/apernet/quic-go/congestion"
)

// Profiles of BBR ("" = standard).
const (
	ProfileStandard     = string(bbr.ProfileStandard)
	ProfileConservative = string(bbr.ProfileConservative)
	ProfileAggressive   = string(bbr.ProfileAggressive)
)

// ValidProfile: p names a BBR profile ("" = standard).
func ValidProfile(p string) bool {
	_, err := bbr.ParseProfile(p)
	return err == nil
}

// UseBBR swaps conn's congestion controller for BBR with profile ("" =
// standard). It can be called on a live connection. A counter given counts
// the packets the controller sees sent and lost.
func UseBBR(conn *quic.Conn, profile string, counter ...*LossCounter) {
	p, err := bbr.ParseProfile(profile)
	if err != nil {
		p = bbr.ProfileStandard
	}
	setCounted(conn, bbr.NewBbrSender(bbr.DefaultClock{}, seedPacketSize(conn), p), counter)
}

// UseBrutal swaps conn's congestion controller for Brutal sending at
// bytesPerSec. It can be called on a live connection. A counter given
// counts the packets the controller sees sent and lost.
func UseBrutal(conn *quic.Conn, bytesPerSec uint64, counter ...*LossCounter) {
	setCounted(conn, brutal.NewBrutalSender(bytesPerSec, false), counter)
}

// seedPacketSize: the datagram size a replacement controller starts at —
// never above what QUIC itself starts at (hysteria's utils.go).
func seedPacketSize(conn *quic.Conn) qcongestion.ByteCount {
	byAddr := bbr.GetInitialPacketSize(conn.RemoteAddr())
	if size := conn.InitialPacketSize(); size > 0 {
		return min(size, byAddr)
	}
	return byAddr
}

// DescribeBBR is how a BBR sender is shown: "bbr", "bbr (conservative)".
func DescribeBBR(profile string) string {
	if profile == "" || profile == ProfileStandard {
		return "bbr"
	}
	return "bbr (" + profile + ")"
}

// DescribeBrutal is how a Brutal sender is shown: "brutal 20 Mbps".
func DescribeBrutal(mbps uint32) string { return fmt.Sprintf("brutal %d Mbps", mbps) }
