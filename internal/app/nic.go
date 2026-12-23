package app

import (
	"bufio"
	"context"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// NICRate: bytes per second on the interfaces of the default routes, as the
// system counts them: every protocol, with overhead and retransmissions.
// Node traffic (Node.GetStats) is payload between nodes only.
type NICRate struct{ Tx, Rx uint64 }

const nicEvery = 2 * time.Second

type nicMeter struct{ cur atomic.Pointer[NICRate] }

// NIC: the latest rates; nil where the system has no such counters.
func (a *App) NIC() *NICRate { return a.nic.cur.Load() }

func (m *nicMeter) run(ctx context.Context) {
	t := time.NewTicker(nicEvery)
	defer t.Stop()
	prev, at := nicBytes(), time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		cur, now := nicBytes(), time.Now()
		if len(cur) == 0 {
			m.cur.Store(nil)
		} else {
			m.cur.Store(nicRate(prev, cur, now.Sub(at)))
		}
		prev, at = cur, now
	}
}

// nicRate: an interface seen for the first time, or with counters that
// started again, counts from the next sample.
func nicRate(prev, cur map[string][2]uint64, d time.Duration) *NICRate {
	var tx, rx uint64
	for name, c := range cur {
		if p, ok := prev[name]; ok && c[0] >= p[0] && c[1] >= p[1] {
			rx += c[0] - p[0]
			tx += c[1] - p[1]
		}
	}
	s := max(d.Seconds(), 0.001)
	return &NICRate{Tx: uint64(float64(tx) / s), Rx: uint64(float64(rx) / s)}
}

// nicBytes: received and sent bytes of the interfaces with a default route.
func nicBytes() map[string][2]uint64 {
	names := map[string]bool{}
	eachLine("/proc/net/route", func(f []string) {
		if len(f) > 7 && f[1] == "00000000" && f[7] == "00000000" {
			names[f[0]] = true
		}
	})
	eachLine("/proc/net/ipv6_route", func(f []string) {
		if len(f) > 9 && f[1] == "00" && strings.Trim(f[0], "0") == "" && f[9] != "lo" {
			names[f[9]] = true
		}
	})
	out := map[string][2]uint64{}
	eachLine("/proc/net/dev", func(f []string) {
		// "eth0:" and its first counter may be written without a space
		name, rest, ok := strings.Cut(strings.Join(f, " "), ":")
		if !ok || !names[name] {
			return
		}
		v := strings.Fields(rest)
		if len(v) < 9 {
			return
		}
		rx, err1 := strconv.ParseUint(v[0], 10, 64)
		tx, err2 := strconv.ParseUint(v[8], 10, 64)
		if err1 == nil && err2 == nil {
			out[name] = [2]uint64{rx, tx}
		}
	})
	return out
}

func eachLine(path string, f func(fields []string)) {
	file, err := os.Open(path)
	if err != nil {
		return
	}
	defer file.Close()
	for s := bufio.NewScanner(file); s.Scan(); {
		f(strings.Fields(s.Text()))
	}
}
