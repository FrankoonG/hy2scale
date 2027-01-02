package client

import (
	"context"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/FrankoonG/hy2scale/clientkit/engine"
	"github.com/FrankoonG/hy2scale/clientkit/platform"
)

const (
	processCacheTTL  = 250 * time.Millisecond
	processCacheMax  = 256
	processLookupMax = 4
)

type processKey struct {
	network       string
	local, remote netip.AddrPort
}

type processResult struct {
	process platform.Process
	expires time.Time
}

type processLookup struct {
	mu      sync.Mutex
	cache   map[processKey]processResult
	pending int
}

// hostValues gives the engine a flow's values of a host field: for the app
// field, the program that opened it (looked up now, at most once per
// socket within the cache's life). Only a rule that uses the field asks.
func (c *Client) hostValues(_ context.Context, f engine.Flow, field string) []string {
	if field != engine.FieldApp {
		return nil
	}
	finder, ok := c.plat.(platform.ProcessFinder)
	if !ok || !c.ownSource(f.Src.Addr()) {
		return nil
	}
	key := processKey{f.Network, f.Src, f.Dst}
	if f.Network == "udp" {
		key.remote = netip.AddrPort{}
	}
	lookup := &c.processes
	lookup.mu.Lock()
	hit, found := lookup.cache[key]
	lookup.mu.Unlock()
	if !found || !time.Now().Before(hit.expires) {
		process, ok := finder.FindProcess(f.Network, f.Src, f.Dst)
		if !ok {
			return nil
		}
		hit = processResult{process, time.Now().Add(processCacheTTL)}
		lookup.mu.Lock()
		if lookup.cache == nil || len(lookup.cache) >= processCacheMax {
			lookup.cache = make(map[processKey]processResult)
		}
		lookup.cache[key] = hit
		lookup.mu.Unlock()
	}
	return appValues(hit.process)
}

// appValues are the app values of p: its own and those of the app it
// belongs to, so a rule on an app covers what is part of it.
func appValues(p platform.Process) []string {
	out := engine.AppValues(p.Name, p.Path)
	for _, v := range engine.AppValues(p.App, p.AppPath) {
		if !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	if p.AppRoot != "" {
		out = append(out, p.AppRoot)
	}
	return out
}

// ownSource: a is an address this client gives its Tun, so a flow from it
// was opened by a program on this device. The system may pick any of them
// as a captured flow's source: macOS takes a member address when one is
// on the Tun.
func (c *Client) ownSource(a netip.Addr) bool {
	a = a.Unmap()
	if a == TunAddr4 || a == TunAddr6 {
		return true
	}
	addrs := c.tunAddrs.Load()
	return addrs != nil && slices.Contains(*addrs, a)
}

// ownAddr: a is one of the addresses the client itself answers at.
func ownAddr(a netip.Addr) bool {
	a = a.Unmap()
	return a == DNSAddr4 || a == DNSAddr6 || a == TunAddr4 || a == TunAddr6
}

// sentBack reports a connection this very program opened on the uplink and
// the system routed into the capture all the same: Windows ignores the
// interface a socket is bound to while the uplink forwards packets (a
// shared connection, a router, virtual machines). Such a flow has the
// uplink's address as its source, so only those are looked up.
func (c *Client) sentBack(network string, src, dst netip.AddrPort) bool {
	finder, ok := c.plat.(platform.ProcessFinder)
	if !ok || c.ownSource(src.Addr()) {
		return false
	}
	process, found := finder.FindProcess(network, src, dst)
	if !found || process.PID != os.Getpid() {
		return false
	}
	if last := c.sentBackLog.Load(); time.Now().Unix()-last >= 60 && c.sentBackLog.CompareAndSwap(last, time.Now().Unix()) {
		c.logf("%s %s: a direct connection came back through the capture and was refused (is IP forwarding on at the uplink?)", network, dst)
	}
	return true
}

// askedOnUplink reports a DNS query another program of this device sent from
// the uplink's address and the system turned into the capture (macOS: the
// resolver's lookups bound to the uplink). The client's own DNS answers it,
// like every query of the system. Not one of this very program (the
// client's DNS asking the uplink's servers would ask itself), nor one of
// another device this one forwards for.
func (c *Client) askedOnUplink(network string, src, dst netip.AddrPort) bool {
	finder, ok := c.plat.(platform.ProcessFinder)
	if !ok || dst.Port() != 53 || c.ownSource(src.Addr()) || ownAddr(dst.Addr()) {
		return false
	}
	process, found := finder.FindProcess(network, src, dst)
	return found && process.PID != os.Getpid()
}

func (c *Client) findFlowProcess(id uint64, network string, local, remote netip.AddrPort) {
	finder, ok := c.plat.(platform.ProcessFinder)
	if !ok || !c.ownSource(local.Addr()) {
		return
	}
	key := processKey{network, local, remote}
	if network == "udp" {
		key.remote = netip.AddrPort{}
	}
	lookup := &c.processes
	lookup.mu.Lock()
	if hit, found := lookup.cache[key]; found && time.Now().Before(hit.expires) {
		lookup.mu.Unlock()
		c.flows.setProcess(id, hit.process)
		return
	}
	if lookup.pending >= processLookupMax {
		lookup.mu.Unlock()
		return
	}
	lookup.pending++
	lookup.mu.Unlock()
	go func() {
		process, found := finder.FindProcess(network, local, remote)
		lookup.mu.Lock()
		lookup.pending--
		if found {
			if lookup.cache == nil || len(lookup.cache) >= processCacheMax {
				lookup.cache = make(map[processKey]processResult)
			}
			lookup.cache[key] = processResult{process, time.Now().Add(processCacheTTL)}
		}
		lookup.mu.Unlock()
		if found {
			c.flows.setProcess(id, process)
		}
	}()
}
