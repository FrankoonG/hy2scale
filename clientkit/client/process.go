package client

import (
	"context"
	"net/netip"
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
