package client

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/FrankoonG/hy2scale/clientkit/engine"
	"github.com/FrankoonG/hy2scale/clientkit/platform"
)

// Resolver hostnames from the providers' public DoH/DoT setup documentation:
// Google Public DNS, Cloudflare (including Firefox TRR), Quad9, AdGuard,
// NextDNS, Cisco OpenDNS, Alibaba Public DNS, DNSPod and 360 Secure DNS.
// The Firefox canary is not a resolver and must never be used for routes.
var encryptedDNSNames = [...]string{
	"dns.google", "dns.google.com",
	"cloudflare-dns.com", "one.one.one.one", "mozilla.cloudflare-dns.com", "security.cloudflare-dns.com", "family.cloudflare-dns.com",
	"dns.quad9.net", "dns9.quad9.net", "dns10.quad9.net", "dns11.quad9.net", "dns12.quad9.net",
	"dns.adguard-dns.com", "unfiltered.adguard-dns.com", "family.adguard-dns.com",
	"dns.nextdns.io",
	"doh.opendns.com", "doh.familyshield.opendns.com", "dns.opendns.com", "familyshield.opendns.com",
	"dns.alidns.com", "doh.pub", "dot.pub", "doh.360.cn", "dot.360.cn",
}

func (c *Client) blockDNSName(name string) bool {
	cfg := c.eng.Config()
	if name == "use-application-dns.net" {
		return cfg.DNS.BlockDoHEnabled()
	}
	return blocksDoH(cfg) && (slices.Contains(encryptedDNSNames[:], name) || strings.HasSuffix(name, ".dns.nextdns.io"))
}

// blocksDoH reports whether the public resolvers are kept from the apps, by
// name and by address. It serves the rules on names: with nothing but the
// member networks taken over, the resolvers are not the client's business.
func blocksDoH(cfg *engine.Config) bool {
	return cfg.DNS.BlockDoHEnabled() && !cfg.MembersOnly()
}

type dohResult struct {
	name  string
	addrs []netip.Addr
}

// Resolve through the engine's uplink-bound resolver, not the local listener.
// A transient failure does not discard previously known addresses.
func (c *Client) resolveDoH(ctx context.Context) []dohResult {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	results := make(chan dohResult, len(encryptedDNSNames))
	for _, name := range encryptedDNSNames {
		go func() {
			addrs, err := c.eng.LookupHost(ctx, name+".")
			var dnsErr *net.DNSError
			if err == nil || (errors.As(err, &dnsErr) && dnsErr.IsNotFound) {
				results <- dohResult{name, addrs}
				return
			}
			results <- dohResult{}
		}()
	}
	var updates []dohResult
	for range encryptedDNSNames {
		if result := <-results; result.name != "" {
			updates = append(updates, result)
		}
	}
	return updates
}

func (c *Client) updateDoHLocked(updates []dohResult) bool {
	if c.dohNames == nil {
		c.dohNames = make(map[string][]netip.Addr)
	}
	for _, result := range updates {
		c.dohNames[result.name] = result.addrs
	}
	next := make(map[netip.Addr]struct{})
	for _, addrs := range c.dohNames {
		for _, addr := range addrs {
			if addr.IsGlobalUnicast() && addr != TunAddr4 && addr != DNSAddr4 && addr != TunAddr6 && addr != DNSAddr6 {
				next[addr] = struct{}{}
			}
		}
	}
	if old := c.dohAddrs.Load(); old != nil && len(*old) == len(next) {
		same := true
		for addr := range next {
			if _, ok := (*old)[addr]; !ok {
				same = false
				break
			}
		}
		if same {
			return false
		}
	}
	c.dohAddrs.Store(&next)
	return true
}

func (c *Client) dohRoutes() []netip.Prefix {
	var routes []netip.Prefix
	if addrs := c.dohAddrs.Load(); addrs != nil && blocksDoH(c.eng.Config()) {
		for addr := range *addrs {
			routes = append(routes, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	return guardSet(routes)
}

func (c *Client) rejectDoH(dst netip.AddrPort) bool {
	if (dst.Port() != 443 && dst.Port() != 853) || !blocksDoH(c.eng.Config()) {
		return false
	}
	if addrs := c.dohAddrs.Load(); addrs != nil {
		_, ok := (*addrs)[dst.Addr().Unmap()]
		return ok
	}
	return false
}

// ownFlow reports whether this very program opened the flow. The names of
// the public services members meet on are resolved over DNS over HTTPS, at
// the resolvers kept from the apps: refusing those questions too would leave
// the members no place to meet.
func (c *Client) ownFlow(network string, src, dst netip.AddrPort) bool {
	finder, ok := c.plat.(platform.ProcessFinder)
	if !ok || !c.ownSource(src.Addr()) {
		return false
	}
	process, found := finder.FindProcess(network, src, dst)
	return found && process.PID == os.Getpid()
}

func (c *Client) watchDoH(ctx context.Context, wake <-chan struct{}) {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-wake:
		}
		rules := c.rules.Load()
		if rules == nil || !blocksDoH(c.eng.Config()) {
			continue
		}
		if c.eng.Config().DNSUpstreams == "" {
			if err := c.refreshUplinkDNS(); err != nil {
				continue
			}
		}
		updates := c.resolveDoH(rules.ctx)
		c.mu.Lock()
		if ctx.Err() == nil && c.rules.Load() == rules && c.tun != nil && c.updateDoHLocked(updates) {
			_ = c.applyLocked("encrypted DNS", false)
		}
		c.mu.Unlock()
	}
}

func (c *Client) signalDoH() {
	select {
	case c.dohWake <- struct{}{}:
	default:
	}
}
