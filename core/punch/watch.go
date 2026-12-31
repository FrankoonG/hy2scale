package punch

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// Watch notices when this side's addresses change — its interface
// addresses (checked every 10 s), or the public address a reflector sees
// (every Interval) — so punched paths can be set up again at once instead
// of after their connection times out and the retry waits.
type Watch struct {
	Gatherer
	Interval time.Duration // public address check (default 2 min)
	// ReflectorsFor, when set, lists the reflectors anew for every check
	// (peers come and go); else Gatherer.Reflectors.
	ReflectorsFor func() []Reflector
	// OnChange is called with what changed ("interfaces" / "public").
	OnChange func(what string)
}

// Run watches until ctx ends.
func (w *Watch) Run(ctx context.Context) {
	every := w.Interval
	if every <= 0 {
		every = 2 * time.Minute
	}
	host := hostFingerprint()
	pub := w.public(ctx)
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	last := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		if h := hostFingerprint(); h != host {
			host = h
			w.logf("[punch] interface addresses changed")
			pub = w.public(ctx)
			last = time.Now()
			w.OnChange("interfaces")
			continue
		}
		// until a public address is known, every tick (reflectors may only
		// just have connected)
		if pub != "" && time.Since(last) < every {
			continue
		}
		last = time.Now()
		if p := w.public(ctx); p != "" && pub != "" && p != pub {
			w.logf("[punch] public address changed: %s → %s", pub, p)
			pub = p
			w.OnChange("public")
		} else if p != "" {
			pub = p
		}
	}
}

// public: the public addresses reflectors see, per family ("" = none
// learnt).
func (w *Watch) public(ctx context.Context) string {
	listen := w.Listen
	if listen == nil {
		listen = DefaultListen
	}
	timeout := w.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	all := w.Reflectors
	if w.ReflectorsFor != nil {
		all = w.ReflectorsFor()
	}
	var ips []string
	for _, f := range []string{IPv4, IPv6} {
		var refl []Reflector
		for _, rf := range all {
			if rf.addrIn(f) != nil {
				refl = append(refl, rf)
				break // one is enough for the address
			}
		}
		if len(refl) == 0 {
			continue
		}
		hits, _, err := probe(ctx, w.Call, listen, refl, f, 0, timeout, w.logf)
		if err != nil || len(hits) == 0 {
			continue
		}
		if host, _, err := net.SplitHostPort(hits[0].addr); err == nil {
			ips = append(ips, host)
		}
	}
	return strings.Join(ips, ",")
}

// hostFingerprint: the usable interface addresses, sorted.
func hostFingerprint() string {
	var all []string
	for _, f := range []string{IPv4, IPv6} {
		for _, ip := range systemIPs(f, nil) {
			all = append(all, ip.String())
		}
	}
	slices.Sort(all)
	return strings.Join(all, ",")
}

// systemIPs: the usable addresses of the system's interfaces in family
// (no loopback, link-local or point-to-point tunnels, none own reports as
// this program's).
func systemIPs(family string, own func([]netip.Addr) bool) []netip.Addr {
	return slices.DeleteFunc(InterfaceIPs(net.FlagLoopback|net.FlagPointToPoint, own), func(ip netip.Addr) bool {
		return FamilyOf(ip) != family || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified()
	})
}

// InterfaceIPs: the addresses of the system's interfaces that are up, but for
// those with any of the flags skip and those own reports as this program's
// (told an interface's addresses). An address also on another interface stays.
// With SetHostNetworks they are the ones given there, which has no flags and
// none of this program's.
func InterfaceIPs(skip net.Flags, own func([]netip.Addr) bool) []netip.Addr {
	if f := hostNetworks.Load(); f != nil {
		var out []netip.Addr
		for _, prefix := range (*f)().Prefixes {
			if ip := prefix.Addr().Unmap(); ip.IsValid() && !slices.Contains(out, ip) {
				out = append(out, ip)
			}
		}
		return out
	}
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for _, ifi := range ifs {
		if ifi.Flags&net.FlagUp == 0 || ifi.Flags&skip != 0 {
			continue
		}
		addrs, _ := ifi.Addrs()
		var ips []netip.Addr
		for _, a := range addrs {
			if pfx, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(pfx.IP); ok {
					ips = append(ips, ip.Unmap())
				}
			}
		}
		if own == nil || !own(ips) {
			out = append(out, ips...)
		}
	}
	return out
}
