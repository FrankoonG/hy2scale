package engine

import (
	"context"
	"errors"
	"net"
	"net/netip"

	"github.com/FrankoonG/hy2scale/clientkit/overlay"
	"github.com/FrankoonG/hy2scale/core/policy"
)

// ErrNoFamily: the exit a flow is sent to has no way out in the family of
// its address (its nodes report no IPv6, say). The flow is refused at once,
// so the application tries its other addresses rather than wait.
var ErrNoFamily = errors.New("the exit has no route for this address family")

// decisionFamilies: what the exit of decision d carries, the union over its
// paths; known only when every path's last node reports it (a member path,
// an older node: unknown, nothing is refused on a guess).
func (e *Engine) decisionFamilies(d policy.Decision) (Families, bool) {
	if d.Terminal.Type != policy.TermExit || len(d.Terminal.Paths) == 0 {
		return All, false
	}
	var out Families
	for _, path := range d.Terminal.Paths {
		if overlay.IsMemberPath(path) {
			return All, false
		}
		f, known := e.pathFamilies(path)
		if !known {
			return All, false
		}
		out.V4, out.V6 = out.V4 || f.V4, out.V6 || f.V6
	}
	if !out.V4 && !out.V6 {
		return All, false // nothing usable reported: refuse nothing
	}
	return out, true
}

// hereFamilies: what this device's own way out carries (its uplink).
func (e *Engine) hereFamilies() (Families, bool) {
	f, known := All, false
	if e.opts.HereFamilies != nil {
		f, known = e.opts.HereFamilies()
	}
	if f.V4 && f.V6 && e.noRoute.family() {
		return Families{V4: true}, true // a default route that leads nowhere
	}
	return f, known
}

// hereRefused: ErrNoFamily when target (host:port) is an address of a
// family this device's uplink has no route for (no IPv6, say); a name is
// resolved in a family it has.
func (e *Engine) hereRefused(target string) error {
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		return nil
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return nil
	}
	if f, known := e.hereFamilies(); known && beyondLink(addr) && !f.carries(addr) || e.noRoute.refuses(addr) {
		return ErrNoFamily
	}
	return nil
}

// noWay: ErrNoFamily when decision d sends target, an address, where its
// family has no way out: an exit without it, or this device's uplink.
func (e *Engine) noWay(d policy.Decision, target string) error {
	switch d.Terminal.Type {
	case policy.TermExit:
		return e.familyRefused(d, target)
	case policy.TermIface, policy.TermDeny:
		return nil
	}
	return e.hereRefused(target)
}

// beyondLink: addr is reached through a default route, not on a network
// the host is on (private, link-local, loopback): only such an address
// needs the uplink's default route for its family.
func beyondLink(addr netip.Addr) bool {
	addr = addr.Unmap()
	return addr.IsGlobalUnicast() && !addr.IsPrivate()
}

// carries: f has a way out for addr.
func (f Families) carries(addr netip.Addr) bool {
	addr = addr.Unmap()
	return addr.Is4() && f.V4 || addr.Is6() && f.V6
}

// familyRefused: ErrNoFamily when target (host:port) is an address of a
// family the exit of d does not carry. A name is the exit's to resolve, in
// a family it has.
func (e *Engine) familyRefused(d policy.Decision, target string) error {
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		return nil
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return nil
	}
	if f, known := e.decisionFamilies(d); known && !f.carries(addr) {
		return ErrNoFamily
	}
	return nil
}

// AnswerCarried reports whether addr, a DNS answer for name, has a way out
// in its family under the rules: false when the rules send it (taken as a
// TCP connection to port 443, the common case) to an exit whose nodes all
// report lacking that family, or leave it to this device while its uplink
// lacks it. Dropping such an answer makes applications
// use the other family; a flow the rules decide otherwise is still refused
// at once when it is opened (ErrNoFamily). The exit mode leaves out whole
// families instead (GlobalFamilies); there and outside the rules: true.
func (e *Engine) AnswerCarried(ctx context.Context, name string, addr netip.Addr) bool {
	cfg := e.cfg.Load()
	if cfg.Capture.Mode == CaptureGlobal || !addr.IsValid() {
		return true
	}
	c := &policy.Conn{
		SrcKind:  policy.KindLocal,
		Proto:    "tcp",
		DstIP:    addr.Unmap(),
		DstPort:  443,
		DomainOf: func(netip.Addr) string { return name },
		GeoIP:    e.GeoIP(),
		GeoPlace: e.GeoPlace(),
	}
	d := e.decide(ctx, c, cfg)
	switch {
	case d.Reason == reasonOverlay, d.Terminal.Type == policy.TermDeny:
		return true
	case d.Terminal.Type == policy.TermExit:
		f, known := e.decisionFamilies(d)
		return !known || f.carries(addr)
	}
	// from this device: its uplink's families (full capture routes every
	// family into the Tun, so applications take one the uplink may lack)
	f, known := e.hereFamilies()
	return !known || !beyondLink(addr) || f.carries(addr)
}
