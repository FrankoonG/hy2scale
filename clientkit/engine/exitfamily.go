package engine

import (
	"encoding/json"
	"net"
	"net/netip"
	"strings"

	"github.com/FrankoonG/hy2scale/core/proto"
	"github.com/FrankoonG/hy2scale/clientkit/overlay"
)

// Families: the address families a way out carries.
type Families struct{ V4, V6 bool }

// All is both families (also: unknown, nothing to leave out).
var All = Families{V4: true, V6: true}

// defaultRemoteDNS: public resolvers the exit mode asks when the
// configuration names none. By name: the exit resolves the name itself
// and reaches it over a family it has.
var defaultRemoteDNS = []string{"one.one.one.one:53", "dns.google:53"}

// GlobalFamilies is what the exit mode's exits carry: the union over its
// paths of what each path's last node reports (its egress). An exit that
// does not report (an older node, a member) counts as both: nothing is
// left out on a guess. Outside the exit mode: both.
func (e *Engine) GlobalFamilies() Families {
	cfg := e.cfg.Load()
	if cfg.Capture.Mode != CaptureGlobal || len(cfg.Capture.Exit) == 0 {
		return All
	}
	var out Families
	for _, path := range cfg.Capture.Exit {
		f, known := e.pathFamilies(path)
		if !known {
			return All
		}
		out.V4, out.V6 = out.V4 || f.V4, out.V6 || f.V6
	}
	if !out.V4 && !out.V6 {
		return All // none reported anything usable: do not black out DNS
	}
	return out
}

// pathFamilies: what the last node of a node path reports.
func (e *Engine) pathFamilies(path string) (Families, bool) {
	if overlay.IsMemberPath(path) {
		return All, false
	}
	_, egress := e.exitReport(path)
	return parseFamilies(egress)
}

// exitReport: what the last node of a node path tells of itself. A node
// named alone that is not connected directly is reached through others
// (core/exit), and known from them.
func (e *Engine) exitReport(path string) (attrs proto.Attrs, egress json.RawMessage) {
	path = strings.Trim(path, "/")
	paths := []string{path}
	if !strings.Contains(path, "/") {
		if e.node.HasPeer(path) {
			attrs = e.node.PeerAttrs(path)
			return attrs, attrs[proto.AttrEgress]
		}
		paths = e.exit.FindPaths(path)
	}
	if e.tree == nil {
		return nil, nil
	}
	for _, p := range paths {
		i := strings.LastIndex(p, "/")
		if i < 0 {
			continue
		}
		for _, node := range e.tree.Cached(p[:i]) {
			if node.Name == p[i+1:] {
				return node.Attrs, node.Egress
			}
		}
	}
	return nil, nil
}

// parseFamilies reads an egress report ({"ipv4":{"ip","ok"},"ipv6":null});
// a null family is not provided, an absent report is unknown.
func parseFamilies(raw json.RawMessage) (Families, bool) {
	if len(raw) == 0 || string(raw) == "null" {
		return All, false
	}
	var eg map[string]*struct {
		IP string `json:"ip"`
		OK *bool  `json:"ok"`
	}
	if err := json.Unmarshal(raw, &eg); err != nil {
		return All, false
	}
	has := func(k string) bool { v := eg[k]; return v != nil && (v.OK == nil || *v.OK) }
	return Families{V4: has("ipv4"), V6: has("ipv6")}, true
}

// remoteDNS: the resolvers the exit mode queries through the exit, those
// of the families the exit carries. The uplink's own resolvers are no use
// there: a private one cannot be reached from the exit, and one on the
// way may answer falsely.
func (e *Engine) remoteDNS(cfg *Config) []string {
	list := defaultRemoteDNS
	if cfg.DNS != nil && strings.TrimSpace(cfg.DNS.Remote) != "" {
		list = nil
		for _, s := range strings.Split(cfg.DNS.Remote, ",") {
			if s = strings.TrimSpace(s); s == "" {
				continue
			}
			if _, _, err := net.SplitHostPort(s); err != nil {
				s = net.JoinHostPort(s, "53")
			}
			list = append(list, s)
		}
	}
	f := e.GlobalFamilies()
	var out []string
	for _, s := range list {
		ap, err := netip.ParseAddrPort(s)
		if err != nil || (ap.Addr().Unmap().Is4() && f.V4) || (ap.Addr().Is6() && !ap.Addr().Is4In6() && f.V6) {
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return list
	}
	return out
}
