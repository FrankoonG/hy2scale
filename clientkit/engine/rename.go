package engine

import (
	"encoding/json"
	"strings"

	"github.com/FrankoonG/hy2scale/core/policy"
	"github.com/FrankoonG/hy2scale/core/proto"
)

// GatewayRenames lists the configured gateways whose node reports another
// name (configured name → reported name): a hy2scale node names itself, as
// in hy2scale, and paths start with that name. A plain Hysteria 2 server
// has no name of its own. A name that another gateway has is left out: two
// entries of one node keep theirs apart.
func (e *Engine) GatewayRenames() map[string]string {
	cfg := e.cfg.Load()
	names := map[string]string{}
	e.mu.Lock()
	for _, g := range cfg.Gateways {
		gs := e.gateways[g.Name]
		if gs == nil || !gs.st.Connected || gs.st.Native || !usableName(gs.st.Actual) {
			continue
		}
		names[g.Name] = gs.st.Actual
	}
	e.mu.Unlock()
	for dropped := true; dropped; {
		dropped = false
		taken := map[string]bool{} // names that stay as they are
		for _, g := range cfg.Gateways {
			if _, ok := names[g.Name]; !ok {
				taken[g.Name] = true
			}
		}
		for _, g := range cfg.Gateways {
			name, ok := names[g.Name]
			if !ok {
				continue
			}
			if taken[name] {
				delete(names, g.Name)
				dropped = true
			}
			taken[name] = true
		}
	}
	return names
}

// usableName: name can stand for a gateway, the first hop of paths.
func usableName(name string) bool {
	return name != "" && !strings.Contains(name, "/") && !strings.HasPrefix(name, proto.ClientSegmentPrefix)
}

// RenameGateways returns a copy of c with its gateways renamed (old name →
// new name) and everything that names them following: exits, rules of
// every group, disabled paths, packet routes and punch signalling.
func (c *Config) RenameGateways(names map[string]string) (*Config, error) {
	b, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	next := &Config{}
	if err := json.Unmarshal(b, next); err != nil {
		return nil, err
	}
	own := map[string]string{}
	for i := range next.Gateways {
		g := &next.Gateways[i]
		name, ok := names[g.Name]
		if !ok {
			continue
		}
		if g.Punch != nil {
			// the signalling paths end at the gateway itself
			for j, path := range g.Punch.Signal {
				if head, last, ok := cutLast(path); ok && last == g.Name {
					g.Punch.Signal[j] = head + "/" + name
				}
			}
		}
		own[g.Name], g.Name = name, name
	}
	for i := range next.PacketRoutes {
		if name, ok := own[next.PacketRoutes[i].Gateway]; ok {
			next.PacketRoutes[i].Gateway = name
		}
	}
	// an old name that is now another gateway's: paths with it already
	// meant that node
	for _, g := range next.Gateways {
		delete(own, g.Name)
	}
	rename := func(paths []string) {
		for i, path := range paths {
			head, rest, nested := strings.Cut(path, "/")
			name, ok := own[head]
			switch {
			case ok && nested:
				paths[i] = name + "/" + rest
			case ok:
				paths[i] = name
			}
		}
	}
	rename(next.Capture.Exit)
	rename(next.Nested)
	rename(next.DisabledPaths)
	for _, g := range next.Gateways {
		if g.Punch != nil {
			rename(g.Punch.Signal)
		}
	}
	ends := func(sets []policy.PolicySet) {
		for i := range sets {
			sets[i].WalkEnds(func(t *policy.Terminal, _ string) { rename(t.Paths) })
		}
	}
	if next.Policy != nil {
		ends(next.Policy.Policies)
		for _, g := range next.Policy.Groups {
			ends(g.Policies)
		}
	}
	return next, nil
}

func cutLast(path string) (head, last string, ok bool) {
	i := strings.LastIndexByte(path, '/')
	if i < 0 {
		return "", path, false
	}
	return path[:i], path[i+1:], true
}

// followRenames keeps the join loops of gateways that were only renamed to
// the name their node reports: the connection is that node's already.
// Called with e.mu held.
func (e *Engine) followRenames(want map[string]Gateway, cfg *Config) {
	type move struct {
		gs  *gatewayState
		cfg Gateway
	}
	var moves []move
	for _, gs := range e.gateways {
		w, ok := want[gs.st.Actual]
		if !gs.st.Connected || gs.st.Native || gs.st.Actual == "" || !ok || cfg.BBRProfileFor(w) != gs.bbr {
			continue
		}
		same := w
		same.Name = gs.cfg.Name
		if w.Punch != nil && gs.cfg.Punch != nil {
			// the signalling follows the names; a connection has no use for it
			p := *w.Punch
			p.Signal = gs.cfg.Punch.Signal
			same.Punch = &p
		}
		if sameGateway(same, gs.cfg) {
			moves = append(moves, move{gs, w})
		}
	}
	for _, m := range moves {
		delete(e.gateways, m.gs.cfg.Name)
	}
	for _, m := range moves {
		if e.gateways[m.cfg.Name] != nil {
			m.gs.cancel() // the name is in use: joined again
			continue
		}
		m.gs.cfg, m.gs.st.Name, m.gs.st.Actual = m.cfg, m.cfg.Name, ""
		e.gateways[m.cfg.Name] = m.gs
	}
}
