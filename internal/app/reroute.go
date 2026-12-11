package app

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sync"
	"time"

	"github.com/FrankoonG/hy2scale/core/exit"
	"github.com/FrankoonG/hy2scale/core/policy"
)

// A configuration change reaches the live connections (exit.Engine.Reroute):
// a connection whose exit is still in its route moves to the new paths and
// mode without loss, one whose exit is not is closed. The API applies it
// before answering the change (RerouteNow); every other change to the
// config (ctl, shared users, ...) applies it shortly after (rerouteSoon).

type rerouteState struct {
	mu     sync.Mutex
	nowFP  string // routing at the last RerouteNow
	soonFP string // routing at the last rerouteSoon run
	timer  *time.Timer
}

// routingFP: a digest of what decides flows' routes.
func (a *App) routingFP() string {
	cfg := a.store.Get()
	type userFP struct {
		ID, Via, Mode, Iface, Policy, Kind string
		Enabled                            bool
		Paths                              []string
		Quality                            *policy.Quality
		Expand                             *bool
		RowPolicy                          map[string]string
	}
	v := struct {
		Users   []userFP
		Proxies []ProxyConfig
		WG      *WireGuardConfig
		Policy  *PolicyConfig
		Peers   map[string]PeerConfig
		Off     []string // disabled clients (exitHost.Disabled)
	}{Proxies: cfg.Proxies, WG: cfg.WireGuard, Policy: cfg.Policy, Peers: cfg.Peers}
	for _, cl := range cfg.Clients {
		if cl.Disabled {
			v.Off = append(v.Off, cl.Name)
		}
	}
	for _, u := range cfg.Users {
		v.Users = append(v.Users, userFP{ID: u.ID, Via: u.ExitVia, Mode: u.ExitMode, Iface: u.ExitIface, Policy: u.ExitPolicy,
			Kind: u.ExitKind, Enabled: u.Enabled, Paths: u.ExitPaths, Quality: u.ExitQuality, Expand: u.ExitExpand, RowPolicy: u.RowPolicy})
	}
	b, _ := json.Marshal(v)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// RerouteNow applies a routing change to the live connections at once (the
// API, before it answers the change); nothing when routing is unchanged.
func (a *App) RerouteNow() exit.RerouteResult {
	r := &a.reroute
	r.mu.Lock()
	defer r.mu.Unlock()
	fp := a.routingFP()
	if fp == r.nowFP {
		return exit.RerouteResult{}
	}
	r.nowFP = fp
	return a.exit.Reroute()
}

// rerouteSoon: the config was saved — apply a routing change shortly after
// (the saver reloads what it changed first).
func (a *App) rerouteSoon() {
	r := &a.reroute
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.timer != nil {
		r.timer.Stop()
	}
	r.timer = time.AfterFunc(time.Second, func() {
		r.mu.Lock()
		fp := a.routingFP()
		changed := fp != r.soonFP
		r.soonFP = fp
		if r.nowFP == "" {
			r.nowFP = fp
		}
		r.mu.Unlock()
		if changed && a.exit != nil {
			a.exit.Reroute()
		}
	})
}

// currentSel: the selection a flow of src (its listener inbound, decided
// with orig) gets now; ok=false: its source no longer exists or is off.
func (a *App) currentSel(orig exitSel, src flowSrc, inbound string) (exitSel, bool) {
	cfg := a.store.Get()
	switch src.kind {
	case policy.KindWireGuard:
		if src.user == "" {
			return orig, true // a client without a peer entry of its own
		}
		if cfg.WireGuard != nil {
			for _, p := range cfg.WireGuard.Peers {
				if p.Name == src.user {
					return selOf(p.ExitPolicy, p.ExitVia, p.ExitPaths, p.ExitMode, p.ExitQuality, p.ExitIface).expanding(p.ExitExpand), true
				}
			}
		}
		return exitSel{}, false
	case policy.KindRelay, policy.KindLocal, policy.KindForward, policy.KindAccess, policy.KindOverlay, "":
		return orig, true // no selection of their own: the policy decides
	}
	if inbound != "" {
		for i := range cfg.Proxies {
			if cfg.Proxies[i].ID == inbound {
				if ps := proxySel(&cfg.Proxies[i]); ps.set() {
					return ps, true
				}
			}
		}
	}
	if src.user == "" {
		return orig, true
	}
	for i := range cfg.Users {
		u := &cfg.Users[i]
		if u.ID != src.user {
			continue
		}
		if !u.Enabled {
			return exitSel{}, false
		}
		return userSelRow(u, rowOf(u, orig.policy)), true
	}
	return exitSel{}, false
}

// rowOf: the row of policy-kind user u whose policy set was pol (the row
// the flow signed in with), else its first one.
func rowOf(u *UserConfig, pol string) string {
	if u.Kind() != KindPolicy {
		return ""
	}
	cs := u.Creds()
	for _, c := range cs {
		if pol != "" && u.RowPolicy[c.Row] == pol {
			return c.Row
		}
	}
	if len(cs) > 0 {
		return cs[0].Row
	}
	return ""
}
