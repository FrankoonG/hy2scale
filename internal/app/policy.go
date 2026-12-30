package app

import (
	"errors"
	"log"
	"net/netip"
	"sort"
	"sync/atomic"

	"github.com/FrankoonG/hy2scale/core/policy"
)

// Policy: condition sets, policy sets and the direct entry (core/policy,
// docs/v1.4.0-policy.md). The config's `policy:` block is compiled into
// a.pol on every change; route.go evaluates flows against it.

// PolicyConfig is the `policy:` block (core/policy).
type PolicyConfig = policy.Config

// RoutingRule is a pre-policy routing rule (read for migration only).
type RoutingRule = policy.LegacyRule

// Typed API errors.
var (
	ErrPolicyNotFound = errors.New("not found")
)

// PolicyRefError: a set still referenced (DELETE → 409).
type PolicyRefError struct{ Refs []policy.Ref }

func (e *PolicyRefError) Error() string { return "set is referenced" }

// MigratePolicy turns the legacy top-level rules into the policy block,
// once (a config with a policy block is migrated): the rules become the
// policy set "规则（迁移）", made the direct entry, and the one-time notice
// is set. Reports whether c changed.
func MigratePolicy(c *Config) bool {
	if c.Policy != nil {
		c.Policy.Normalize()
		if len(c.Rules) > 0 {
			c.Rules = nil
			return true
		}
		return false
	}
	p := policy.NewConfig()
	if len(c.Rules) > 0 {
		if ps := policy.MigrateRules(c.Rules); ps != nil {
			p.Policies = append(p.Policies, *ps)
			p.Direct = ps.ID
		}
		p.MigratedNotice = true
		log.Printf("[policy] migrated %d legacy rules into policy set %q (direct entry)", len(c.Rules), policy.MigratedName)
	}
	c.Policy = p
	c.Rules = nil
	return true
}

// initPolicy migrates the config if needed and compiles it.
func (a *App) initPolicy() {
	cfg := a.store.Get()
	if cfg.Policy == nil || len(cfg.Rules) > 0 {
		if err := a.store.Update(func(c *Config) { MigratePolicy(c) }); err != nil {
			log.Printf("[policy] migration not persisted: %v", err)
		}
	}
	a.reloadPolicy()
}

// reloadPolicy compiles the current policy block.
func (a *App) reloadPolicy() {
	p := a.store.Get().Policy
	if p != nil {
		if err := p.Validate(); err != nil {
			log.Printf("[policy] config: %v", err)
		}
	}
	a.pol.Load(p)
	for _, fn := range policyListeners {
		fn()
	}
}

// policyListeners run after every policy change (the capture backend
// re-reads its settings). Registered at init time only.
var policyListeners []func()

// OnPolicyChange registers fn to run after every policy change.
func OnPolicyChange(fn func()) { policyListeners = append(policyListeners, fn) }

// PolicyEngine is the compiled policy (for the capture backend).
func (a *App) PolicyEngine() *policy.Engine { return a.pol }

// PolicyConfigCopy is a deep copy of the policy block.
func (a *App) PolicyConfigCopy() *policy.Config {
	return clonePolicy(a.store.Get().Policy)
}

func clonePolicy(p *policy.Config) *policy.Config {
	if p == nil {
		return policy.NewConfig()
	}
	c := *p
	c.Conditions = append([]policy.ConditionSet(nil), p.Conditions...)
	c.Policies = append([]policy.PolicySet(nil), p.Policies...)
	c.Groups = append([]policy.Group(nil), p.Groups...)
	for i := range c.Groups {
		g := &c.Groups[i]
		g.Conditions = append([]policy.ConditionSet(nil), g.Conditions...)
		g.Policies = append([]policy.PolicySet(nil), g.Policies...)
	}
	c.System.Forward.Interfaces = append([]string{}, p.System.Forward.Interfaces...)
	c.System.Forward.Sources = append([]string{}, p.System.Forward.Sources...)
	c.Normalize()
	return &c
}

// updatePolicy applies fn to a copy of the policy block; fn's error aborts
// the change. The engine is reloaded after a change.
func (a *App) updatePolicy(fn func(p *policy.Config) error) error {
	var ferr error
	err := a.store.Update(func(c *Config) {
		p := clonePolicy(c.Policy)
		if ferr = fn(p); ferr == nil {
			c.Policy = p
		}
	})
	if ferr != nil {
		return ferr
	}
	if err != nil {
		return err
	}
	a.reloadPolicy()
	return nil
}

// PolicySettings is the body of PUT /api/policy/settings (nil = keep).
type PolicySettings struct {
	MaxDepth *int    `json:"max_depth"`
	Direct   *string `json:"direct"` // the default group's primary policy set
	// DirectGroup: the rule group flows without an exit of their own enter
	DirectGroup *string        `json:"direct_group"`
	System      *policy.System `json:"system"`
}

// UpdatePolicySettings applies a partial settings change.
func (a *App) UpdatePolicySettings(s PolicySettings) error {
	return a.updatePolicy(func(p *policy.Config) error {
		if s.MaxDepth != nil {
			old := p.EffectiveMaxDepth()
			if p.MaxDepth = *s.MaxDepth; p.EffectiveMaxDepth() != old {
				p.KeepRunning = false
				for i := range p.Groups {
					p.Groups[i].KeepRunning = false
				}
			}
		}
		if s.Direct != nil && *s.Direct != p.Direct {
			p.Direct, p.KeepRunning = *s.Direct, false
		}
		if s.DirectGroup != nil {
			p.DirectGroup = *s.DirectGroup
		}
		if s.System != nil {
			p.System = *s.System
		}
		p.Normalize()
		return policy.CheckSettings(p)
	})
}

// DismissPolicyNotice clears the migration notice.
func (a *App) DismissPolicyNotice() error {
	return a.updatePolicy(func(p *policy.Config) error { p.MigratedNotice = false; return nil })
}

// PutConditionSet creates (id "") or replaces a condition set of a rule
// group ("" = the default group).
func (a *App) PutConditionSet(group, id string, cs policy.ConditionSet) (policy.ConditionSet, error) {
	if cs.Rules == nil {
		cs.Rules = []policy.Rule{}
	}
	policy.FillRuleIDs(&cs)
	err := a.updateGroup(group, func(p *policy.Config) error {
		if id == "" {
			cs.ID = policy.NewID("cs_")
			p.Conditions = append(p.Conditions, cs)
		} else {
			cur := p.ConditionSetByID(id)
			if cur == nil {
				return ErrPolicyNotFound
			}
			cs.ID = id
			*cur = cs
		}
		return policy.CheckConditionSet(p, p.ConditionSetByID(cs.ID))
	})
	return cs, err
}

// cleanEnds checks the exit modes of a policy set's ends and drops the
// settings a mode does not use.
func cleanEnds(ps *policy.PolicySet) (err *policy.Error) {
	ps.WalkEnds(func(t *policy.Terminal, path string) {
		if t.Type != policy.TermExit || err != nil {
			return
		}
		m, e := SanitizeExitMode(t.Paths, t.Mode)
		if e != nil {
			err = &policy.Error{Path: path + ".mode", Msg: e.Error()}
			return
		}
		t.Mode = m
		t.Quality = t.Quality.ForMode(m)
	})
	return err
}

// PutPolicySet creates (id "") or replaces a policy set of a rule group (""
// = the default group); warnings describe call cycles through it.
func (a *App) PutPolicySet(group, id string, ps policy.PolicySet) (policy.PolicySet, []string, error) {
	if ps.Rules == nil {
		ps.Rules = []policy.Rule{}
	}
	policy.FillRuleIDs(&ps)
	if err := cleanEnds(&ps); err != nil {
		return ps, nil, err
	}
	var warnings []string
	err := a.updateGroup(group, func(p *policy.Config) error {
		if id == "" {
			ps.ID = policy.NewID("ps_")
			// the first one of a group is where it starts; in the default
			// group that would redirect direct traffic, so it is chosen there
			if group != "" && group != policy.DefaultGroup && p.Direct == "" && len(p.Policies) == 0 {
				p.Direct = ps.ID
			}
			p.Policies = append(p.Policies, ps)
		} else {
			cur := p.PolicySetByID(id)
			if cur == nil {
				return ErrPolicyNotFound
			}
			ps.ID = id
			*cur = ps
		}
		w, err := policy.CheckPolicySet(p, p.PolicySetByID(ps.ID))
		warnings = w
		return err
	})
	return ps, warnings, err
}

// DeleteConditionSet removes an unreferenced condition set.
func (a *App) DeleteConditionSet(group, id string) error {
	return a.updateGroup(group, func(p *policy.Config) error {
		for i := range p.Conditions {
			if p.Conditions[i].ID == id {
				if refs := p.InternalRefs(id); len(refs) > 0 {
					return &PolicyRefError{Refs: refs}
				}
				p.Conditions = append(p.Conditions[:i], p.Conditions[i+1:]...)
				return nil
			}
		}
		return ErrPolicyNotFound
	})
}

// DeletePolicySet removes a policy set no other set uses. The primary set of
// a group something enters stays; of one nothing enters, the next policy set
// becomes the primary one.
func (a *App) DeletePolicySet(group, id string) error {
	if group == "" {
		group = policy.DefaultGroup
	}
	cfg := a.store.Get()
	entries := a.GroupRefs(&cfg, group)
	return a.updateGroup(group, func(p *policy.Config) error {
		for i := range p.Policies {
			if p.Policies[i].ID == id {
				var refs []policy.Ref
				for _, r := range p.InternalRefs(id) {
					if r.Kind != "direct" {
						refs = append(refs, r)
					}
				}
				if p.Direct == id {
					refs = append(refs, entries...)
				}
				if len(refs) > 0 {
					return &PolicyRefError{Refs: refs}
				}
				p.Policies = append(p.Policies[:i], p.Policies[i+1:]...)
				if p.Direct == id {
					p.Direct = ""
					if len(p.Policies) > 0 && group != policy.DefaultGroup {
						p.Direct = p.Policies[0].ID
					}
				}
				return nil
			}
		}
		return ErrPolicyNotFound
	})
}

// policyExitPaths: the exit paths policy terminals name (path status,
// history recorder).
func policyExitPaths(cfg *Config) []string {
	if cfg.Policy == nil {
		return nil
	}
	var out []string
	for _, g := range cfg.Policy.GroupIDs() {
		sets := cfg.Policy.Group(g).Policies
		for i := range sets {
			sets[i].WalkEnds(func(t *policy.Terminal, _ string) {
				if t.Type == policy.TermExit {
					out = append(out, t.Paths...)
				}
			})
		}
	}
	sort.Strings(out)
	return out
}

// GeoIP and DNS-record hooks of policy conditions (set by the API layer,
// which owns the GeoIP store, and by the DNS proxy).
var (
	policyGeoIP    atomic.Pointer[func(netip.Addr) (string, uint)]
	policyGeoPlace atomic.Pointer[func(netip.Addr) (string, string, string, uint)]
	policyDomains  atomic.Pointer[func(netip.Addr) string]
)

// SetPolicyGeoIP installs the dst_geo / dst_asn lookup.
func SetPolicyGeoIP(fn func(netip.Addr) (country string, asn uint)) { policyGeoIP.Store(&fn) }

// SetPolicyGeoPlace installs the dst_geo lookup with region and city.
func SetPolicyGeoPlace(fn func(netip.Addr) (country, region, city string, asn uint)) {
	policyGeoPlace.Store(&fn)
}

// SetPolicyDomainLookup installs the DNS-record lookup (dst_domain of an
// IP destination): the name an address was handed out for, "" = none.
func SetPolicyDomainLookup(fn func(netip.Addr) string) { policyDomains.Store(&fn) }
