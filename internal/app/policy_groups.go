package app

import (
	"fmt"
	"log"
	"os"
	"strings"

	"github.com/FrankoonG/hy2scale/core/policy"
)

// Rule groups (core/policy Group): what an entry (a user's row, a proxy, a
// WireGuard peer, IKEv2's PSK mode) refers to in its *_policy field is a
// rule group, policy.DefaultGroup for the default one; "" is none. Before
// 1.5.0 those fields named a policy set.

// migrateBackup: the config as it was before the start that ran
// MigrateGroups changed anything in it, for going back to an older version.
const migrateBackup = ".before-rule-groups"

// entryRefs calls fn with every field of c that refers to a rule group (a
// user's rows by value: what fn leaves in it is stored). live is false for
// what a user keeps from an earlier policy kind and does not use.
func entryRefs(c *Config, fn func(ref *string, live bool)) {
	for i := range c.Users {
		u := &c.Users[i]
		if u.ExitPolicy != "" {
			fn(&u.ExitPolicy, true)
		}
		if len(u.RowPolicy) == 0 {
			continue
		}
		rows := make(map[string]string, len(u.RowPolicy))
		for row, id := range u.RowPolicy {
			if id != "" {
				fn(&id, u.Kind() == KindPolicy)
			}
			if id != "" {
				rows[row] = id
			}
		}
		u.RowPolicy = rows
	}
	for i := range c.Proxies {
		if p := &c.Proxies[i]; p.ExitPolicy != "" {
			fn(&p.ExitPolicy, true)
		}
	}
	if c.WireGuard != nil {
		for i := range c.WireGuard.Peers {
			if p := &c.WireGuard.Peers[i]; p.ExitPolicy != "" {
				fn(&p.ExitPolicy, true)
			}
		}
	}
	if c.IKEv2 != nil && c.IKEv2.DefaultExitPolicy != "" {
		fn(&c.IKEv2.DefaultExitPolicy, true)
	}
}

// detachEntries gives c its own copies of what entryRefs writes to: a
// Config from ConfigStore.Get shares them with every other copy.
func detachEntries(c *Config) {
	c.Users = append([]UserConfig(nil), c.Users...)
	c.Proxies = append([]ProxyConfig(nil), c.Proxies...)
	if c.WireGuard != nil {
		wg := *c.WireGuard
		wg.Peers = append([]WireGuardPeer(nil), wg.Peers...)
		c.WireGuard = &wg
	}
	if c.IKEv2 != nil {
		v := *c.IKEv2
		c.IKEv2 = &v
	}
}

// MigrateGroups turns every policy set an entry refers to into a rule group
// of its own, once: the set becomes the group's primary set, and the sets
// it leads to are copied into the group, so that an entry's flows are
// decided as before. The group takes the set's id (the references stay as
// they are) and name. The set of the direct entry is the default group's
// primary set: an entry that refers to it now refers to the default group.
// The default group keeps the sets the direct entry leads to and those no
// entry led to. A group whose sets the check for use (policy.CheckSets)
// refuses goes on as before until it is edited (KeepRunning). It reports
// whether sets or references changed; c.PolicyGrouped is set in any case.
func MigrateGroups(c *Config) bool {
	if c.PolicyGrouped || c.Policy == nil {
		return false
	}
	c.PolicyGrouped = true
	p := clonePolicy(c.Policy)
	detachEntries(c)
	changed := false
	var order []string // the sets that become groups, as they are listed
	used := map[string]bool{}
	entryRefs(c, func(ref *string, live bool) {
		if live && *ref != p.Direct && p.PolicySetByID(*ref) != nil {
			used[*ref] = true
		}
	})
	for i := range p.Policies {
		if id := p.Policies[i].ID; used[id] {
			order = append(order, id)
		}
	}
	entryRefs(c, func(ref *string, live bool) {
		switch {
		case p.Direct != "" && *ref == p.Direct:
			*ref, changed = policy.DefaultGroup, true
		case !live && !used[*ref]:
			*ref, changed = "", true // an unused choice of a set that is no group
		}
	})
	names := map[string]bool{}
	moved := map[string]bool{}
	for _, id := range order {
		in := p.Reach(id)
		g := policy.Group{ID: id, Name: groupName(names, p.PolicySetByID(id).Name), Direct: id}
		for _, s := range p.Conditions {
			if in[s.ID] {
				g.Conditions = append(g.Conditions, s)
			}
		}
		for _, s := range p.Policies {
			if in[s.ID] {
				g.Policies = append(g.Policies, s)
			}
		}
		for id := range in {
			moved[id] = true
		}
		p.Groups = append(p.Groups, g)
		changed = true
	}
	if len(order) > 0 {
		keep := []string{}
		if p.Direct != "" {
			keep = append(keep, p.Direct)
		}
		for _, l := range [][]policy.Set{p.Conditions, p.Policies} {
			for _, s := range l {
				if !moved[s.ID] {
					keep = append(keep, s.ID)
				}
			}
		}
		in := p.Reach(keep...)
		p.Conditions, p.Policies = only(p.Conditions, in), only(p.Policies, in)
	}
	for _, id := range p.GroupIDs() {
		g := p.Group(id)
		if g.KeepRunning = policy.CheckSets(g).Unusable; g.KeepRunning {
			changed = true
			log.Printf("[policy] rule group %q: its rules are over the depth limit or in a cycle; they go on as before until they are edited", id)
		}
		p.SetGroup(id, g)
	}
	p.Normalize()
	c.Policy = p
	return changed
}

func only(l []policy.Set, in map[string]bool) []policy.Set {
	out := []policy.Set{}
	for _, s := range l {
		if in[s.ID] {
			out = append(out, s)
		}
	}
	return out
}

// groupName is name, or name with a number when a group already has it.
func groupName(taken map[string]bool, name string) string {
	if name = strings.TrimSpace(name); name == "" {
		name = "rules"
	}
	n := name
	for i := 2; taken[n]; i++ {
		n = fmt.Sprintf("%s %d", name, i)
	}
	taken[n] = true
	return n
}

// beforeGroups is the config file while it has yet to go through
// MigrateGroups (nil = it has, or there is no file).
func (a *App) beforeGroups() []byte {
	if a.store.path == "" || a.store.Get().PolicyGrouped {
		return nil
	}
	data, err := os.ReadFile(a.store.path)
	if err != nil {
		return nil
	}
	return data
}

// migrateGroups runs MigrateGroups on the node's config, and keeps the file
// as it was (before) when that changes more than the mark.
func (a *App) migrateGroups(before []byte) {
	cfg := a.store.Get()
	if cfg.PolicyGrouped {
		return
	}
	if probe := cfg; MigrateGroups(&probe) && before != nil {
		if err := os.WriteFile(a.store.path+migrateBackup, before, 0600); err != nil {
			log.Printf("[policy] config not backed up before the change to rule groups: %v", err)
		}
	}
	if err := a.store.Update(func(c *Config) { MigrateGroups(c) }); err != nil {
		log.Printf("[policy] rule groups not persisted: %v", err)
	}
	a.reloadPolicy()
}

// CheckExitPolicy: "" or an existing rule group (what users, proxies, peers
// and the VPN default refer to).
func (a *App) CheckExitPolicy(id string) error {
	if id == "" || a.store.Get().Policy.HasGroup(id) {
		return nil
	}
	return fmt.Errorf("unknown rule group %q", id)
}

// groupLabel names an existing rule group where users see it: its name; the
// default group has none, so its primary set's.
func groupLabel(p *policy.Config, id string) string {
	if g := p.GroupByID(id); g != nil {
		return g.Name
	}
	if s := p.PolicySetByID(p.Direct); s != nil && s.Name != "" {
		return s.Name
	}
	return "default"
}

// GroupRefs: what refers to rule group id — users, proxies, WireGuard
// peers, the VPN default and the direct entry.
func (a *App) GroupRefs(cfg *Config, id string) []policy.Ref {
	var out []policy.Ref
	for _, u := range cfg.Users {
		used := u.ExitPolicy == id
		if u.Kind() == KindPolicy { // rows kept from an earlier policy kind refer to nothing
			for _, p := range u.RowPolicy {
				used = used || p == id
			}
		}
		if used {
			out = append(out, policy.Ref{Kind: "user", ID: u.ID, Name: u.Username})
		}
	}
	for _, p := range cfg.Proxies {
		if p.ExitPolicy == id {
			out = append(out, policy.Ref{Kind: "proxy", ID: p.ID, Name: p.ID})
		}
	}
	if cfg.WireGuard != nil {
		for _, p := range cfg.WireGuard.Peers {
			if p.ExitPolicy == id {
				out = append(out, policy.Ref{Kind: "wireguard", ID: p.Name, Name: p.Name})
			}
		}
	}
	if cfg.IKEv2 != nil && cfg.IKEv2.DefaultExitPolicy == id {
		out = append(out, policy.Ref{Kind: "vpn", ID: "ikev2", Name: "IKEv2"})
	}
	if p := cfg.Policy; p != nil && (p.DirectGroup == id || id == policy.DefaultGroup && p.DirectGroup == "" && p.Direct != "") {
		out = append(out, policy.Ref{Kind: "direct", ID: id})
	}
	return out
}

// updateGroup applies fn to the rules of group id ("" = the default group);
// the group's sets are changed by hand now, so they go by the check for use.
func (a *App) updateGroup(id string, fn func(p *policy.Config) error) error {
	return a.updatePolicy(func(all *policy.Config) error {
		p := all.Group(id)
		if p == nil {
			return ErrPolicyNotFound
		}
		if err := fn(p); err != nil {
			return err
		}
		p.KeepRunning = false
		all.SetGroup(id, p)
		return nil
	})
}

// GroupChange is the body of POST / PUT /api/policy/groups (nil = keep; a
// new group: empty). Conditions and Policies replace the group's sets.
type GroupChange struct {
	Name       *string                `json:"name"`
	Direct     *string                `json:"direct"`
	Conditions *[]policy.ConditionSet `json:"conditions"`
	Policies   *[]policy.PolicySet    `json:"policies"`
}

// PutGroup creates (id "") or changes a rule group and returns its id. The
// default group has no name of its own.
func (a *App) PutGroup(id string, ch GroupChange) (string, error) {
	err := a.updatePolicy(func(all *policy.Config) error {
		if id == "" {
			id = policy.NewID("g_")
			all.Groups = append(all.Groups, policy.Group{ID: id})
		}
		p := all.Group(id)
		if p == nil {
			return ErrPolicyNotFound
		}
		if ch.Conditions != nil {
			p.Conditions = *ch.Conditions
		}
		if ch.Policies != nil {
			p.Policies = *ch.Policies
		}
		for _, l := range [][]policy.Set{p.Conditions, p.Policies} {
			for i := range l {
				policy.FillRuleIDs(&l[i])
			}
		}
		for i := range p.Policies {
			if err := cleanEnds(&p.Policies[i]); err != nil {
				err.Path = fmt.Sprintf("policies[%d].%s", i, err.Path)
				return err
			}
		}
		if ch.Direct != nil {
			p.Direct = *ch.Direct
		}
		if ch.Direct != nil || ch.Conditions != nil || ch.Policies != nil {
			p.KeepRunning = false
		}
		all.SetGroup(id, p)
		if g := all.GroupByID(id); g != nil && ch.Name != nil {
			g.Name = strings.TrimSpace(*ch.Name)
		}
		return all.Validate()
	})
	return id, err
}

// DeleteGroup removes a rule group nothing refers to.
func (a *App) DeleteGroup(id string) error {
	cfg := a.store.Get()
	if refs := a.GroupRefs(&cfg, id); len(refs) > 0 && id != policy.DefaultGroup {
		return &PolicyRefError{Refs: refs}
	}
	err := a.updatePolicy(func(p *policy.Config) error {
		for i := range p.Groups {
			if p.Groups[i].ID == id {
				p.Groups = append(p.Groups[:i], p.Groups[i+1:]...)
				return nil
			}
		}
		return ErrPolicyNotFound
	})
	if err != nil {
		return err
	}
	// what users keep from an earlier policy kind forgets it
	return a.store.Update(func(c *Config) {
		detachEntries(c)
		entryRefs(c, func(ref *string, live bool) {
			if *ref == id {
				*ref = ""
			}
		})
	})
}
