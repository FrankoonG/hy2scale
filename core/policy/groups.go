package policy

import (
	"fmt"
	"slices"
	"strings"
)

// Group is a rule group: condition and policy sets that refer only to each
// other (set ids are unique within it), and its primary policy set, where
// flows enter it. The sets of Config itself are the default group
// (DefaultGroup). The depth limit and the capture settings are shared.
type Group struct {
	ID         string         `yaml:"id" json:"id"`
	Name       string         `yaml:"name" json:"name"`
	Direct     string         `yaml:"direct" json:"direct"` // the primary policy set; "" = none
	Conditions []ConditionSet `yaml:"conditions" json:"conditions"`
	Policies   []PolicySet    `yaml:"policies" json:"policies"`
	// KeepRunning: see Config.KeepRunning.
	KeepRunning bool `yaml:"keep_running,omitempty" json:"keep_running,omitempty"`
}

// Reserved group ids. A group of its own never has one of them (they start
// with "_").
const (
	// DefaultGroup names the default group where "" already means "no
	// rules chosen" (an entry's reference, Start.Group).
	DefaultGroup = "_default"
	// NoGroup as Config.DirectGroup: flows without an exit of their own
	// enter no rules at all.
	NoGroup = "_none"
)

// Group returns the rules of group id as a block of their own, with the
// settings every group shares and no further groups: DefaultGroup or "" is
// the default group, nil an unknown one. Its set lists are copies, the sets
// in them are not.
func (c *Config) Group(id string) *Config {
	if c == nil {
		return nil
	}
	p := &Config{MaxDepth: c.MaxDepth, System: c.System}
	switch g := c.group(id); {
	case id == "" || id == DefaultGroup:
		p.Direct, p.KeepRunning = c.Direct, c.KeepRunning
		p.Conditions, p.Policies = slices.Clone(c.Conditions), slices.Clone(c.Policies)
	case g != nil:
		p.Direct, p.KeepRunning = g.Direct, g.KeepRunning
		p.Conditions, p.Policies = slices.Clone(g.Conditions), slices.Clone(g.Policies)
	default:
		return nil
	}
	if p.Conditions == nil {
		p.Conditions = []ConditionSet{}
	}
	if p.Policies == nil {
		p.Policies = []PolicySet{}
	}
	return p
}

// SetGroup puts the primary set, the sets and the KeepRunning mark of p (as
// Group returned it) in place of group id's. It reports whether there is
// such a group.
func (c *Config) SetGroup(id string, p *Config) bool {
	if id == "" || id == DefaultGroup {
		c.Direct, c.Conditions, c.Policies, c.KeepRunning = p.Direct, p.Conditions, p.Policies, p.KeepRunning
		return true
	}
	g := c.group(id)
	if g == nil {
		return false
	}
	g.Direct, g.Conditions, g.Policies, g.KeepRunning = p.Direct, p.Conditions, p.Policies, p.KeepRunning
	return true
}

func (c *Config) group(id string) *Group {
	for i := range c.Groups {
		if c.Groups[i].ID == id {
			return &c.Groups[i]
		}
	}
	return nil
}

// GroupByID returns the group id (nil = none; the default group is Config
// itself).
func (c *Config) GroupByID(id string) *Group { return c.group(id) }

// HasGroup reports whether id names a group: DefaultGroup or one of Groups.
func (c *Config) HasGroup(id string) bool {
	return c != nil && (id == DefaultGroup || c.group(id) != nil)
}

// GroupIDs lists every group, the default one first.
func (c *Config) GroupIDs() []string {
	out := []string{DefaultGroup}
	for i := range c.Groups {
		out = append(out, c.Groups[i].ID)
	}
	return out
}

// Reach: the given sets of the default group and every set they lead to
// (calls and references, of disabled rules too).
func (c *Config) Reach(ids ...string) map[string]bool {
	in := map[string]bool{}
	var walk func(id string)
	walk = func(id string) {
		if in[id] {
			return
		}
		for _, s := range []*Set{c.condSet(id), c.policySet(id)} {
			if s == nil {
				continue
			}
			in[id] = true
			for _, r := range condRefs(s) {
				walk(r[0])
			}
			for _, r := range calls(s) {
				walk(r[0])
			}
		}
	}
	for _, id := range ids {
		walk(id)
	}
	return in
}

// checkGroups validates the groups' ids and names, their sets, and
// DirectGroup.
func (c *Config) checkGroups() *Error {
	seen := map[string]bool{}
	for i := range c.Groups {
		g := &c.Groups[i]
		p := fmt.Sprintf("groups[%d]", i)
		switch {
		case g.ID == "" || seen[g.ID]:
			return errAt(p+".id", "missing or duplicate id")
		case strings.HasPrefix(g.ID, "_"):
			return errAt(p+".id", "reserved id %q", g.ID)
		case strings.TrimSpace(g.Name) == "":
			return errAt(p+".name", "name required")
		}
		seen[g.ID] = true
		one := c.Group(g.ID)
		if one.Direct != "" && one.policySet(one.Direct) == nil {
			return errAt(p+".direct", "unknown policy set %q", one.Direct)
		}
		if e := one.checkSets(); e != nil {
			return errAt(p+"."+e.Path, "%s", e.Msg)
		}
	}
	return c.checkDirectGroup()
}

func (c *Config) checkDirectGroup() *Error {
	if g := c.DirectGroup; g != "" && g != NoGroup && !c.HasGroup(g) {
		return errAt("direct_group", "unknown rule group %q", g)
	}
	return nil
}
