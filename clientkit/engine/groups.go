package engine

import (
	"strings"

	"github.com/FrankoonG/hy2scale/core/policy"
)

// Upgrade brings c, as an older version wrote it, to the present form: the
// rule groups go from RuleGroups into Policy.Groups. It reports whether
// anything changed. Whatever reads a configuration calls it before use.
func (c *Config) Upgrade() bool {
	changed := false
	if len(c.RuleGroups) > 0 {
		if c.Policy == nil {
			c.Policy = policy.NewConfig()
		}
		for _, g := range c.RuleGroups {
			// ids starting with "_" are core's own
			if strings.HasPrefix(g.ID, "_") {
				old := g.ID
				g.ID = "g" + old
				if c.Capture.Group == old {
					c.Capture.Group = g.ID
				}
			}
			if c.Policy.GroupByID(g.ID) == nil {
				c.Policy.Groups = append(c.Policy.Groups, g)
			}
		}
		c.RuleGroups, changed = nil, true
	}
	if c.Capture.Group == policy.DefaultGroup {
		c.Capture.Group, changed = "", true
	}
	if p := c.Policy; p != nil {
		// a node's settings, without a meaning here: which group is used is
		// Capture.Group, and one that cannot be used never runs
		if p.DirectGroup != "" || p.KeepRunning {
			p.DirectGroup, p.KeepRunning, changed = "", false, true
		}
		for i := range p.Groups {
			if p.Groups[i].KeepRunning {
				p.Groups[i].KeepRunning, changed = false, true
			}
		}
	}
	return changed
}

// ActivePolicy is the rules the rule mode uses: the chosen group's, as a
// policy block of its own (nil without rules).
func (c *Config) ActivePolicy() *policy.Config { return c.GroupRules(c.Capture.Group) }

// GroupRules is a rule group's rules as a policy block ("" = the default
// group's); nil without rules and for an unknown group.
func (c *Config) GroupRules(group string) *policy.Config { return c.Policy.Group(group) }

// ActiveUnusable reports whether the rule mode's group cannot take
// traffic (its primary set cannot be used): every flow it decides is
// rejected.
func (c *Config) ActiveUnusable() bool { return policy.CheckSets(c.ActivePolicy()).Unusable }
