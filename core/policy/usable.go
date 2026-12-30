package policy

import "slices"

// Why a set cannot be used (SetIssue.Reason).
const (
	IssueDepth = "depth" // the longest chain of sets from it is over the depth limit
	IssueCycle = "cycle" // it is in a cycle of calls or references
	IssueUses  = "uses"  // it calls or refers to a set that cannot be used
)

// SetIssue says why a set cannot be used, as found before any flow runs.
type SetIssue struct {
	Reason string `json:"reason"` // Issue*
	// Chain: the set ids involved, from this set on (the long chain, the
	// cycle with its first set repeated, or this set and the one it uses).
	Chain []string `json:"chain"`
}

// SetIssues: the sets of one rule group that cannot be used.
type SetIssues struct {
	Policies   map[string]SetIssue `json:"policies,omitempty"`
	Conditions map[string]SetIssue `json:"conditions,omitempty"`
	// Unusable: the primary set cannot be used, so neither can the group:
	// flows that enter it are rejected (ReasonUnusable), unless it is
	// marked KeepRunning.
	Unusable bool `json:"unusable,omitempty"`
}

// CheckSets finds the sets of one group (c.Group; c's own Groups are not
// looked at) that cannot be used: a chain of policy set calls, or of
// condition set references, longer than the depth limit (counting the sets
// on it; the two kinds of chain are not added up), a cycle, or a set using
// one of those. Only enabled rules count.
func CheckSets(c *Config) SetIssues {
	out := SetIssues{Policies: map[string]SetIssue{}, Conditions: map[string]SetIssue{}}
	if c == nil {
		return out
	}
	limit := c.EffectiveMaxDepth()
	// condition sets: references only
	cc := &setChecker{limit: limit, out: out.Conditions, done: map[string][]string{}, edges: func(id string) (next, uses []string, ok bool) {
		if s := c.condSet(id); s != nil {
			return enabledRefs(s), nil, true
		}
		return nil, nil, false
	}}
	for i := range c.Conditions {
		cc.check(c.Conditions[i].ID)
	}
	// policy sets: calls, and the condition sets they use
	pc := &setChecker{limit: limit, out: out.Policies, used: out.Conditions, done: map[string][]string{}, edges: func(id string) (next, uses []string, ok bool) {
		if s := c.policySet(id); s != nil {
			return enabledCalls(s), enabledRefs(s), true
		}
		return nil, nil, false
	}}
	for i := range c.Policies {
		pc.check(c.Policies[i].ID)
	}
	if c.Direct != "" {
		_, out.Unusable = out.Policies[c.Direct]
	}
	if len(out.Policies) == 0 {
		out.Policies = nil
	}
	if len(out.Conditions) == 0 {
		out.Conditions = nil
	}
	return out
}

type setChecker struct {
	limit int
	out   map[string]SetIssue
	// edges: the sets id leads to (same kind) and the condition sets it
	// uses (checked before: their issues in used); ok false: no such set
	edges func(id string) (next, uses []string, ok bool)
	used  map[string]SetIssue
	done  map[string][]string // usable sets: the longest chain from each
	stack []string
}

// check returns the longest chain from id; nil when id cannot be used (its
// issue is in out).
func (c *setChecker) check(id string) []string {
	if chain, ok := c.done[id]; ok {
		return chain
	}
	if _, bad := c.out[id]; bad {
		return nil
	}
	if i := slices.Index(c.stack, id); i >= 0 {
		open := c.stack[i:]
		for j, m := range open {
			if _, bad := c.out[m]; !bad {
				c.out[m] = SetIssue{Reason: IssueCycle, Chain: append(append(slices.Clone(open[j:]), open[:j]...), m)}
			}
		}
		return nil
	}
	next, uses, ok := c.edges(id)
	if !ok {
		c.done[id] = []string{}
		return c.done[id]
	}
	c.stack = append(c.stack, id)
	defer func() { c.stack = c.stack[:len(c.stack)-1] }()
	var longest []string
	var issue *SetIssue
	for _, u := range uses {
		if _, bad := c.used[u]; bad {
			issue = &SetIssue{Reason: IssueUses, Chain: []string{id, u}}
			break
		}
	}
	for _, n := range next {
		chain := c.check(n)
		if chain == nil {
			if issue == nil {
				issue = &SetIssue{Reason: IssueUses, Chain: []string{id, n}}
			}
			continue
		}
		if len(chain) > len(longest) {
			longest = chain
		}
	}
	if _, bad := c.out[id]; bad {
		return nil // on a cycle found below
	}
	if issue != nil {
		c.out[id] = *issue
		return nil
	}
	chain := append([]string{id}, longest...)
	if len(chain) > c.limit {
		c.out[id] = SetIssue{Reason: IssueDepth, Chain: chain}
		return nil
	}
	c.done[id] = chain
	return chain
}

// enabledCalls: the policy sets s calls (enabled rules, nested flows,
// default ends).
func enabledCalls(s *Set) []string {
	var out []string
	var rules func(rs []Rule)
	end := func(t *Terminal) {
		if t != nil && t.Type == TermCall && t.Policy != "" && !slices.Contains(out, t.Policy) {
			out = append(out, t.Policy)
		}
	}
	rules = func(rs []Rule) {
		for i := range rs {
			if !rs[i].Enabled {
				continue
			}
			t := &rs[i].Then
			end(t)
			if t.Type == TermFlow {
				rules(t.Rules)
				end(t.Default)
			}
		}
	}
	rules(s.Rules)
	end(s.Default)
	return out
}

// enabledRefs: the condition sets s refers to (enabled rules, nested flows).
func enabledRefs(s *Set) []string {
	var out []string
	var rules func(rs []Rule)
	rules = func(rs []Rule) {
		for i := range rs {
			if !rs[i].Enabled {
				continue
			}
			var refs [][2]string
			refPaths(rs[i].When, "", &refs)
			for _, r := range refs {
				if r[0] != "" && !slices.Contains(out, r[0]) {
					out = append(out, r[0])
				}
			}
			if rs[i].Then.Type == TermFlow {
				rules(rs[i].Then.Rules)
			}
		}
	}
	rules(s.Rules)
	return out
}
