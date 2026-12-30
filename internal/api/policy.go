// Core: condition sets, policy sets, rule groups, the direct entry
// (docs/v1.4.0-policy.md §7, docs/rule-groups-design.md).

package api

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/FrankoonG/hy2scale/core/policy"
	"github.com/FrankoonG/hy2scale/internal/app"
)

// policyRoutes: the policy CRUD, settings, notice and test routes. The
// system-capture routes (capabilities / interfaces / status) are
// registered by policy_system.go. The routes of the sets are for the default
// rule group, or with ?group=<id> for another.
func (s *Server) policyRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/policy", s.getPolicy)
	m.HandleFunc("PUT /api/policy/settings", s.putPolicySettings)
	m.HandleFunc("POST /api/policy/notice/dismiss", s.dismissPolicyNotice)
	m.HandleFunc("POST /api/policy/conditions", s.putConditionSet)
	m.HandleFunc("PUT /api/policy/conditions/{id}", s.putConditionSet)
	m.HandleFunc("DELETE /api/policy/conditions/{id}", s.deleteConditionSet)
	m.HandleFunc("POST /api/policy/policies", s.putPolicySet)
	m.HandleFunc("PUT /api/policy/policies/{id}", s.putPolicySet)
	m.HandleFunc("DELETE /api/policy/policies/{id}", s.deletePolicySet)
	m.HandleFunc("POST /api/policy/groups", s.putGroup)
	m.HandleFunc("PUT /api/policy/groups/{id}", s.putGroup)
	m.HandleFunc("DELETE /api/policy/groups/{id}", s.deleteGroup)
	m.HandleFunc("POST /api/policy/test", s.testPolicy)
}

type condSetView struct {
	policy.ConditionSet
	Refs []policy.Ref `json:"refs"`
	// Issue: why the set cannot be used (nil = it can)
	Issue *policy.SetIssue `json:"issue,omitempty"`
}

type policySetView struct {
	policy.PolicySet
	Refs     []policy.Ref     `json:"refs"`
	Warnings []string         `json:"warnings,omitempty"`
	Issue    *policy.SetIssue `json:"issue,omitempty"`
}

// groupView is a rule group's rules (the default group's are the top level
// of policyView too).
type groupView struct {
	Direct     string          `json:"direct"` // the primary policy set
	Conditions []condSetView   `json:"conditions"`
	Policies   []policySetView `json:"policies"`
	// Refs: what enters the group (users, proxies, ..., the direct entry).
	Refs []policy.Ref `json:"refs"`
	// Unusable: the primary set cannot be used. Flows that enter the group
	// are rejected, or go on as before the upgrade with KeepRunning, until
	// the group's sets or the depth limit are changed.
	Unusable    bool `json:"unusable,omitempty"`
	KeepRunning bool `json:"keep_running,omitempty"`
}

type namedGroupView struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	groupView
}

type policyView struct {
	MaxDepth int           `json:"max_depth"`
	System   policy.System `json:"system"`
	groupView
	Groups []namedGroupView `json:"groups"` // besides the default one
	// DirectGroup: the group flows without an exit of their own enter
	// (policy.DefaultGroup, a group's id, policy.NoGroup).
	DirectGroup    string `json:"direct_group"`
	MigratedNotice bool   `json:"migrated_notice"`
}

func refsOrEmpty(r []policy.Ref) []policy.Ref {
	if r == nil {
		return []policy.Ref{}
	}
	return r
}

// groupOf: the view of group id of p.
func (s *Server) groupOf(cfg *app.Config, p *policy.Config, id string) groupView {
	g := p.Group(id)
	is := policy.CheckSets(g)
	issue := func(m map[string]policy.SetIssue, id string) *policy.SetIssue {
		if x, ok := m[id]; ok {
			return &x
		}
		return nil
	}
	v := groupView{Direct: g.Direct, Conditions: []condSetView{}, Policies: []policySetView{},
		Refs: refsOrEmpty(s.app.GroupRefs(cfg, id)), Unusable: is.Unusable, KeepRunning: is.Unusable && g.KeepRunning}
	for _, cs := range g.Conditions {
		v.Conditions = append(v.Conditions, condSetView{cs, refsOrEmpty(g.InternalRefs(cs.ID)), issue(is.Conditions, cs.ID)})
	}
	for _, ps := range g.Policies {
		v.Policies = append(v.Policies, policySetView{PolicySet: ps, Refs: refsOrEmpty(g.InternalRefs(ps.ID)),
			Warnings: policy.PolicyCycles(g, ps.ID), Issue: issue(is.Policies, ps.ID)})
	}
	return v
}

func (s *Server) policyView() policyView {
	cfg := s.app.Store().Get()
	p := s.app.PolicyConfigCopy()
	v := policyView{MaxDepth: p.EffectiveMaxDepth(), System: p.System, groupView: s.groupOf(&cfg, p, policy.DefaultGroup),
		Groups: []namedGroupView{}, DirectGroup: p.DirectGroup, MigratedNotice: p.MigratedNotice}
	if v.DirectGroup == "" {
		v.DirectGroup = policy.DefaultGroup
	}
	for _, g := range p.Groups {
		v.Groups = append(v.Groups, namedGroupView{ID: g.ID, Name: g.Name, groupView: s.groupOf(&cfg, p, g.ID)})
	}
	return v
}

// setView: the view of set id of a group after a change of it.
func (s *Server) setView(group, id string) (c *condSetView, p *policySetView) {
	cfg := s.app.Store().Get()
	v := s.groupOf(&cfg, s.app.PolicyConfigCopy(), group)
	for i := range v.Conditions {
		if v.Conditions[i].ID == id {
			c = &v.Conditions[i]
		}
	}
	for i := range v.Policies {
		if v.Policies[i].ID == id {
			p = &v.Policies[i]
		}
	}
	return c, p
}

// groupParam: the rule group a set's route is for.
func groupParam(r *http.Request) string {
	if g := r.URL.Query().Get("group"); g != "" {
		return g
	}
	return policy.DefaultGroup
}

func (s *Server) getPolicy(w http.ResponseWriter, r *http.Request) { writeJSON(w, s.policyView()) }

// writePolicyErr answers an error of a policy change: validation 400
// {error, path}, referenced 409 {error, refs}, missing 404.
func writePolicyErr(w http.ResponseWriter, err error) {
	var ve *policy.Error
	var re *app.PolicyRefError
	switch {
	case errors.As(err, &ve):
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"error": ve.Msg, "path": ve.Path})
	case errors.As(err, &re):
		writeJSONStatus(w, http.StatusConflict, map[string]any{"error": "referenced", "refs": refsOrEmpty(re.Refs)})
	case errors.Is(err, app.ErrPolicyNotFound):
		writeJSONStatus(w, http.StatusNotFound, map[string]any{"error": "not found"})
	default:
		writeJSONStatus(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
	}
}

func writeJSONStatus(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func decodePolicyBody(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(v); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON: " + err.Error(), "path": ""})
		return false
	}
	return true
}

func (s *Server) putPolicySettings(w http.ResponseWriter, r *http.Request) {
	var body struct {
		MaxDepth *int            `json:"max_depth"`
		Direct   *string         `json:"direct"`
		Group    *string         `json:"direct_group"`
		System   json.RawMessage `json:"system"`
	}
	if !decodePolicyBody(w, r, &body) {
		return
	}
	set := app.PolicySettings{MaxDepth: body.MaxDepth, Direct: body.Direct, DirectGroup: body.Group}
	if len(body.System) > 0 && string(body.System) != "null" {
		// decoded over the current settings: a partial object keeps the
		// fields it leaves out
		sys := s.app.PolicyConfigCopy().System
		if err := json.Unmarshal(body.System, &sys); err != nil {
			writeJSONStatus(w, http.StatusBadRequest, map[string]any{"error": "invalid system: " + err.Error(), "path": "system"})
			return
		}
		set.System = &sys
	}
	if err := s.app.UpdatePolicySettings(set); err != nil {
		writePolicyErr(w, err)
		return
	}
	writeJSON(w, s.policyView())
}

func (s *Server) dismissPolicyNotice(w http.ResponseWriter, r *http.Request) {
	if err := s.app.DismissPolicyNotice(); err != nil {
		writePolicyErr(w, err)
		return
	}
	writeJSON(w, map[string]string{"status": "ok"})
}

func (s *Server) putConditionSet(w http.ResponseWriter, r *http.Request) {
	var cs policy.ConditionSet
	if !decodePolicyBody(w, r, &cs) {
		return
	}
	out, err := s.app.PutConditionSet(groupParam(r), r.PathValue("id"), cs)
	if err != nil {
		writePolicyErr(w, err)
		return
	}
	c, _ := s.setView(groupParam(r), out.ID)
	writeJSON(w, c)
}

func (s *Server) putPolicySet(w http.ResponseWriter, r *http.Request) {
	var ps policy.PolicySet
	if !decodePolicyBody(w, r, &ps) {
		return
	}
	out, _, err := s.app.PutPolicySet(groupParam(r), r.PathValue("id"), ps)
	if err != nil {
		writePolicyErr(w, err)
		return
	}
	_, p := s.setView(groupParam(r), out.ID)
	writeJSON(w, p)
}

func (s *Server) deleteConditionSet(w http.ResponseWriter, r *http.Request) {
	if err := s.app.DeleteConditionSet(groupParam(r), r.PathValue("id")); err != nil {
		writePolicyErr(w, err)
		return
	}
	writeJSON(w, map[string]string{"status": "ok"})
}

func (s *Server) deletePolicySet(w http.ResponseWriter, r *http.Request) {
	if err := s.app.DeletePolicySet(groupParam(r), r.PathValue("id")); err != nil {
		writePolicyErr(w, err)
		return
	}
	writeJSON(w, map[string]string{"status": "ok"})
}

// putGroup creates a rule group or changes one: its name, its primary set,
// all its sets at once (each only when given). Answers its view.
func (s *Server) putGroup(w http.ResponseWriter, r *http.Request) {
	var ch app.GroupChange
	if !decodePolicyBody(w, r, &ch) {
		return
	}
	id, err := s.app.PutGroup(r.PathValue("id"), ch)
	if err != nil {
		writePolicyErr(w, err)
		return
	}
	cfg := s.app.Store().Get()
	p := s.app.PolicyConfigCopy()
	v := namedGroupView{ID: id, groupView: s.groupOf(&cfg, p, id)}
	if g := p.GroupByID(id); g != nil {
		v.Name = g.Name
	}
	writeJSON(w, v)
}

func (s *Server) deleteGroup(w http.ResponseWriter, r *http.Request) {
	if err := s.app.DeleteGroup(r.PathValue("id")); err != nil {
		writePolicyErr(w, err)
		return
	}
	writeJSON(w, map[string]string{"status": "ok"})
}

func (s *Server) testPolicy(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Start  string               `json:"start"`
		Source app.PolicyTestSource `json:"source"`
		Dest   app.PolicyTestDest   `json:"dest"`
	}
	if !decodePolicyBody(w, r, &body) {
		return
	}
	d, err := s.app.PolicyTest(r.Context(), body.Start, body.Source, body.Dest)
	if err != nil {
		writePolicyErr(w, err)
		return
	}
	chain := d.Chain
	if chain == nil {
		chain = []policy.Hop{}
	}
	fields := d.Fields
	if fields == nil {
		fields = map[string]string{}
	}
	writeJSON(w, map[string]any{"chain": chain, "terminal": d.Terminal, "reason": d.Reason,
		"group": d.Group, "policy": d.Policy, "fields": fields})
}
