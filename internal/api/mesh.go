package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/FrankoonG/hy2scale/core/mesh"
)

// Member networks (internal/app/mesh_node.go): HTTP over the mesh
// Controller. This node manages its own membership like any other member.

func (s *Server) meshRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/mesh/networks", s.meshList)
	m.HandleFunc("POST /api/mesh/networks", s.meshCreate)
	m.HandleFunc("POST /api/mesh/join", s.meshJoin)
	m.HandleFunc("PATCH /api/mesh/networks/{id}", s.meshPatch)
	m.HandleFunc("DELETE /api/mesh/networks/{id}", func(w http.ResponseWriter, r *http.Request) {
		s.meshDo(w, func(c *mesh.Controller) error { return c.Leave(r.PathValue("id")) })
	})
	m.HandleFunc("POST /api/mesh/networks/{id}/invites", s.meshInvite)
	m.HandleFunc("GET /api/mesh/networks/{id}/admissions", s.meshAdmissions)
	m.HandleFunc("POST /api/mesh/networks/{id}/admissions/{admission}", s.meshResolveAdmission)
	m.HandleFunc("DELETE /api/mesh/networks/{id}/members/{device}", func(w http.ResponseWriter, r *http.Request) {
		s.meshDo(w, func(c *mesh.Controller) error { return c.Remove(r.PathValue("id"), r.PathValue("device")) })
	})
	m.HandleFunc("PATCH /api/mesh/networks/{id}/members/{device}", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Role string `json:"role"`
		}
		if meshBody(w, r, &req) {
			s.meshDo(w, func(c *mesh.Controller) error { return c.Role(r.PathValue("id"), r.PathValue("device"), req.Role) })
		}
	})
	m.HandleFunc("POST /api/mesh/networks/{id}/members/{device}/forget", func(w http.ResponseWriter, r *http.Request) {
		s.meshDo(w, func(c *mesh.Controller) error { return c.Forget(r.PathValue("id"), r.PathValue("device")) })
	})
	m.HandleFunc("POST /api/mesh/networks/{id}/transfer", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Device string `json:"device"`
		}
		if meshBody(w, r, &req) {
			s.meshDo(w, func(c *mesh.Controller) error { return c.Transfer(r.PathValue("id"), req.Device) })
		}
	})
}

var errMeshRequest = errors.New("invalid network request")

func (s *Server) meshController(w http.ResponseWriter) *mesh.Controller {
	if n := s.app.Mesh(); n != nil && n.Controller() != nil {
		return n.Controller()
	}
	http.Error(w, "member networks unavailable", http.StatusServiceUnavailable)
	return nil
}

// meshError maps the controller's typed errors to HTTP statuses.
func meshError(w http.ResponseWriter, err error) {
	var f *mesh.ControlError
	if !errors.As(err, &f) {
		http.Error(w, "network operation failed", http.StatusInternalServerError)
		return
	}
	status := http.StatusInternalServerError
	switch f.Kind {
	case mesh.ControlNotFound:
		status = http.StatusNotFound
	case mesh.ControlForbidden:
		status = http.StatusForbidden
	case mesh.ControlConflict:
		status = http.StatusConflict
	case mesh.ControlBadRequest:
		status = http.StatusBadRequest
	case mesh.ControlInvalid:
		status = http.StatusUnprocessableEntity
	case mesh.ControlUnavailable:
		status = http.StatusServiceUnavailable
	}
	http.Error(w, f.Reason, status)
}

func meshDecode(dec *json.Decoder, v any) bool {
	dec.DisallowUnknownFields()
	return dec.Decode(v) == nil && dec.Decode(new(any)) == io.EOF
}

func meshBody(w http.ResponseWriter, r *http.Request, v any) bool {
	if !meshDecode(json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)), v) {
		http.Error(w, errMeshRequest.Error(), http.StatusBadRequest)
		return false
	}
	return true
}

func (s *Server) meshDo(w http.ResponseWriter, op func(*mesh.Controller) error) {
	c := s.meshController(w)
	if c == nil {
		return
	}
	if err := op(c); err != nil {
		meshError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) meshList(w http.ResponseWriter, r *http.Request) {
	c := s.meshController(w)
	if c == nil {
		return
	}
	v, err := c.List()
	if err != nil {
		meshError(w, err)
		return
	}
	if v == nil {
		v = []mesh.NetworkView{}
	}
	// host_conflict: why this host keeps a network's data plane off (its
	// range overlaps an address or route the host already has)
	type view struct {
		mesh.NetworkView
		HostConflict string `json:"host_conflict,omitempty"`
	}
	var refused map[string]string
	if m := s.app.Mesh(); m != nil {
		refused = m.DataPlaneRefused()
	}
	out := make([]view, 0, len(v))
	for _, network := range v {
		out = append(out, view{NetworkView: network, HostConflict: refused[network.ID]})
	}
	writeJSON(w, out)
}

func (s *Server) meshAdd(w http.ResponseWriter, op func(*mesh.Controller) (string, error)) {
	c := s.meshController(w)
	if c == nil {
		return
	}
	id, err := op(c)
	if err != nil {
		meshError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(map[string]string{"id": id})
}

func (s *Server) meshCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name      string `json:"name"`
		IPv4Range string `json:"ipv4_range"`
	}
	if meshBody(w, r, &req) {
		s.meshAdd(w, func(c *mesh.Controller) (string, error) { return c.Create(req.Name, req.IPv4Range) })
	}
}

func (s *Server) meshJoin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Invite string `json:"invite"`
	}
	if meshBody(w, r, &req) {
		s.meshAdd(w, func(c *mesh.Controller) (string, error) { return c.Join(req.Invite) })
	}
}

func (s *Server) meshInvite(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req struct {
		Expires          string `json:"expires"`
		RequiresApproval bool   `json:"requires_approval"`
	}
	if r.ContentLength != 0 && !meshBody(w, r, &req) {
		return
	}
	switch req.Expires {
	case "":
		req.Expires = "24h"
	case "1h", "24h", "7d", "never":
	default:
		http.Error(w, "invalid expiry", http.StatusUnprocessableEntity)
		return
	}
	c := s.meshController(w)
	if c == nil {
		return
	}
	token, err := c.Invite(r.PathValue("id"), req.Expires, req.RequiresApproval)
	if err != nil {
		meshError(w, err)
		return
	}
	writeJSON(w, map[string]string{"invite": token})
}

func (s *Server) meshAdmissions(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	c := s.meshController(w)
	if c == nil {
		return
	}
	v, err := c.Admissions(r.PathValue("id"))
	if err != nil {
		meshError(w, err)
		return
	}
	if v == nil {
		v = []mesh.PendingAdmission{}
	}
	writeJSON(w, v)
}

func (s *Server) meshResolveAdmission(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Approve *bool `json:"approve"`
	}
	if !meshBody(w, r, &req) {
		return
	}
	if req.Approve == nil {
		http.Error(w, errMeshRequest.Error(), http.StatusBadRequest)
		return
	}
	s.meshDo(w, func(c *mesh.Controller) error {
		return c.ResolveAdmission(r.PathValue("id"), r.PathValue("admission"), *req.Approve)
	})
}

func (s *Server) meshPatch(w http.ResponseWriter, r *http.Request) {
	var raw json.RawMessage
	if !meshBody(w, r, &raw) {
		return
	}
	var req struct {
		Public     *bool           `json:"public"` // refused: public rendezvous is a device setting
		Name       *string         `json:"name"`
		IPv4Range  *string         `json:"ipv4_range"`
		MyIPv4     *string         `json:"my_ipv4"`
		Enabled    *bool           `json:"enabled"`
		AllowExit  *bool           `json:"allow_exit"`
		ExitLAN    *bool           `json:"allow_exit_lan"`
		AllowRelay *bool           `json:"allow_relay"`
		DERP       json.RawMessage `json:"derp"`
		Exit       json.RawMessage `json:"exit"`
	}
	var fields map[string]json.RawMessage
	if !meshDecode(json.NewDecoder(bytes.NewReader(raw)), &req) || json.Unmarshal(raw, &fields) != nil {
		http.Error(w, errMeshRequest.Error(), http.StatusBadRequest)
		return
	}
	if req.Public != nil {
		http.Error(w, "public rendezvous is a device setting: use /api/mesh/public", http.StatusBadRequest)
		return
	}
	if _, ok := fields["my_ipv4"]; ok && len(fields) != 1 {
		http.Error(w, "my_ipv4 requires a separate request", http.StatusBadRequest)
		return
	}
	patch := mesh.NetworkPatch{Name: req.Name, IPv4Range: req.IPv4Range, MyIPv4: req.MyIPv4,
		Enabled: req.Enabled, AllowExit: req.AllowExit, AllowExitLAN: req.ExitLAN, AllowRelay: req.AllowRelay}
	if req.DERP != nil {
		var derp []string
		if json.Unmarshal(req.DERP, &derp) != nil || derp == nil {
			http.Error(w, "invalid DERP paths", http.StatusBadRequest)
			return
		}
		patch.DERP = &derp
	}
	if req.Exit != nil {
		var exit *mesh.ExitConfig
		if !meshDecode(json.NewDecoder(bytes.NewReader(req.Exit)), &exit) {
			http.Error(w, "invalid exit", http.StatusBadRequest)
			return
		}
		patch.Exit = &exit
	}
	s.meshDo(w, func(c *mesh.Controller) error { return c.Patch(r.PathValue("id"), patch) })
}
