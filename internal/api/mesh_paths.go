package api

import (
	"net/http"

	"github.com/FrankoonG/hy2scale/core/mesh"
)

// Member paths: this node's path list to each member and the bandwidth it
// relays for other members (core/mesh member_paths.go).
func (s *Server) meshPathRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/mesh/networks/{id}/members/{device}/paths", func(w http.ResponseWriter, r *http.Request) {
		c := s.meshController(w)
		if c == nil {
			return
		}
		view, err := c.MemberPaths(r.PathValue("id"), mesh.DeviceID(r.PathValue("device")))
		if err != nil {
			meshError(w, err)
			return
		}
		writeJSON(w, view)
	})
	m.HandleFunc("PUT /api/mesh/networks/{id}/members/{device}/paths", func(w http.ResponseWriter, r *http.Request) {
		var cfg mesh.MemberPathConfig
		if meshBody(w, r, &cfg) {
			s.meshDo(w, func(c *mesh.Controller) error {
				return c.SetMemberPaths(r.PathValue("id"), mesh.DeviceID(r.PathValue("device")), cfg)
			})
		}
	})
	m.HandleFunc("POST /api/mesh/networks/{id}/members/{device}/paths/check", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Path string `json:"path"`
		}
		if !meshBody(w, r, &req) {
			return
		}
		c := s.meshController(w)
		if c == nil {
			return
		}
		reason, detail, err := c.CheckMemberPath(r.PathValue("id"), mesh.DeviceID(r.PathValue("device")), req.Path)
		if err != nil {
			meshError(w, err)
			return
		}
		writeJSON(w, map[string]any{"valid": reason == "", "reason": reason, "detail": detail})
	})
	m.HandleFunc("GET /api/mesh/relay", func(w http.ResponseWriter, r *http.Request) {
		if c := s.meshController(w); c != nil {
			writeJSON(w, c.RelayUsage())
		}
	})
	m.HandleFunc("PUT /api/mesh/relay", func(w http.ResponseWriter, r *http.Request) {
		var budget mesh.RelayBudget
		if meshBody(w, r, &budget) {
			s.meshDo(w, func(c *mesh.Controller) error { return c.SetRelayBudget(budget) })
		}
	})
	m.HandleFunc("GET /api/mesh/direct", func(w http.ResponseWriter, r *http.Request) {
		if c := s.meshController(w); c != nil {
			writeJSON(w, c.Direct())
		}
	})
	m.HandleFunc("PUT /api/mesh/direct", func(w http.ResponseWriter, r *http.Request) {
		var settings mesh.DirectSettings
		if meshBody(w, r, &settings) {
			s.meshDo(w, func(c *mesh.Controller) error { return c.SetDirect(settings) })
		}
	})
}
