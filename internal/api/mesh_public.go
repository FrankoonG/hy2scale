package api

import (
	"context"
	"errors"
	"log"
	"net/http"
	"time"

	"github.com/FrankoonG/hy2scale/core/mesh"
	"github.com/FrankoonG/hy2scale/core/publist"
)

// Public services (internal/app/mesh_public.go, internal/app/publist.go).
// The web UI shows the switches (the node, each kind of service, each
// network) and which list is in use; the API also exposes the services and
// custom endpoints, for later use.

func (s *Server) meshPublicRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/mesh/public", s.meshPublic(s.meshPublicGet))
	m.HandleFunc("POST /api/mesh/public/refresh", func(w http.ResponseWriter, r *http.Request) {
		u := s.app.PublicList()
		if u == nil {
			http.Error(w, "public-services list unavailable", http.StatusServiceUnavailable)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		if err := u.CheckAll(ctx); err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	m.HandleFunc("PATCH /api/mesh/public", s.meshPublic(func(w http.ResponseWriter, r *http.Request, c *mesh.PublicCatalog) {
		var req struct {
			NeverPublic *bool `json:"never_public"`
		}
		if meshBody(w, r, &req) {
			if req.NeverPublic == nil {
				http.Error(w, errMeshRequest.Error(), http.StatusBadRequest)
				return
			}
			meshPublicDone(w, c.SetNeverPublic(*req.NeverPublic))
		}
	}))
	m.HandleFunc("PATCH /api/mesh/public/kinds/{kind}", s.meshPublic(func(w http.ResponseWriter, r *http.Request, c *mesh.PublicCatalog) {
		var req struct {
			Enabled *bool `json:"enabled"`
		}
		if meshBody(w, r, &req) {
			if req.Enabled == nil {
				http.Error(w, errMeshRequest.Error(), http.StatusBadRequest)
				return
			}
			meshPublicDone(w, c.SetKindEnabled(mesh.PublicKind(r.PathValue("kind")), *req.Enabled))
		}
	}))
	m.HandleFunc("POST /api/mesh/public/endpoints", s.meshPublic(func(w http.ResponseWriter, r *http.Request, c *mesh.PublicCatalog) {
		var req struct {
			Kind    mesh.PublicKind `json:"kind"`
			Address string          `json:"address"`
		}
		if meshBody(w, r, &req) {
			e, err := c.AddEndpoint(req.Kind, req.Address)
			if err != nil {
				meshPublicError(w, err)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			writeJSON(w, e)
		}
	}))
	m.HandleFunc("PATCH /api/mesh/public/endpoints/{id}", s.meshPublic(func(w http.ResponseWriter, r *http.Request, c *mesh.PublicCatalog) {
		var req struct {
			Enabled *bool `json:"enabled"`
		}
		if meshBody(w, r, &req) {
			if req.Enabled == nil {
				http.Error(w, errMeshRequest.Error(), http.StatusBadRequest)
				return
			}
			meshPublicDone(w, c.SetEndpointEnabled(r.PathValue("id"), *req.Enabled))
		}
	}))
	m.HandleFunc("DELETE /api/mesh/public/endpoints/{id}", s.meshPublic(func(w http.ResponseWriter, r *http.Request, c *mesh.PublicCatalog) {
		meshPublicDone(w, c.RemoveEndpoint(r.PathValue("id")))
	}))
}

func (s *Server) meshPublic(h func(http.ResponseWriter, *http.Request, *mesh.PublicCatalog)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		n := s.app.Mesh()
		if n == nil {
			http.Error(w, "member networks unavailable", http.StatusServiceUnavailable)
			return
		}
		c, err := n.Public()
		if err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		h(w, r, c)
	}
}

// meshPublicGitHub: the GitHub addresses in use (repository files, release
// downloads) and the list they brought.
type meshPublicGitHub struct {
	Raw     []meshPublicAddress `json:"raw"`
	Release []meshPublicAddress `json:"release"`
	// Source of the list in use: local, signed or builtin; LocalError when
	// the local file cannot be used.
	Source     string `json:"source"`
	LocalError string `json:"local_error"`
	// Sequence and Expires of the newest accepted signed list (0: none).
	Sequence  uint64     `json:"sequence"`
	Expires   *time.Time `json:"expires"`
	LastCheck *time.Time `json:"last_check"`
	Error     string     `json:"error"`
}

type meshPublicAddress struct {
	Address string          `json:"address"`
	Origin  bool            `json:"origin"`
	Health  *publist.Health `json:"health"`
}

func (s *Server) meshPublicGitHub() meshPublicGitHub {
	out := meshPublicGitHub{Raw: []meshPublicAddress{}, Release: []meshPublicAddress{}, Source: publist.SourceBuiltin}
	u := s.app.PublicList()
	if u == nil {
		return out
	}
	st := u.Status()
	for _, a := range st.Raw {
		out.Raw = append(out.Raw, meshPublicAddress{Address: a, Origin: publist.IsOrigin(a), Health: st.Health[publist.HealthKey("raw", a)]})
	}
	for _, a := range st.Release {
		out.Release = append(out.Release, meshPublicAddress{Address: a, Origin: publist.IsOrigin(a), Health: st.Health[publist.HealthKey("release", a)]})
	}
	out.Source, out.LocalError = st.Source, st.LocalError
	if st.Signed != nil {
		e := st.Signed.Expires
		out.Sequence, out.Expires = st.Signed.Sequence, &e
	}
	out.LastCheck, out.Error = st.LastCheck, st.Error
	return out
}

type meshPublicNetwork struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Public bool   `json:"public"`
}

func (s *Server) meshPublicGet(w http.ResponseWriter, r *http.Request, c *mesh.PublicCatalog) {
	if u := s.app.PublicList(); u != nil {
		u.ReloadLocal() // a local file edited by hand shows (and applies) at once
	}
	out := struct {
		mesh.PublicCatalogView
		Networks []meshPublicNetwork `json:"networks"`
		GitHub   meshPublicGitHub    `json:"github"`
		// IPServers: the list's public-IP lookups, STUN then HTTPS (used when
		// the node names none).
		IPServers []string `json:"ip_servers"`
	}{PublicCatalogView: c.Snapshot(), Networks: []meshPublicNetwork{}, GitHub: s.meshPublicGitHub(), IPServers: []string{}}
	if u := s.app.PublicList(); u != nil {
		out.IPServers = append(out.IPServers, u.List().IPLookups()...)
	}
	if out.Endpoints == nil {
		out.Endpoints = []mesh.PublicEndpoint{}
	}
	if ctrl := s.app.Mesh().Controller(); ctrl != nil {
		if views, err := ctrl.List(); err == nil {
			for _, v := range views {
				if v.State == "removed" || v.State == "left" {
					continue
				}
				out.Networks = append(out.Networks, meshPublicNetwork{ID: v.ID, Name: v.Name, Public: v.Public})
			}
		}
	}
	writeJSON(w, out)
}

func meshPublicDone(w http.ResponseWriter, err error) {
	if err != nil {
		meshPublicError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func meshPublicError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, mesh.ErrPublicInvalid):
		http.Error(w, err.Error(), http.StatusBadRequest)
	case errors.Is(err, mesh.ErrPublicMissing):
		http.Error(w, err.Error(), http.StatusNotFound)
	case errors.Is(err, mesh.ErrPublicLocked):
		http.Error(w, err.Error(), http.StatusForbidden)
	case errors.Is(err, mesh.ErrPublicDuplicate), errors.Is(err, mesh.ErrPublicLimit):
		http.Error(w, err.Error(), http.StatusConflict)
	default:
		log.Printf("[mesh] public: %v", err)
		http.Error(w, "cannot save public rendezvous settings", http.StatusInternalServerError)
	}
}
