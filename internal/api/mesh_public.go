package api

import (
	"errors"
	"log"
	"net/http"

	"github.com/FrankoonG/hy2scale/core/mesh"
)

// Public rendezvous (internal/app/mesh_public.go): the public services this
// node may use to meet members it shares no hy2scale node with.

func (s *Server) meshPublicRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/mesh/public", s.meshPublic(s.meshPublicGet))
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

type meshPublicNetwork struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Public bool   `json:"public"`
}

func (s *Server) meshPublicGet(w http.ResponseWriter, r *http.Request, c *mesh.PublicCatalog) {
	out := struct {
		mesh.PublicCatalogView
		Networks []meshPublicNetwork `json:"networks"`
	}{PublicCatalogView: c.Snapshot(), Networks: []meshPublicNetwork{}}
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
