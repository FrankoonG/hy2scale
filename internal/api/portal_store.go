package api

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/FrankoonG/hy2scale/internal/app"
)

const portalGiB = int64(1 << 30)

func (s *Server) portalRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/portal/packages", s.getPortalPackages)
	m.HandleFunc("POST /api/portal/packages", s.createPortalPackage)
	m.HandleFunc("PUT /api/portal/packages/{id}", s.updatePortalPackage)
	m.HandleFunc("DELETE /api/portal/packages/{id}", s.deletePortalPackage)
	m.HandleFunc("GET /api/portal/orders", s.getPortalOrders)
	m.HandleFunc("PUT /api/portal/orders/{id}", s.reviewPortalOrder)
}

func newPortalID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

func validatePortalPackage(p *app.PortalPackage) error {
	p.Name = strings.TrimSpace(p.Name)
	p.Description = strings.TrimSpace(p.Description)
	p.Currency = strings.ToUpper(strings.TrimSpace(p.Currency))
	if p.Name == "" || len(p.Name) > 100 {
		return fmt.Errorf("package name must be 1 to 100 characters")
	}
	if len(p.Description) > 500 {
		return fmt.Errorf("package description must be at most 500 characters")
	}
	if p.TrafficBytes <= 0 || p.TrafficBytes%portalGiB != 0 || p.TrafficBytes > 10000*portalGiB {
		return fmt.Errorf("package traffic must be a whole number of GB from 1 to 10000")
	}
	if p.DurationDays < 1 || p.DurationDays > 3650 {
		return fmt.Errorf("package duration must be from 1 to 3650 days")
	}
	if p.PriceMinor < 0 || p.PriceMinor > int64(^uint64(0)>>1)/2 {
		return fmt.Errorf("package price is out of range")
	}
	if len(p.Currency) != 3 || !allASCIILetters(p.Currency) {
		return fmt.Errorf("currency must be a three-letter code")
	}
	return nil
}

func allASCIILetters(s string) bool {
	for _, r := range s {
		if !unicode.IsUpper(r) || r > unicode.MaxASCII {
			return false
		}
	}
	return true
}

func (s *Server) getPortalPackages(w http.ResponseWriter, _ *http.Request) {
	packages := s.app.Store().Get().PortalPackages
	if packages == nil {
		packages = []app.PortalPackage{}
	}
	writeJSON(w, packages)
}

func (s *Server) createPortalPackage(w http.ResponseWriter, r *http.Request) {
	var p app.PortalPackage
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&p); err != nil {
		http.Error(w, "invalid package", http.StatusBadRequest)
		return
	}
	if err := validatePortalPackage(&p); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	id, err := newPortalID()
	if err != nil {
		http.Error(w, "could not create package ID", http.StatusInternalServerError)
		return
	}
	p.ID = id
	err = s.app.Store().Update(func(c *app.Config) {
		c.PortalPackages = append(c.PortalPackages, p)
	})
	if err != nil {
		http.Error(w, "could not save package", http.StatusInternalServerError)
		return
	}
	writeJSON(w, p)
}

func (s *Server) updatePortalPackage(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var p app.PortalPackage
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&p); err != nil {
		http.Error(w, "invalid package", http.StatusBadRequest)
		return
	}
	if err := validatePortalPackage(&p); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	p.ID = id
	found := false
	err := s.app.Store().Update(func(c *app.Config) {
		for i := range c.PortalPackages {
			if c.PortalPackages[i].ID == id {
				c.PortalPackages[i] = p
				found = true
				return
			}
		}
	})
	if err != nil {
		http.Error(w, "could not save package", http.StatusInternalServerError)
		return
	}
	if !found {
		http.NotFound(w, r)
		return
	}
	writeJSON(w, p)
}

func (s *Server) deletePortalPackage(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	found := false
	err := s.app.Store().Update(func(c *app.Config) {
		for i := range c.PortalPackages {
			if c.PortalPackages[i].ID == id {
				c.PortalPackages = append(c.PortalPackages[:i], c.PortalPackages[i+1:]...)
				found = true
				return
			}
		}
	})
	if err != nil {
		http.Error(w, "could not delete package", http.StatusInternalServerError)
		return
	}
	if !found {
		http.NotFound(w, r)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) getPortalOrders(w http.ResponseWriter, _ *http.Request) {
	orders := s.app.Store().Get().PortalOrders
	if orders == nil {
		orders = []app.PortalOrder{}
	}
	writeJSON(w, orders)
}

func (s *Server) reviewPortalOrder(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&body); err != nil {
		http.Error(w, "invalid order review", http.StatusBadRequest)
		return
	}
	if body.Status != "approved" && body.Status != "rejected" {
		http.Error(w, "status must be approved or rejected", http.StatusBadRequest)
		return
	}
	if err := s.app.ReviewPortalOrder(r.PathValue("id"), body.Status); err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	writeJSON(w, map[string]string{"status": body.Status})
}

type portalUserOrder struct {
	ID          string `json:"id"`
	PackageName string `json:"package_name"`
	TrafficBytes int64 `json:"traffic_bytes"`
	DurationDays int   `json:"duration_days"`
	PriceMinor  int64  `json:"price_minor"`
	Currency    string `json:"currency"`
	Status      string `json:"status"`
	CreatedAt   string `json:"created_at"`
}

func (s *Server) portalPackages(w http.ResponseWriter, _ *http.Request) {
	packages := s.app.Store().Get().PortalPackages
	active := make([]app.PortalPackage, 0, len(packages))
	for _, p := range packages {
		if p.Active {
			active = append(active, p)
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, active)
}

func (s *Server) portalUserOrders(w http.ResponseWriter, _ *http.Request, u app.UserConfig) {
	all := s.app.Store().Get().PortalOrders
	orders := make([]portalUserOrder, 0)
	for _, order := range all {
		if order.UserID == u.ID {
			orders = append(orders, portalUserOrder{
				ID: order.ID, PackageName: order.PackageName, TrafficBytes: order.TrafficBytes,
				DurationDays: order.DurationDays, PriceMinor: order.PriceMinor,
				Currency: order.Currency, Status: order.Status, CreatedAt: order.CreatedAt,
			})
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, map[string]any{"orders": orders})
}

func (s *Server) createPortalOrder(w http.ResponseWriter, r *http.Request, u app.UserConfig) {
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	var body struct {
		PackageID string `json:"package_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || strings.TrimSpace(body.PackageID) == "" {
		http.Error(w, "package_id is required", http.StatusBadRequest)
		return
	}
	id, err := newPortalID()
	if err != nil {
		http.Error(w, "could not create order ID", http.StatusInternalServerError)
		return
	}
	var order app.PortalOrder
	var orderErr error
	err = s.app.Store().Update(func(c *app.Config) {
		var selected *app.PortalPackage
		for i := range c.PortalPackages {
			if c.PortalPackages[i].ID == body.PackageID && c.PortalPackages[i].Active {
				p := c.PortalPackages[i]
				selected = &p
				break
			}
		}
		if selected == nil {
			orderErr = fmt.Errorf("package not found")
			return
		}
		if len(c.PortalOrders) >= 10000 {
			orderErr = fmt.Errorf("order capacity reached")
			return
		}
		pending := 0
		for _, existing := range c.PortalOrders {
			if existing.UserID == u.ID && existing.Status == "pending" {
				pending++
			}
		}
		if pending >= 5 {
			orderErr = fmt.Errorf("you already have 5 pending orders")
			return
		}
		order = app.PortalOrder{
			ID: id, UserID: u.ID, Username: u.Username, PackageID: selected.ID,
			PackageName: selected.Name, TrafficBytes: selected.TrafficBytes,
			DurationDays: selected.DurationDays, PriceMinor: selected.PriceMinor,
			Currency: selected.Currency, Status: "pending", CreatedAt: time.Now().UTC().Format(time.RFC3339),
		}
		c.PortalOrders = append(c.PortalOrders, order)
	})
	if err != nil {
		http.Error(w, "could not save order", http.StatusInternalServerError)
		return
	}
	if orderErr != nil {
		status := http.StatusConflict
		if orderErr.Error() == "package not found" {
			status = http.StatusNotFound
		}
		http.Error(w, orderErr.Error(), status)
		return
	}
	w.WriteHeader(http.StatusCreated)
	writeJSON(w, order)
}
