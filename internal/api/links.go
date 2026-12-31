// Links: the share links of one user and the host links of this node
// carry (the public host setting, else the detected address).

package api

import (
	"net/http"
	"strings"

	"github.com/FrankoonG/hy2scale/internal/app"
)

func (s *Server) linkRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/users/{id}/links", s.userLinks)
	m.HandleFunc("GET /api/share-host", s.getShareHost)
	// not a GET: once a link was made this node may wait for its user on
	// public relays
	m.HandleFunc("POST /api/users/{id}/access-link", s.userAccessLink)
	m.HandleFunc("GET /api/users/{id}/access-link", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]bool{"left_out": s.app.UserPunchLeftOut(r.PathValue("id"))})
	})
}

func lanStrings() []string {
	out := []string{}
	for _, ip := range app.LANAddrs() {
		out = append(out, ip.String())
	}
	return out
}

func (s *Server) userLinks(w http.ResponseWriter, r *http.Request) {
	u, ok := s.userByID(r.PathValue("id"))
	if !ok {
		http.Error(w, "user not found", 404)
		return
	}
	out := []app.ProxyLink{}
	// fallback: the host the page was opened through (validated)
	fb := strings.TrimSpace(r.URL.Query().Get("fallback"))
	if !validPublicHost(fb) {
		fb = ""
	}
	out = append(out, s.app.UserLinks(&u, app.LinkOptions{LAN: true, Fallback: fb})...)
	writeJSON(w, out)
}

// userAccessLink makes the link a node-access user's client imports.
func (s *Server) userAccessLink(w http.ResponseWriter, r *http.Request) {
	u, ok := s.userByID(r.PathValue("id"))
	if !ok {
		http.Error(w, "user not found", 404)
		return
	}
	fb := strings.TrimSpace(r.URL.Query().Get("fallback"))
	if !validPublicHost(fb) {
		fb = ""
	}
	link, err := s.app.UserAccessLink(&u, fb)
	if err != nil {
		http.Error(w, err.Error(), 409)
		return
	}
	writeJSON(w, map[string]string{"url": link})
}

func (s *Server) getShareHost(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]any{
		"host":      s.app.PublicHost(),
		"detected":  s.app.DetectedPublicHost(),
		"lan_addrs": lanStrings(),
	})
}

