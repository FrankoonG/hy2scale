// Dedicated, isolated User Self-Service Portal on its own configurable
// listen address, domain, base path, and TLS certificate.
//
// Security boundaries:
//   - Completely separate http.Server and http.ServeMux from the admin UI.
//   - Completely separate in-memory session store (admin tokens never work
//     here, and portal tokens never work on admin routes).
//   - Optional strict Host header enforcement when portal_domain is set.
//   - Constant-time password verification against existing user credentials
//     (supports both "group" and "policy" user rows).
//   - Origin / custom-header check on cookie-authenticated POST routes and
//     per-IP rate limiting on POST /api/login.

package api

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html"
	"io/fs"
	"log"
	"mime"
	"net"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/FrankoonG/hy2scale/internal/app"
	"github.com/FrankoonG/hy2scale/internal/web"
)

const (
	defaultPortalListen = "0.0.0.0:8443"
	portalCookieName    = "hy2scale_portal_session"
	portalLoginWindow   = 5 * time.Minute
	portalLoginMaxTries = 15
	portalMaxSessions   = 10000
)

type portalSession struct {
	userID   string
	username string
	credential string
	expires  time.Time
}

type portalCredentialContextKey struct{}

type portalLoginBucket struct {
	count int
	reset time.Time
}

type portalManager struct {
	mu       sync.Mutex
	ctx      context.Context
	srv      *http.Server
	ln       net.Listener
	addr     string
	basePath string

	sessMu   sync.RWMutex
	sessions map[string]portalSession

	rlMu sync.Mutex
	rl   map[string]portalLoginBucket
}

func newPortalManager(ctx context.Context) *portalManager {
	return &portalManager{
		ctx:      ctx,
		sessions: make(map[string]portalSession),
		rl:       make(map[string]portalLoginBucket),
	}
}

func normalizePortalBasePath(raw string) (string, error) {
	bp := strings.TrimSpace(raw)
	if bp == "" || bp == "/" {
		return "", nil
	}
	if !strings.HasPrefix(bp, "/") {
		bp = "/" + bp
	}
	bp = strings.TrimRight(bp, "/")
	if strings.Contains(bp, "..") || strings.ContainsAny(bp, " \t\r\n\\?#\"'<>") {
		return "", errors.New("portal_base_path contains invalid characters")
	}
	for _, r := range bp {
		if r < 0x21 || r == 0x7f {
			return "", errors.New("portal_base_path contains control characters")
		}
	}
	return bp, nil
}

func splitHostOnly(hostport string) string {
	h := strings.TrimSpace(hostport)
	if h == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		return strings.Trim(host, "[]")
	}
	return strings.Trim(h, "[]")
}

func (pm *portalManager) sessionTTL(cfg app.Config) time.Duration {
	h := cfg.SessionTimeoutH
	if h <= 0 {
		h = 12
	}
	return time.Duration(h) * time.Hour
}

func (pm *portalManager) createSession(userID, username, credential string, ttl time.Duration) (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	tok := hex.EncodeToString(raw[:])
	now := time.Now()

	pm.sessMu.Lock()
	defer pm.sessMu.Unlock()
	if len(pm.sessions) >= portalMaxSessions {
		for k, v := range pm.sessions {
			if now.After(v.expires) {
				delete(pm.sessions, k)
			}
		}
	}
	pm.sessions[tok] = portalSession{
		userID:   userID,
		username: username,
		credential: credential,
		expires:  now.Add(ttl),
	}
	return tok, nil
}

func (pm *portalManager) lookupSession(tok string) (portalSession, bool) {
	if tok == "" {
		return portalSession{}, false
	}
	pm.sessMu.RLock()
	sess, ok := pm.sessions[tok]
	pm.sessMu.RUnlock()
	if !ok {
		return portalSession{}, false
	}
	if time.Now().After(sess.expires) {
		pm.sessMu.Lock()
		delete(pm.sessions, tok)
		pm.sessMu.Unlock()
		return portalSession{}, false
	}
	return sess, true
}

func (pm *portalManager) deleteSession(tok string) {
	if tok == "" {
		return
	}
	pm.sessMu.Lock()
	delete(pm.sessions, tok)
	pm.sessMu.Unlock()
}

func (pm *portalManager) allowLogin(ip string) bool {
	now := time.Now()
	pm.rlMu.Lock()
	defer pm.rlMu.Unlock()
	if len(pm.rl) > 4096 {
		for k, v := range pm.rl {
			if now.After(v.reset) {
				delete(pm.rl, k)
			}
		}
	}
	b, ok := pm.rl[ip]
	if !ok || now.After(b.reset) {
		pm.rl[ip] = portalLoginBucket{count: 1, reset: now.Add(portalLoginWindow)}
		return true
	}
	if b.count >= portalLoginMaxTries {
		return false
	}
	b.count++
	pm.rl[ip] = b
	return true
}

func (pm *portalManager) resetLoginLimit(ip string) {
	pm.rlMu.Lock()
	delete(pm.rl, ip)
	pm.rlMu.Unlock()
}

func (s *Server) startPortalManager(ctx context.Context) {
	s.portal = newPortalManager(ctx)
	go func() {
		<-ctx.Done()
		s.stopPortalServer()
	}()
	s.reloadPortal()
}

func (s *Server) stopPortalServer() {
	if s.portal == nil {
		return
	}
	s.portal.mu.Lock()
	srv := s.portal.srv
	ln := s.portal.ln
	s.portal.srv = nil
	s.portal.ln = nil
	s.portal.addr = ""
	s.portal.basePath = ""
	s.portal.mu.Unlock()
	if srv != nil {
		_ = srv.Close()
	}
	if ln != nil {
		_ = ln.Close()
	}
}

func (s *Server) reloadPortal() {
	if s.portal == nil {
		return
	}
	cfg := s.app.Store().Get()
	if !cfg.PortalEnabled {
		s.stopPortalServer()
		return
	}
	addr := strings.TrimSpace(cfg.PortalListen)
	if addr == "" {
		addr = defaultPortalListen
	}
	bp, err := normalizePortalBasePath(cfg.PortalBasePath)
	if err != nil {
		log.Printf("[portal] invalid base path %q: %v", cfg.PortalBasePath, err)
		return
	}

	s.portal.mu.Lock()
	same := s.portal.srv != nil && s.portal.addr == addr && s.portal.basePath == bp
	oldSrv := s.portal.srv
	oldLn := s.portal.ln
	s.portal.srv = nil
	s.portal.ln = nil
	s.portal.addr = ""
	s.portal.basePath = ""
	s.portal.mu.Unlock()

	if same {
		s.portal.mu.Lock()
		s.portal.srv = oldSrv
		s.portal.ln = oldLn
		s.portal.addr = addr
		s.portal.basePath = bp
		s.portal.mu.Unlock()
		return
	}
	if oldSrv != nil {
		_ = oldSrv.Close()
	}
	if oldLn != nil {
		_ = oldLn.Close()
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Printf("[portal] listen %s failed: %v", addr, err)
		return
	}
	portalTLS := &webTLS{
		store: s.app.TLS(),
		conf:  s.app.Store().Get,
		certID: func() string {
			return s.app.Store().Get().PortalCertID
		},
	}
	handler := s.portalRootHandler(bp, portalTLS)
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	s.portal.mu.Lock()
	s.portal.srv = srv
	s.portal.ln = ln
	s.portal.addr = addr
	s.portal.basePath = bp
	s.portal.mu.Unlock()

	if bp != "" {
		log.Printf("[portal] user portal on %s%s", addr, bp)
	} else {
		log.Printf("[portal] user portal on %s", addr)
	}

	go func() {
		if err := srv.Serve(newSniffListener(ln, portalTLS)); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			log.Printf("[portal] serve %s stopped: %v", addr, err)
		}
	}()
}

func (s *Server) portalRootHandler(basePath string, tlsCfg *webTLS) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/login", s.portalLogin)
	mux.HandleFunc("POST /api/logout", s.portalLogout)
	mux.HandleFunc("GET /api/me", s.portalAuth(s.portalMe))
	mux.HandleFunc("GET /api/devices", s.portalAuth(s.portalDevices))
	mux.HandleFunc("GET /api/services", s.portalAuth(s.portalUserGuides))
	mux.HandleFunc("GET /api/announcements", s.portalAuth(s.portalUserAnnouncements))
	mux.HandleFunc("GET /api/portal-config", s.portalPublicConfig)
	mux.HandleFunc("GET /api/openvpn-profile", s.portalAuth(s.portalOpenVPNProfile))
	mux.HandleFunc("GET /portal-manifest.json", s.portalManifest)
	mux.HandleFunc("GET /portal-brand-icon", s.portalBrandIcon)
	mux.HandleFunc("GET /api/packages", s.portalPackages)
	mux.HandleFunc("GET /api/orders", s.portalAuth(s.portalUserOrders))
	mux.HandleFunc("POST /api/orders", s.portalAuth(s.createPortalOrder))
	mux.HandleFunc("GET /sub/{id}/{token}", s.serveSub)

	staticFS, staticErr := fs.Sub(web.Static, "static")
	var rawIndex []byte
	var indexErr error
	if staticErr != nil {
		log.Printf("[portal] embedded static assets unavailable: %v", staticErr)
		indexErr = staticErr
	} else {
		rawIndex, indexErr = fs.ReadFile(staticFS, "index.html")
	}
	if indexErr != nil {
		log.Printf("[portal] embedded app index missing: %v", indexErr)
	}
	baseJSON, _ := json.Marshal(basePath)
	injected := `<script>window.__BASE__=` + string(baseJSON) + `;window.__PORTAL_MODE__=true;</script>`
	brandTitle := strings.TrimSpace(s.app.Store().Get().PortalBrandTitle)
	if brandTitle == "" {
		brandTitle = "Customer Portal"
	}
	indexHTML := strings.Replace(string(rawIndex), "<title>HY2 SCALE</title>", "<title>"+html.EscapeString(brandTitle)+"</title>", 1)
	indexBytes := []byte(strings.Replace(indexHTML, "<head>", "<head>"+injected, 1))

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" || r.URL.Path == "/index.html" || r.URL.Path == "/login" {
			if indexErr != nil {
				http.Error(w, "portal application is unavailable", http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			_, _ = w.Write(indexBytes)
			return
		}
		name := strings.TrimPrefix(r.URL.Path, "/")
		if !fs.ValidPath(name) {
			http.NotFound(w, r)
			return
		}
		if staticErr != nil {
			http.Error(w, "portal application is unavailable", http.StatusServiceUnavailable)
			return
		}
		data, err := fs.ReadFile(staticFS, name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		if contentType := mime.TypeByExtension(path.Ext(name)); contentType != "" {
			w.Header().Set("Content-Type", contentType)
		}
		w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
		_, _ = w.Write(data)
	})

	root := http.NewServeMux()
	if basePath != "" {
		root.Handle(basePath+"/", http.StripPrefix(basePath, mux))
		root.HandleFunc(basePath, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, basePath+"/", http.StatusMovedPermanently)
		})
	} else {
		root.Handle("/", mux)
	}

	guarded := s.portalSecurityHeaders(s.portalHostGuard(root))
	subPrefix := basePath + "/sub/"
	redirected := tlsCfg.redirect(guarded)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Allow plain HTTP subscription fetches only when explicitly enabled.
		if r.TLS == nil && strings.HasPrefix(r.URL.Path, subPrefix) {
			if sc := s.app.Store().Get().Subscription; sc != nil && sc.HTTP {
				guarded.ServeHTTP(w, r)
				return
			}
		}
		redirected.ServeHTTP(w, r)
	})
}

func (s *Server) portalManifest(w http.ResponseWriter, _ *http.Request) {
	title := strings.TrimSpace(s.app.Store().Get().PortalBrandTitle)
	if title == "" {
		title = "Customer Portal"
	}
	shortName := title
	if runes := []rune(shortName); len(runes) > 12 {
		shortName = string(runes[:12])
	}
	iconType, iconSize := "image/svg+xml", "any"
	if s.app.Store().Get().PortalBrandLogo != "" {
		iconType, iconSize = "image/png", "512x512"
	}
	w.Header().Set("Content-Type", "application/manifest+json")
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, map[string]any{
		"name": title, "short_name": shortName,
		"description": "Manage your service, usage, and orders.",
		"start_url": "./", "scope": "./", "display": "standalone",
		"background_color": "#101827", "theme_color": "#101827",
		"icons": []map[string]string{{
			"src": "./portal-brand-icon", "sizes": iconSize,
			"type": iconType, "purpose": "any maskable",
		}},
	})
}

func (s *Server) portalBrandIcon(w http.ResponseWriter, r *http.Request) {
	logo := s.app.Store().Get().PortalBrandLogo
	if logo != "" {
		const prefix = "data:image/png;base64,"
		encoded := strings.TrimPrefix(logo, prefix)
		if encoded == logo {
			http.Error(w, "invalid configured portal logo", http.StatusInternalServerError)
			return
		}
		data, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			http.Error(w, "invalid configured portal logo", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(data)
		return
	}
	staticFS, err := fs.Sub(web.Static, "static")
	if err != nil {
		http.Error(w, "portal icon is unavailable", http.StatusServiceUnavailable)
		return
	}
	data, err := fs.ReadFile(staticFS, "portal-icon.svg")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "image/svg+xml")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(data)
}

func (s *Server) portalSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) portalHostGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		domain := strings.TrimSpace(s.app.Store().Get().PortalDomain)
		if domain != "" {
			reqHost := splitHostOnly(r.Host)
			if !strings.EqualFold(reqHost, domain) {
				http.Error(w, "forbidden host", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func portalIsHTTPS(r *http.Request) bool {
	return r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

func portalTokenFromRequest(r *http.Request) (token string, viaCookie bool) {
	if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
		return strings.TrimSpace(strings.TrimPrefix(auth, "Bearer ")), false
	}
	if c, err := r.Cookie(portalCookieName); err == nil && c.Value != "" {
		return c.Value, true
	}
	return "", false
}

func portalSameOrigin(r *http.Request) bool {
	if r.Header.Get("X-Requested-With") == "hy2scale-portal" {
		return true
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		return false
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	expectedHost := r.Host
	if xf := strings.TrimSpace(r.Header.Get("X-Forwarded-Host")); xf != "" {
		expectedHost = strings.TrimSpace(strings.Split(xf, ",")[0])
	}
	return strings.EqualFold(u.Host, expectedHost)
}

func (s *Server) portalAuth(next func(http.ResponseWriter, *http.Request, app.UserConfig)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok, viaCookie := portalTokenFromRequest(r)
		if viaCookie && r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			if !portalSameOrigin(r) {
				http.Error(w, "cross-origin request blocked", http.StatusForbidden)
				return
			}
		}
		sess, ok := s.portal.lookupSession(tok)
		if !ok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		u, exists := s.userByID(sess.userID)
		if !exists || u.Kind() == app.KindAccess {
			s.portal.deleteSession(tok)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		ctx := context.WithValue(r.Context(), portalCredentialContextKey{}, sess.credential)
		r = r.WithContext(ctx)
		next(w, r, u)
	}
}

func portalCredential(r *http.Request) string {
	credential, _ := r.Context().Value(portalCredentialContextKey{}).(string)
	return credential
}

func (s *Server) portalOpenVPNProfile(w http.ResponseWriter, r *http.Request, u app.UserConfig) {
	cfg := s.app.Store().Get().OpenVPN
	if !u.Serves("openvpn") || cfg == nil || !cfg.Enabled {
		http.NotFound(w, r)
		return
	}
	host := s.app.PublicHost()
	if host == "" {
		host = splitHostOnly(r.Host)
	}
	profile, err := s.app.OpenVPNProfile(host)
	if err != nil {
		log.Printf("[portal] could not generate OpenVPN profile: %v", err)
		http.Error(w, "could not generate OpenVPN profile", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/x-openvpn-profile")
	w.Header().Set("Content-Disposition", `attachment; filename="service.ovpn"`)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(profile))
}

func portalClientIP(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

func (s *Server) portalLogin(w http.ResponseWriter, r *http.Request) {
	ip := portalClientIP(r)
	if !s.portal.allowLogin(ip) {
		http.Error(w, "too many attempts, try again later", http.StatusTooManyRequests)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	username := strings.TrimSpace(body.Username)
	password := body.Password
	if username == "" || password == "" {
		http.Error(w, "username and password required", http.StatusBadRequest)
		return
	}

	cfg := s.app.Store().Get()
	var matched *app.UserConfig
	matchedCredential := ""
	pwBytes := []byte(password)
	for i := range cfg.Users {
		u := &cfg.Users[i]
		if u.Kind() == app.KindAccess {
			continue
		}
		if u.Username != username {
			continue
		}
		for _, cred := range u.Creds() {
			if subtle.ConstantTimeCompare([]byte(cred.Password), pwBytes) == 1 {
				matched = u
				matchedCredential = cred.Password
				break
			}
		}
	}
	if matched == nil {
		http.Error(w, "invalid username or password", http.StatusUnauthorized)
		return
	}

	s.portal.resetLoginLimit(ip)
	ttl := s.portal.sessionTTL(cfg)
	tok, err := s.portal.createSession(matched.ID, matched.Username, matchedCredential, ttl)
	if err != nil {
		http.Error(w, "could not create session", http.StatusInternalServerError)
		return
	}

	bp, _ := normalizePortalBasePath(cfg.PortalBasePath)
	cookiePath := bp
	if cookiePath == "" {
		cookiePath = "/"
	}
	http.SetCookie(w, &http.Cookie{
		Name:     portalCookieName,
		Value:    tok,
		Path:     cookiePath,
		HttpOnly: true,
		Secure:   portalIsHTTPS(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(ttl / time.Second),
	})

	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, map[string]any{
		"ok":       true,
		"username": matched.Username,
	})
}

func (s *Server) portalLogout(w http.ResponseWriter, r *http.Request) {
	tok, viaCookie := portalTokenFromRequest(r)
	if viaCookie && !portalSameOrigin(r) {
		http.Error(w, "cross-origin request blocked", http.StatusForbidden)
		return
	}
	s.portal.deleteSession(tok)

	bp, _ := normalizePortalBasePath(s.app.Store().Get().PortalBasePath)
	cookiePath := bp
	if cookiePath == "" {
		cookiePath = "/"
	}
	http.SetCookie(w, &http.Cookie{
		Name:     portalCookieName,
		Value:    "",
		Path:     cookiePath,
		HttpOnly: true,
		Secure:   portalIsHTTPS(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
	writeJSON(w, map[string]bool{"ok": true})
}

func portalUserExpired(u *app.UserConfig) bool {
	if u.ExpiryDate == "" {
		return false
	}
	t, err := time.Parse("2006-01-02", u.ExpiryDate)
	return err == nil && time.Now().After(t)
}

func portalUserStatus(u *app.UserConfig) string {
	switch {
	case !u.Enabled:
		return "disabled"
	case portalUserExpired(u):
		return "expired"
	case u.OverLimit():
		return "over_limit"
	default:
		return "active"
	}
}

type portalDeviceView struct {
	Key       string   `json:"key"`
	SourceIP  string   `json:"source_ip"`
	TunnelIPs []string `json:"tunnel_ips,omitempty"`
	Protocols []string `json:"protocols"`
	ConnectAt int64    `json:"connect_at"`
}

func portalDeviceModel(userAgent string) string {
	ua := strings.ToLower(userAgent)
	device := "Unknown device"
	switch {
	case strings.Contains(ua, "iphone"):
		device = "iPhone"
	case strings.Contains(ua, "ipad"):
		device = "iPad"
	case strings.Contains(ua, "android"):
		device = "Android device"
	case strings.Contains(ua, "windows"):
		device = "Windows device"
	case strings.Contains(ua, "macintosh") || strings.Contains(ua, "mac os"):
		device = "Mac"
	case strings.Contains(ua, "linux"):
		device = "Linux device"
	}
	browser := ""
	switch {
	case strings.Contains(ua, "edg/"):
		browser = "Edge"
	case strings.Contains(ua, "firefox/"):
		browser = "Firefox"
	case strings.Contains(ua, "chrome/") && !strings.Contains(ua, "edg/"):
		browser = "Chrome"
	case strings.Contains(ua, "safari/") && !strings.Contains(ua, "chrome/"):
		browser = "Safari"
	}
	if browser != "" {
		return device + " · " + browser
	}
	return device
}

func (s *Server) portalUserDevices(username string) []portalDeviceView {
	all := s.app.Devices()
	grouped := make(map[string]*portalDeviceView)
	for _, d := range all {
		if d.Username != username {
			continue
		}
		sourceIP := d.RemoteIP
		tunnelIP := ""
		if d.Peer != "" {
			sourceIP = splitHostOnly(d.Peer)
			tunnelIP = d.RemoteIP
		}
		if sourceIP == "" {
			continue
		}
		device := grouped[sourceIP]
		if device == nil {
			device = &portalDeviceView{Key: sourceIP, SourceIP: sourceIP, ConnectAt: d.ConnectAt}
			grouped[sourceIP] = device
		}
		if d.ConnectAt > 0 && (device.ConnectAt == 0 || d.ConnectAt < device.ConnectAt) {
			device.ConnectAt = d.ConnectAt
		}
		if !containsString(device.Protocols, d.Protocol) {
			device.Protocols = append(device.Protocols, d.Protocol)
		}
		if tunnelIP != "" && !containsString(device.TunnelIPs, tunnelIP) {
			device.TunnelIPs = append(device.TunnelIPs, tunnelIP)
		}
	}
	out := make([]portalDeviceView, 0, len(grouped))
	for _, device := range grouped {
		sort.Strings(device.Protocols)
		sort.Strings(device.TunnelIPs)
		out = append(out, *device)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].SourceIP < out[j].SourceIP })
	return out
}

func (s *Server) portalMe(w http.ResponseWriter, r *http.Request, u app.UserConfig) {
	cfg := s.app.Store().Get()
	used := atomic.LoadInt64(&u.TrafficUsed) + atomic.LoadInt64(&u.RemoteUsed)
	var remaining int64 = -1
	if u.TrafficLimit > 0 {
		remaining = u.TrafficLimit - used
		if remaining < 0 {
			remaining = 0
		}
	}
	devices := s.portalUserDevices(u.Username)

	vpn := map[string]any{
		"ikev2": map[string]any{
			"enabled":      u.Serves("ikev2") && cfg.IKEv2 != nil && cfg.IKEv2.Enabled,
			"mode":         "",
			"local_id":     "",
			"disable_ipv6": false,
		},
		"openvpn": map[string]any{
			"enabled": u.Serves("openvpn") && cfg.OpenVPN != nil && cfg.OpenVPN.Enabled,
			"port":    0,
			"proto":   "",
		},
		"wireguard": map[string]any{
			"enabled": u.Serves("wireguard") && cfg.WireGuard != nil && cfg.WireGuard.Enabled,
			"port":    0,
		},
		"l2tp": map[string]any{
			"enabled": u.Serves("l2tp") && cfg.L2TP != nil && cfg.L2TP.Enabled,
		},
	}
	if cfg.IKEv2 != nil {
		vpn["ikev2"] = map[string]any{
			"enabled":      u.Serves("ikev2") && cfg.IKEv2.Enabled,
			"mode":         cfg.IKEv2.Mode,
			"local_id":     cfg.IKEv2.LocalID,
			"disable_ipv6": cfg.IKEv2.DisableIPv6,
		}
	}
	if cfg.OpenVPN != nil {
		vpn["openvpn"] = map[string]any{
			"enabled": u.Serves("openvpn") && cfg.OpenVPN.Enabled,
			"port":    cfg.OpenVPN.Port,
			"proto":   cfg.OpenVPN.Proto,
		}
	}
	if cfg.WireGuard != nil {
		vpn["wireguard"] = map[string]any{
			"enabled": u.Serves("wireguard") && cfg.WireGuard.Enabled,
			"port":    cfg.WireGuard.ListenPort,
		}
	}

	disabled := u.ProxyDisabled
	if disabled == nil {
		disabled = []string{}
	}

	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, map[string]any{
		"username":          u.Username,
		"enabled":           u.Enabled,
		"status":            portalUserStatus(&u),
		"exit_kind":         u.Kind(),
		"expiry_date":       u.ExpiryDate,
		"traffic_used":      used,
		"traffic_limit":     u.TrafficLimit,
		"traffic_remaining": remaining,
		"traffic_reset":     u.TrafficReset,
		"next_reset":        app.TrafficResetNextOf(&u, app.TrafficNow()),
		"rate_up":           u.RateUp,
		"rate_down":         u.RateDown,
		"max_devices":       u.MaxDevices,
		"active_devices":    len(devices),
		"proxy_disabled":    disabled,
		"host":              splitHostOnly(r.Host),
		"vpn":               vpn,
	})
}

func (s *Server) portalDevices(w http.ResponseWriter, r *http.Request, u app.UserConfig) {
	devices := s.portalUserDevices(u.Username)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, map[string]any{
		"devices": devices,
		"portal_browser": portalDeviceModel(r.UserAgent()),
	})
}
