package api

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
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
	m.HandleFunc("DELETE /api/portal/orders", s.clearPortalOrderHistory)
	m.HandleFunc("DELETE /api/portal/orders/{id}", s.deletePortalOrder)
	m.HandleFunc("PUT /api/portal/orders/{id}", s.reviewPortalOrder)
	m.HandleFunc("GET /api/portal/guides", s.getPortalGuides)
	m.HandleFunc("PUT /api/portal/guides", s.updatePortalGuides)
	m.HandleFunc("GET /api/portal/announcements", s.getPortalAnnouncements)
	m.HandleFunc("POST /api/portal/announcements", s.createPortalAnnouncement)
	m.HandleFunc("PUT /api/portal/announcements/{id}", s.updatePortalAnnouncement)
	m.HandleFunc("DELETE /api/portal/announcements/{id}", s.deletePortalAnnouncement)
}

var portalGuideProtocols = map[string]string{
	"hy2": "Hysteria2",
	"ss": "Shadowsocks",
	"trojan": "Trojan",
	"socks5": "SOCKS5",
	"http": "HTTP Proxy",
	"ikev2": "IKEv2",
	"l2tp": "L2TP/IPsec",
	"openvpn": "OpenVPN",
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
	if p.TrafficUnlimited {
		p.TrafficBytes = 0
	} else if p.TrafficBytes <= 0 || p.TrafficBytes%portalGiB != 0 || p.TrafficBytes > 10000*portalGiB {
		return fmt.Errorf("package traffic must be a whole number of GB from 1 to 10000")
	}
	if p.DurationUnlimited {
		p.DurationDays = 0
	} else if p.DurationDays < 1 || p.DurationDays > 3650 {
		return fmt.Errorf("package duration must be from 1 to 3650 days")
	}
	if p.BandwidthMode == "" {
		p.BandwidthMode = "inherit"
	}
	if p.BandwidthMode != "inherit" && p.BandwidthMode != "unlimited" && p.BandwidthMode != "limited" {
		return fmt.Errorf("bandwidth mode must be unlimited, limited, or inherit")
	}
	if p.RateUp < 0 || p.RateDown < 0 ||
		p.BandwidthMode == "limited" && p.RateUp == 0 && p.RateDown == 0 {
		return fmt.Errorf("limited bandwidth needs at least one positive upload or download limit")
	}
	if p.BandwidthMode != "limited" {
		p.RateUp, p.RateDown = 0, 0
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

func (s *Server) deletePortalOrder(w http.ResponseWriter, r *http.Request) {
	if err := s.app.DeletePortalOrder(r.PathValue("id")); err != nil {
		if err.Error() == "portal order not found" {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "could not delete portal order", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) clearPortalOrderHistory(w http.ResponseWriter, _ *http.Request) {
	if err := s.app.ClearPortalOrderHistory(); err != nil {
		http.Error(w, "could not clear portal order history", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) getPortalGuides(w http.ResponseWriter, _ *http.Request) {
	guides := s.app.Store().Get().PortalGuides
	if guides == nil {
		guides = map[string]app.PortalServiceGuide{}
	}
	writeJSON(w, guides)
}

func (s *Server) updatePortalGuides(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 512<<10)
	var guides map[string]app.PortalServiceGuide
	if err := json.NewDecoder(r.Body).Decode(&guides); err != nil || guides == nil {
		http.Error(w, "invalid service guides", http.StatusBadRequest)
		return
	}
	for key, guide := range guides {
		if _, ok := portalGuideProtocols[key]; !ok {
			http.Error(w, "unsupported protocol: "+key, http.StatusBadRequest)
			return
		}
		guide.Title = strings.TrimSpace(guide.Title)
		guide.Description = strings.TrimSpace(guide.Description)
		guide.Instructions = strings.TrimSpace(guide.Instructions)
		guide.LinkURL = strings.TrimSpace(guide.LinkURL)
		guide.LinkLabel = strings.TrimSpace(guide.LinkLabel)
		if len(guide.Title) > 100 || len(guide.Description) > 500 || len(guide.Instructions) > 8000 ||
			len(guide.LinkURL) > 2048 || len(guide.LinkLabel) > 100 {
			http.Error(w, "service guide field is too long", http.StatusBadRequest)
			return
		}
		if guide.LinkURL != "" {
			u, err := url.ParseRequestURI(guide.LinkURL)
			if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
				http.Error(w, "guide link must be an http or https URL", http.StatusBadRequest)
				return
			}
		}
		for fieldKey, field := range guide.ConnectionFields {
			if _, ok := portalGuideFieldDefaults[fieldKey]; !ok {
				http.Error(w, "unsupported connection field: "+fieldKey, http.StatusBadRequest)
				return
			}
			field.Label = strings.TrimSpace(field.Label)
			field.Value = strings.TrimSpace(field.Value)
			if len(field.Label) > 100 || len(field.Value) > 2048 {
				http.Error(w, "connection field label or value is too long", http.StatusBadRequest)
				return
			}
			guide.ConnectionFields[fieldKey] = field
		}
		guides[key] = guide
	}
	if err := s.app.Store().Update(func(c *app.Config) { c.PortalGuides = guides }); err != nil {
		http.Error(w, "could not save service guides", http.StatusInternalServerError)
		return
	}
	writeJSON(w, guides)
}

func (s *Server) getPortalAnnouncements(w http.ResponseWriter, _ *http.Request) {
	announcements := s.app.Store().Get().PortalAnnouncements
	if announcements == nil {
		announcements = []app.PortalAnnouncement{}
	}
	writeJSON(w, announcements)
}

func (s *Server) createPortalAnnouncement(w http.ResponseWriter, r *http.Request) {
	var item app.PortalAnnouncement
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&item); err != nil {
		http.Error(w, "invalid announcement", http.StatusBadRequest)
		return
	}
	if err := validatePortalAnnouncement(&item); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	id, err := newPortalID()
	if err != nil {
		http.Error(w, "could not create announcement ID", http.StatusInternalServerError)
		return
	}
	item.ID = id
	item.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	err = s.app.Store().Update(func(c *app.Config) {
		c.PortalAnnouncements = append(c.PortalAnnouncements, item)
	})
	if err != nil {
		http.Error(w, "could not save announcement", http.StatusInternalServerError)
		return
	}
	writeJSON(w, item)
}

func (s *Server) updatePortalAnnouncement(w http.ResponseWriter, r *http.Request) {
	var item app.PortalAnnouncement
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&item); err != nil {
		http.Error(w, "invalid announcement", http.StatusBadRequest)
		return
	}
	if err := validatePortalAnnouncement(&item); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	id := r.PathValue("id")
	found := false
	err := s.app.Store().Update(func(c *app.Config) {
		for i := range c.PortalAnnouncements {
			if c.PortalAnnouncements[i].ID == id {
				item.ID = id
				item.CreatedAt = c.PortalAnnouncements[i].CreatedAt
				c.PortalAnnouncements[i] = item
				found = true
				return
			}
		}
	})
	if err != nil {
		http.Error(w, "could not save announcement", http.StatusInternalServerError)
		return
	}
	if !found {
		http.NotFound(w, r)
		return
	}
	writeJSON(w, item)
}

func (s *Server) deletePortalAnnouncement(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	found := false
	err := s.app.Store().Update(func(c *app.Config) {
		for i := range c.PortalAnnouncements {
			if c.PortalAnnouncements[i].ID == id {
				c.PortalAnnouncements = append(c.PortalAnnouncements[:i], c.PortalAnnouncements[i+1:]...)
				found = true
				return
			}
		}
	})
	if err != nil {
		http.Error(w, "could not delete announcement", http.StatusInternalServerError)
		return
	}
	if !found {
		http.NotFound(w, r)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func validatePortalAnnouncement(item *app.PortalAnnouncement) error {
	item.Title = strings.TrimSpace(item.Title)
	item.Message = strings.TrimSpace(item.Message)
	if item.Title == "" || len(item.Title) > 120 {
		return fmt.Errorf("announcement title must be 1 to 120 characters")
	}
	if item.Message == "" || len(item.Message) > 4000 {
		return fmt.Errorf("announcement message must be 1 to 4000 characters")
	}
	return nil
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
	TrafficUnlimited bool `json:"traffic_unlimited,omitempty"`
	DurationDays int   `json:"duration_days"`
	DurationUnlimited bool `json:"duration_unlimited,omitempty"`
	BandwidthMode string `json:"bandwidth_mode,omitempty"`
	RateUp int64 `json:"rate_up,omitempty"`
	RateDown int64 `json:"rate_down,omitempty"`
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

func (s *Server) portalPublicConfig(w http.ResponseWriter, _ *http.Request) {
	cfg := s.app.Store().Get()
	brandTitle := strings.TrimSpace(cfg.PortalBrandTitle)
	if brandTitle == "" {
		brandTitle = "Customer Portal"
	}
	loginTitle := strings.TrimSpace(cfg.PortalLoginTitle)
	if loginTitle == "" {
		loginTitle = brandTitle
	}
	message := strings.TrimSpace(cfg.PortalLoginMessage)
	if message == "" {
		message = "Sign in with the username and password provided for your service account."
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, map[string]string{
		"brand_title": brandTitle, "login_title": loginTitle,
		"message": message, "logo_url": "/portal-brand-icon",
	})
}

type portalGuideView struct {
	Protocol     string                  `json:"protocol"`
	Title        string                  `json:"title,omitempty"`
	Description  string                  `json:"description,omitempty"`
	Instructions string                  `json:"instructions,omitempty"`
	Connections  []portalConnectionView `json:"connections,omitempty"`
}

type portalConnectionView struct {
	Label       string                      `json:"-"`
	Server      string                      `json:"-"`
	Port        int                         `json:"-"`
	PortRange   string                      `json:"-"`
	Transport   string                      `json:"-"`
	Method      string                      `json:"-"`
	TLS         bool                        `json:"-"`
	SNI         string                      `json:"-"`
	Username    string                      `json:"-"`
	Password    string                      `json:"-"`
	AuthMode    string                      `json:"-"`
	ServerID    string                      `json:"-"`
	RemoteID    string                      `json:"-"`
	PSK         string                      `json:"-"`
	ProfilePath string                      `json:"-"`
	Fields      []portalConnectionFieldView `json:"fields"`
}

type portalConnectionFieldView struct {
	Key   string `json:"key"`
	Label string `json:"label"`
	Value string `json:"value"`
}

var portalGuideFieldDefaults = map[string]struct {
	label   string
	enabled bool
}{
	"server":      {label: "Server address"},
	"port":        {label: "Port"},
	"port_range":  {label: "Ports"},
	"transport":   {label: "Protocol / transport", enabled: true},
	"method":      {label: "Encryption", enabled: true},
	"tls":         {label: "TLS", enabled: true},
	"sni":         {label: "Server name (SNI)", enabled: true},
	"username":    {label: "Username", enabled: true},
	"password":    {label: "Password", enabled: true},
	"auth_mode":   {label: "Authentication", enabled: true},
	"server_id":   {label: "Server identity", enabled: true},
	"remote_id":   {label: "Remote identity", enabled: true},
	"psk":         {label: "Pre-shared key", enabled: true},
	"profile_path": {label: "OpenVPN profile download", enabled: true},
}

func portalConnectionFields(connection portalConnectionView, settings map[string]app.PortalGuideFieldConfig) []portalConnectionFieldView {
	values := map[string]string{
		"server": connection.Server, "transport": connection.Transport, "method": connection.Method,
		"sni": connection.SNI, "username": connection.Username, "password": connection.Password,
		"auth_mode": connection.AuthMode, "server_id": connection.ServerID,
		"remote_id": connection.RemoteID, "psk": connection.PSK,
		"profile_path": connection.ProfilePath,
	}
	if connection.Port > 0 {
		values["port"] = strconv.Itoa(connection.Port)
	}
	if connection.PortRange != "" {
		values["port_range"] = connection.PortRange
	}
	if connection.TLS {
		values["tls"] = "Enabled"
	}

	fields := make([]portalConnectionFieldView, 0, len(portalGuideFieldDefaults))
	for _, key := range []string{
		"server", "port", "port_range", "transport", "method", "tls", "sni",
		"username", "password", "auth_mode", "server_id", "remote_id", "psk", "profile_path",
	} {
		value := values[key]
		if value == "" {
			continue
		}
		field, customized := settings[key]
		defaults := portalGuideFieldDefaults[key]
		if customized && !field.Enabled || !customized && !defaults.enabled {
			continue
		}
		if customized && field.Value != "" && key != "profile_path" {
			value = field.Value
		}
		label := defaults.label
		if customized && field.Label != "" {
			label = field.Label
		}
		fields = append(fields, portalConnectionFieldView{Key: key, Label: label, Value: value})
	}
	return fields
}

func portalProxyConnection(link app.ProxyLink) (portalConnectionView, bool) {
	parsed, err := url.Parse(link.URL)
	if err != nil {
		return portalConnectionView{}, false
	}
	connection := portalConnectionView{
		Label: link.Label, Server: link.Host, Transport: strings.ToUpper(parsed.Scheme),
		TLS: parsed.Scheme == "https" || parsed.Scheme == "trojan" || parsed.Scheme == "hysteria2",
		SNI: parsed.Query().Get("sni"),
	}
	connection.Port, _ = strconv.Atoi(parsed.Port())
	if parsed.User != nil {
		connection.Username = parsed.User.Username()
		connection.Password, _ = parsed.User.Password()
	}
	if link.Proto == "ss" && connection.Username != "" {
		decoded, err := base64.RawURLEncoding.DecodeString(connection.Username)
		if err != nil {
			return portalConnectionView{}, false
		}
		parts := strings.SplitN(string(decoded), ":", 2)
		if len(parts) != 2 {
			return portalConnectionView{}, false
		}
		connection.Method = parts[0]
		connection.Password = parts[1]
		connection.Username = ""
	}
	connection.PortRange = parsed.Query().Get("mport")
	return connection, true
}

func (s *Server) portalUserGuides(w http.ResponseWriter, r *http.Request, u app.UserConfig) {
	cfg := s.app.Store().Get()
	active := make(map[string]bool)
	allProtocols := u
	allProtocols.ProxyDisabled = nil
	for _, link := range s.app.UserLinks(&allProtocols, app.LinkOptions{LAN: true}) {
		active[link.Proto] = true
	}
	if cfg.IKEv2 != nil && cfg.IKEv2.Enabled {
		active["ikev2"] = true
	}
	if cfg.L2TP != nil && cfg.L2TP.Enabled {
		active["l2tp"] = true
	}
	if cfg.OpenVPN != nil && cfg.OpenVPN.Enabled {
		active["openvpn"] = true
	}

	connectionUser := u
	connectionUser.ExitKind = app.KindGroup
	connectionUser.Rows = nil
	connectionUser.RowPolicy = nil
	connectionUser.ProxyPasswords = nil
	connectionUser.Password = portalCredential(r)
	proxyConnections := make(map[string][]portalConnectionView)
	for _, link := range s.app.UserLinks(&connectionUser, app.LinkOptions{Fallback: splitHostOnly(r.Host)}) {
		if connection, ok := portalProxyConnection(link); ok {
			proxyConnections[link.Proto] = append(proxyConnections[link.Proto], connection)
		}
	}
	serverHost := s.app.PublicHost()
	if serverHost == "" {
		serverHost = splitHostOnly(r.Host)
	}

	guides := make([]portalGuideView, 0, len(portalGuideProtocols))
	for _, key := range []string{"hy2", "ss", "trojan", "socks5", "http", "ikev2", "l2tp", "openvpn"} {
		if !u.Serves(key) || !active[key] {
			continue
		}
		guide := cfg.PortalGuides[key]
		title := guide.Title
		if title == "" {
			title = portalGuideProtocols[key]
		}
		if guide.ShowTitle != nil && !*guide.ShowTitle {
			title = ""
		}
		description := guide.Description
		if guide.ShowDescription != nil && !*guide.ShowDescription {
			description = ""
		}
		instructions := guide.Instructions
		if guide.ShowInstructions != nil && !*guide.ShowInstructions {
			instructions = ""
		}
		connections := proxyConnections[key]
		switch key {
		case "ikev2":
			ike := cfg.IKEv2
			connection := portalConnectionView{
				Server: serverHost, PortRange: "500/UDP, 4500/UDP", Transport: "UDP",
				AuthMode: ike.Mode, ServerID: ike.LocalID, RemoteID: ike.RemoteID,
			}
			if connection.ServerID == "" {
				connection.ServerID = cfg.NodeID
			}
			if ike.Mode == "psk" {
				connection.PSK = ike.PSK
				if ike.PSKUserMode {
					connection.Username = u.Username
				}
			} else {
				connection.Username = u.Username
				connection.Password = portalCredential(r)
			}
			connections = append(connections, connection)
		case "l2tp":
			l2tp := cfg.L2TP
			connections = append(connections, portalConnectionView{
				Server: serverHost, PortRange: "500/UDP, 4500/UDP, 1701/UDP", Transport: "L2TP/IPsec",
				AuthMode: "Username and password", Username: u.Username,
				Password: portalCredential(r), PSK: l2tp.PSK,
			})
		case "openvpn":
			openvpn := cfg.OpenVPN
			connections = append(connections, portalConnectionView{
				Server: serverHost, Port: openvpn.Port, Transport: openvpn.Proto,
				AuthMode: "Username and password", Username: u.Username,
				Password: portalCredential(r), ProfilePath: "/api/openvpn-profile",
			})
		}
		for i := range connections {
			connections[i].Fields = portalConnectionFields(connections[i], guide.ConnectionFields)
		}
		guides = append(guides, portalGuideView{
			Protocol: key, Title: title, Description: description,
			Instructions: instructions, Connections: connections,
		})
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, map[string]any{"guides": guides})
}

func (s *Server) portalUserAnnouncements(w http.ResponseWriter, _ *http.Request, _ app.UserConfig) {
	all := s.app.Store().Get().PortalAnnouncements
	active := make([]app.PortalAnnouncement, 0)
	for _, item := range all {
		if item.Active {
			active = append(active, item)
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, map[string]any{"announcements": active})
}

func (s *Server) portalUserOrders(w http.ResponseWriter, _ *http.Request, u app.UserConfig) {
	all := s.app.Store().Get().PortalOrders
	orders := make([]portalUserOrder, 0)
	for _, order := range all {
		if order.UserID == u.ID {
			orders = append(orders, portalUserOrder{
				ID: order.ID, PackageName: order.PackageName, TrafficBytes: order.TrafficBytes,
				TrafficUnlimited: order.TrafficUnlimited,
				DurationDays: order.DurationDays, DurationUnlimited: order.DurationUnlimited,
				BandwidthMode: order.BandwidthMode, RateUp: order.RateUp, RateDown: order.RateDown,
				PriceMinor: order.PriceMinor,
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
			TrafficUnlimited: selected.TrafficUnlimited,
			DurationDays: selected.DurationDays, DurationUnlimited: selected.DurationUnlimited,
			BandwidthMode: selected.BandwidthMode, RateUp: selected.RateUp, RateDown: selected.RateDown,
			PriceMinor: selected.PriceMinor,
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
	go s.notifyPortalOrder(order)
	w.WriteHeader(http.StatusCreated)
	writeJSON(w, order)
}
