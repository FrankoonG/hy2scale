package app

import (
	"crypto/rand"
	"encoding/hex"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/FrankoonG/hy2scale/core/policy"
	"gopkg.in/yaml.v3"
)

// PasswordOnlyProxies lists proxy types that authenticate by password alone
// (no username). These need per-proxy password support and conflict detection.
// To add a new proxy: add its key here AND in web/app/src/config/proxyRegistry.ts
var PasswordOnlyProxies = []string{"hy2", "ss", "trojan"}

// UserConfig defines a client user with auth and exit routing.
type UserConfig struct {
	ID             string            `yaml:"id" json:"id"`
	Username       string            `yaml:"username" json:"username"`
	Password       string            `yaml:"password" json:"password"`
	ProxyPasswords map[string]string `yaml:"proxy_passwords,omitempty" json:"proxy_passwords,omitempty"` // proxy-specific overrides (e.g. "hy2", "ss")
	// ProxyDisabled lists proxy keys (hy2/ss/socks5/http/l2tp/ikev2) that
	// MUST refuse to authenticate this user. Empty/missing list = the user
	// is allowed on every proxy. Used by the per-proxy auth toggle in the
	// admin UI; the auth path consults IsProxyEnabled() before issuing a
	// successful auth on each protocol.
	ProxyDisabled []string `yaml:"proxy_disabled,omitempty" json:"proxy_disabled"`
	ExitVia       string   `yaml:"exit_via" json:"exit_via"`
	ExitPaths     []string `yaml:"exit_paths,omitempty" json:"exit_paths,omitempty"`
	ExitMode      string   `yaml:"exit_mode,omitempty" json:"exit_mode,omitempty"` // ""|"quality"|"aggregate"
	// ExitQuality: quality mode's own settings (nil = automatic)
	ExitQuality *policy.Quality `yaml:"exit_quality,omitempty" json:"exit_quality,omitempty"`
	// ExitIface: the exit node's interface ("" = its own choice)
	ExitIface string `yaml:"exit_iface,omitempty" json:"exit_iface,omitempty"`
	// ExitExpand: a bare node name in the exit paths also takes the routes
	// to it through one other node (nil = only when it is the only path)
	ExitExpand *bool `yaml:"exit_expand,omitempty" json:"exit_expand,omitempty"`
	// ExitPolicy: a policy set id; when set, the exit fields above are
	// ignored and the user's flows enter that set (core/policy).
	ExitPolicy   string `yaml:"exit_policy,omitempty" json:"exit_policy"`
	TrafficLimit int64  `yaml:"traffic_limit" json:"traffic_limit"` // bytes, 0=unlimited
	// MaxDevices: how many devices may be signed in at once (0 = no limit;
	// device_limit.go); DeviceMode: what a device is — "ip" (default) or
	// "conn".
	MaxDevices int    `yaml:"max_devices,omitempty" json:"max_devices,omitempty"`
	DeviceMode string `yaml:"device_mode,omitempty" json:"device_mode,omitempty"`
	TrafficUsed  int64  `yaml:"traffic_used" json:"traffic_used"`
	// RateUp / RateDown: per-user rate limits in bytes per second (from
	// the user / to the user), 0 = unlimited (ratelimit.go).
	RateUp     int64  `yaml:"rate_up,omitempty" json:"rate_up"`
	RateDown   int64  `yaml:"rate_down,omitempty" json:"rate_down"`
	ExpiryDate string `yaml:"expiry_date,omitempty" json:"expiry_date"`
	Enabled    bool   `yaml:"enabled" json:"enabled"`
	// NodeAccess: with this user's hy2 credentials, a hy2scale node or an
	// access client may use the nodes this node sees as exits (node access
	// by user, core/proto/access.go).
	NodeAccess bool `yaml:"node_access,omitempty" json:"node_access"`
	// NodeAccessMode: "restricted" (traffic only; "" = restricted) or
	// "full" (also management, nested lists and punching through it).
	NodeAccessMode string `yaml:"node_access_mode,omitempty" json:"node_access_mode,omitempty"`
	// DenyInternal: this user's flows may not reach internal destinations
	// (loopback, private, link-local, the exit's own networks) — here, and
	// at 1.4.0+ exits further away.
	DenyInternal bool `yaml:"deny_internal,omitempty" json:"deny_internal"`
	// ClientChannel: with node access, this user's clients may meet in
	// rooms here and at DERP nodes they reach through this node
	// (core/proto/room.go); the traffic counts as this user's.
	ClientChannel bool `yaml:"client_channel,omitempty" json:"client_channel"`

	// TrafficReset: periodic reset of TrafficUsed at 00:00 local time, its
	// unit — "" (never), "daily", "weekly" or "monthly" (traffic_reset.go).
	TrafficReset string `yaml:"traffic_reset,omitempty" json:"traffic_reset"`
	// TrafficResetEvery: units per period (0 = 1).
	TrafficResetEvery int `yaml:"traffic_reset_every,omitempty" json:"traffic_reset_every,omitempty"`
	// TrafficResetAnchor (YYYY-MM-DD): the period's start date; periods
	// follow every TrafficResetEvery units from it. "" with an old setting:
	// taken from TrafficResetDay.
	TrafficResetAnchor string `yaml:"traffic_reset_anchor,omitempty" json:"traffic_reset_anchor,omitempty"`
	// TrafficResetDay: the start date's ISO weekday 1 (Monday) .. 7 (weekly)
	// or day of month 1..31 (monthly), as older versions read it. 0 otherwise.
	TrafficResetDay int `yaml:"traffic_reset_day,omitempty" json:"traffic_reset_day,omitempty"`
	// TrafficResetAt (RFC3339): the last automatic or manual reset.
	// Server-managed: kept on update like TrafficUsed.
	TrafficResetAt string `yaml:"traffic_reset_at,omitempty" json:"traffic_reset_at,omitempty"`
	// TrafficResetFrom (RFC3339): when the current period setting took
	// effect. Boundaries before it never reset (setting a period doesn't
	// reset at once). Internal, not in the API.
	TrafficResetFrom string `yaml:"traffic_reset_from,omitempty" json:"-"`

	// Sub: the user's subscription (subscription.go; nil = none).
	Sub *UserSub `yaml:"sub,omitempty" json:"sub"`

	// ExitKind: "group" (the exit fields above; "" = group), "policy"
	// (Rows, each signing in to its own policy set) or "access" (node
	// access: hy2 only, direct here, the node that signs in picks its own
	// paths) — user_creds.go. Rows are shared between holders; RowPolicy
	// (row id → policy set id, "" = off here) is this node's own.
	ExitKind  string            `yaml:"exit_kind,omitempty" json:"exit_kind"`
	Rows      []UserRow         `yaml:"rows,omitempty" json:"rows"`
	RowPolicy map[string]string `yaml:"row_policy,omitempty" json:"row_policy"`

	// Shared: set on a shared user (shared_users.go) — its id, key, field
	// stamps, members and the other holders' traffic. Not in the API.
	Shared *SharedState `yaml:"shared,omitempty" json:"-"`
	// RemoteUsed: the other holders' traffic of a shared user in its
	// current period (computed; the limit applies to the sum).
	RemoteUsed int64 `yaml:"-" json:"-"`
}

type PortalPackage struct {
	ID           string `yaml:"id" json:"id"`
	Name         string `yaml:"name" json:"name"`
	Description  string `yaml:"description,omitempty" json:"description,omitempty"`
	TrafficBytes int64  `yaml:"traffic_bytes" json:"traffic_bytes"`
	TrafficUnlimited bool `yaml:"traffic_unlimited,omitempty" json:"traffic_unlimited,omitempty"`
	DurationDays int    `yaml:"duration_days" json:"duration_days"`
	DurationUnlimited bool `yaml:"duration_unlimited,omitempty" json:"duration_unlimited,omitempty"`
	BandwidthMode string `yaml:"bandwidth_mode,omitempty" json:"bandwidth_mode,omitempty"`
	RateUp int64 `yaml:"rate_up,omitempty" json:"rate_up,omitempty"`
	RateDown int64 `yaml:"rate_down,omitempty" json:"rate_down,omitempty"`
	PriceMinor   int64  `yaml:"price_minor" json:"price_minor"`
	Currency     string `yaml:"currency" json:"currency"`
	Active       bool   `yaml:"active" json:"active"`
}

type PortalOrder struct {
	ID           string `yaml:"id" json:"id"`
	UserID       string `yaml:"user_id" json:"user_id"`
	Username     string `yaml:"username" json:"username"`
	PackageID    string `yaml:"package_id" json:"package_id"`
	PackageName  string `yaml:"package_name" json:"package_name"`
	TrafficBytes int64  `yaml:"traffic_bytes" json:"traffic_bytes"`
	TrafficUnlimited bool `yaml:"traffic_unlimited,omitempty" json:"traffic_unlimited,omitempty"`
	DurationDays int    `yaml:"duration_days" json:"duration_days"`
	DurationUnlimited bool `yaml:"duration_unlimited,omitempty" json:"duration_unlimited,omitempty"`
	BandwidthMode string `yaml:"bandwidth_mode,omitempty" json:"bandwidth_mode,omitempty"`
	RateUp int64 `yaml:"rate_up,omitempty" json:"rate_up,omitempty"`
	RateDown int64 `yaml:"rate_down,omitempty" json:"rate_down,omitempty"`
	PriceMinor   int64  `yaml:"price_minor" json:"price_minor"`
	Currency     string `yaml:"currency" json:"currency"`
	Status       string `yaml:"status" json:"status"`
	CreatedAt    string `yaml:"created_at" json:"created_at"`
	ReviewedAt   string `yaml:"reviewed_at,omitempty" json:"reviewed_at,omitempty"`
}

type PortalServiceGuide struct {
	Title            string                            `yaml:"title" json:"title"`
	Description      string                            `yaml:"description,omitempty" json:"description,omitempty"`
	Instructions     string                            `yaml:"instructions,omitempty" json:"instructions,omitempty"`
	ShowTitle        *bool                             `yaml:"show_title,omitempty" json:"show_title,omitempty"`
	ShowDescription  *bool                             `yaml:"show_description,omitempty" json:"show_description,omitempty"`
	ShowInstructions *bool                             `yaml:"show_instructions,omitempty" json:"show_instructions,omitempty"`
	ConnectionFields map[string]PortalGuideFieldConfig `yaml:"connection_fields,omitempty" json:"connection_fields,omitempty"`
	LinkURL          string                            `yaml:"link_url,omitempty" json:"link_url,omitempty"`
	LinkLabel        string                            `yaml:"link_label,omitempty" json:"link_label,omitempty"`
}

type PortalGuideFieldConfig struct {
	Enabled bool   `yaml:"enabled" json:"enabled"`
	Label   string `yaml:"label,omitempty" json:"label,omitempty"`
	Value   string `yaml:"value,omitempty" json:"value,omitempty"`
}

type PortalAnnouncement struct {
	ID        string `yaml:"id" json:"id"`
	Title     string `yaml:"title" json:"title"`
	Message   string `yaml:"message" json:"message"`
	Active    bool   `yaml:"active" json:"active"`
	CreatedAt string `yaml:"created_at" json:"created_at"`
}

// OverLimit: the user has used up its traffic limit (live counters).
func (u *UserConfig) OverLimit() bool {
	return u.TrafficLimit > 0 && atomic.LoadInt64(&u.TrafficUsed)+atomic.LoadInt64(&u.RemoteUsed) >= u.TrafficLimit
}

// EffectivePassword returns the proxy-specific password if set, else the main password.
func (u *UserConfig) EffectivePassword(proxy string) string {
	if u.ProxyPasswords != nil {
		if p, ok := u.ProxyPasswords[proxy]; ok && p != "" {
			return p
		}
	}
	return u.Password
}

// IsProxyEnabled reports whether this user is allowed to authenticate on
// the given proxy key. Default (empty list) is "allowed everywhere".
func (u *UserConfig) IsProxyEnabled(proxy string) bool {
	for _, k := range u.ProxyDisabled {
		if k == proxy {
			return false
		}
	}
	return true
}

// ProxyConfig defines a protocol listener.
type ProxyConfig struct {
	ID       string `yaml:"id" json:"id"`
	Protocol string `yaml:"protocol" json:"protocol"` // "socks5", "http", "shadowsocks"
	Listen   string `yaml:"listen" json:"listen"`
	Enabled  bool   `yaml:"enabled" json:"enabled"`
	TLSCert  string `yaml:"tls_cert,omitempty" json:"tls_cert,omitempty"` // TLS cert ID (enables TLS wrapping)
	// Method is the AEAD cipher for the shadowsocks protocol. Ignored for
	// other protocols. Empty → "aes-256-gcm".
	Method    string   `yaml:"method,omitempty" json:"method,omitempty"`
	ExitVia   string   `yaml:"exit_via,omitempty" json:"exit_via,omitempty"`
	ExitPaths []string `yaml:"exit_paths,omitempty" json:"exit_paths,omitempty"`
	ExitMode  string   `yaml:"exit_mode,omitempty" json:"exit_mode,omitempty"`
	// ExitQuality: quality mode's own settings (nil = automatic)
	ExitQuality *policy.Quality `yaml:"exit_quality,omitempty" json:"exit_quality,omitempty"`
	// ExitIface: the exit node's interface ("" = its own choice)
	ExitIface string `yaml:"exit_iface,omitempty" json:"exit_iface,omitempty"`
	// ExitExpand: a bare node name in the exit paths also takes the routes
	// to it through one other node (nil = only when it is the only path)
	ExitExpand *bool `yaml:"exit_expand,omitempty" json:"exit_expand,omitempty"`
	// ExitPolicy: a policy set id (overrides the exit fields).
	ExitPolicy string `yaml:"exit_policy,omitempty" json:"exit_policy"`
}

// ConfigStore manages dynamic configuration with persistence.
type ConfigStore struct {
	mu       sync.RWMutex
	cfg      Config
	path     string
	loadedBy string // the version that wrote the config read at start ("" = 1.4.5 or older)
	onChange func() // after every Update (outside the lock)
}

func NewConfigStore(cfg Config, persistPath string) *ConfigStore {
	return &ConfigStore{cfg: cfg, path: persistPath, loadedBy: cfg.WrittenBy}
}

// LoadedBy: the version that wrote the config this node started with ("" =
// 1.4.5 or older, which did not say).
func (s *ConfigStore) LoadedBy() string { return s.loadedBy }

func (s *ConfigStore) Get() Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg
}

func (s *ConfigStore) Update(fn func(*Config)) error {
	s.mu.Lock()
	fn(&s.cfg)
	err := s.persist()
	hook := s.onChange
	s.mu.Unlock()
	if hook != nil {
		hook()
	}
	return err
}

func (s *ConfigStore) persist() error {
	if s.path == "" {
		return nil
	}
	s.cfg.WrittenBy = AppVersion
	data, err := yaml.Marshal(&s.cfg)
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// loadOrCreateNodeID reads or generates a persistent node ID.
func loadOrCreateNodeID(dataDir string) (string, error) {
	path := filepath.Join(dataDir, "node-id")
	data, err := os.ReadFile(path)
	if err == nil {
		id := strings.TrimSpace(string(data))
		if id != "" {
			return id, nil
		}
	}
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	id := hex.EncodeToString(b)
	if err := os.MkdirAll(dataDir, 0755); err != nil {
		return "", err
	}
	return id, os.WriteFile(path, []byte(id), 0644)
}

// LoadOrInitConfig loads persisted config from dataDir/config.yaml.
// If it doesn't exist, creates a fresh default config.
func LoadOrInitConfig(dataDir string) (Config, error) {
	os.MkdirAll(dataDir, 0755)

	nodeID, err := loadOrCreateNodeID(dataDir)
	if err != nil {
		return Config{}, err
	}

	persistPath := filepath.Join(dataDir, "config.yaml")
	data, err := os.ReadFile(persistPath)
	if err == nil {
		// Load existing persisted config
		var cfg Config
		if err := yaml.Unmarshal(data, &cfg); err != nil {
			return Config{}, err
		}
		if cfg.NodeID == "" {
			cfg.NodeID = nodeID
		}
		// A punch-only node entry is keyed by its first punch route.
		for i := range cfg.Clients {
			if c := &cfg.Clients[i]; c.Addr == "" && len(c.Addrs) == 0 {
				if pa := c.punchAddrs(); len(pa) > 0 {
					c.Addr = pa[0]
				}
			}
		}
		// Legacy `name` field migration: cfg.Name and cfg.NodeID used to be
		// independent, but the UI conflated them on save (every PUT
		// /api/node sent name = node_id), so in practice every deployed
		// node ended up with name == node_id. The field is now a one-way
		// migration shim: if a hand-edited YAML has `name` divergent from
		// `node_id`, adopt the friendlier Name as the canonical NodeID
		// (preserving the wire identity peers know us by — handleRegister
		// announces n.name which is set from cfg.NodeID). The legacy field
		// is then cleared so the next persist drops `name:` entirely.
		if cfg.Name != "" && cfg.Name != cfg.NodeID {
			log.Printf("[config] migrating legacy cfg.Name=%q → cfg.NodeID (was %q); peers will continue to address us as %q", cfg.Name, cfg.NodeID, cfg.Name)
			cfg.NodeID = cfg.Name
			// Keep the persistent /data/node-id file in sync so subsequent
			// boots agree on the new identity.
			if werr := os.WriteFile(filepath.Join(dataDir, "node-id"), []byte(cfg.Name), 0644); werr != nil {
				log.Printf("[config] writing migrated node-id: %v", werr)
			}
		}
		cfg.Name = ""
		if cfg.Peers == nil {
			cfg.Peers = make(map[string]PeerConfig)
		}
		return cfg, nil
	}

	// Fresh start — generate random password and default TLS cert
	pwBytes := make([]byte, 12)
	rand.Read(pwBytes)
	password := hex.EncodeToString(pwBytes)

	// Generate default TLS certificate
	tlsStore := NewTLSStore(dataDir)
	tlsStore.Generate("default", "Default", []string{nodeID}, 3650)

	// Pre-generate a WireGuard server key pair so the UI shows a valid key
	// from the start — users were hitting "invalid key" errors when the
	// Public Key field stayed empty after first load.
	wgPriv, _ := GenerateWireGuardKey()

	cfg := Config{
		NodeID:   nodeID,
		ExitNode: true,
		Server: &ServerConfig{
			Listen:   "0.0.0.0:5565",
			Password: password,
			TLSCert:  filepath.Join(dataDir, "tls", "default.crt"),
			TLSKey:   filepath.Join(dataDir, "tls", "default.key"),
		},
		Peers: make(map[string]PeerConfig),
		WireGuard: &WireGuardConfig{
			Enabled:    false,
			ListenPort: 51820,
			PrivateKey: wgPriv,
			Address:    "10.0.0.1/24",
			MTU:        1420,
		},
	}
	return cfg, nil
}
