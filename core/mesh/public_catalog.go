package mesh

import (
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"
)

type PublicKind string

const (
	PublicDHT          PublicKind = "dht"
	PublicNostr        PublicKind = "nostr"
	PublicMQTT         PublicKind = "mqtt"
	PublicSTUN         PublicKind = "stun"
	maxCustomEndpoints            = 64
)

var (
	ErrPublicInvalid   = errors.New("invalid public rendezvous endpoint")
	ErrPublicMissing   = errors.New("public rendezvous endpoint not found")
	ErrPublicLocked    = errors.New("public rendezvous endpoint is locked")
	ErrPublicDuplicate = errors.New("public rendezvous endpoint already exists")
	ErrPublicLimit     = errors.New("too many custom public rendezvous endpoints")
)

type PublicHealth struct {
	LastOK    *time.Time `json:"last_ok"`
	LatencyMS *int64     `json:"latency_ms"`
	Error     string     `json:"error"`
}

type PublicEndpoint struct {
	ID      string        `json:"id"`
	Kind    PublicKind    `json:"kind"`
	Address string        `json:"address"`
	Status  string        `json:"status"`
	Custom  bool          `json:"custom"`
	Enabled bool          `json:"enabled"`
	Denied  bool          `json:"denied,omitempty"`
	Health  *PublicHealth `json:"health"`
}

type PublicEndpointConfig struct {
	Kind    PublicKind `yaml:"kind"`
	Address string     `yaml:"address"`
	Enabled bool       `yaml:"enabled"`
}

type PublicCatalogConfig struct {
	NeverPublic bool                   `yaml:"never_public,omitempty"`
	Enabled     map[string]bool        `yaml:"enabled,omitempty"`
	Custom      []PublicEndpointConfig `yaml:"custom,omitempty"`
	DenyList    *SignedPublicDenyList  `yaml:"deny_list,omitempty"`
}

type PublicCatalogOptions struct {
	Dev         bool
	DenyListKey ed25519.PublicKey
	// Save commits a complete config or returns an error. It must not call back into the catalog.
	Save func(PublicCatalogConfig) error
}

type PublicCatalogView struct {
	NeverPublic    bool             `json:"never_public"`
	PermissionMode string           `json:"permission_mode"`
	Endpoints      []PublicEndpoint `json:"endpoints"`
}

type PublicCatalog struct {
	mu      sync.RWMutex
	config  PublicCatalogConfig
	options PublicCatalogOptions
	health  map[string]*PublicHealth
	changed chan struct{}
}

var shippedPublicEndpoints = []PublicEndpoint{
	{ID: "dht-mainline", Kind: PublicDHT, Address: "Mainline DHT (shipped router IPs and routing cache)", Status: "allowed", Enabled: true},
	{ID: "nostr-nos-lol", Kind: PublicNostr, Address: "wss://nos.lol/", Status: "allowed", Enabled: true},
	{ID: "nostr-primal", Kind: PublicNostr, Address: "wss://relay.primal.net/", Status: "allowed", Enabled: true},
	{ID: "nostr-snort", Kind: PublicNostr, Address: "wss://relay.snort.social/", Status: "allowed", Enabled: true},
	{ID: "nostr-mom", Kind: PublicNostr, Address: "wss://nostr.mom/", Status: "allowed", Enabled: true},
	{ID: "nostr-damus", Kind: PublicNostr, Address: "wss://relay.damus.io/", Status: "allowed", Enabled: true},
	{ID: "mqtt-emqx", Kind: PublicMQTT, Address: "mqtts://broker.emqx.io:8883", Status: "needs_permission"},
	{ID: "mqtt-hivemq", Kind: PublicMQTT, Address: "mqtts://broker.hivemq.com:8883", Status: "needs_permission"},
	{ID: "mqtt-mosquitto", Kind: PublicMQTT, Address: "mqtts://test.mosquitto.org:8883", Status: "needs_permission"},
	{ID: "stun-cloudflare", Kind: PublicSTUN, Address: "stun.cloudflare.com:3478", Status: "allowed", Enabled: true},
	{ID: "stun-google", Kind: PublicSTUN, Address: "stun.l.google.com:19302", Status: "allowed", Enabled: true},
}

func NewPublicCatalog(config PublicCatalogConfig, options PublicCatalogOptions) (*PublicCatalog, error) {
	if config.DenyList != nil {
		if err := config.DenyList.Verify(options.DenyListKey); err != nil {
			return nil, err
		}
	}
	if len(config.Custom) > maxCustomEndpoints {
		return nil, ErrPublicLimit
	}
	config = config.clone()
	options.DenyListKey = slices.Clone(options.DenyListKey)
	seen := make(map[string]bool)
	for _, endpoint := range shippedPublicEndpoints {
		seen[publicKey(endpoint.Kind, endpoint.Address)] = true
	}
	for index, entry := range config.Custom {
		address, err := normalizePublicAddress(entry.Kind, entry.Address)
		if err != nil {
			return nil, err
		}
		key := publicKey(entry.Kind, address)
		if seen[key] {
			return nil, ErrPublicDuplicate
		}
		seen[key] = true
		config.Custom[index].Address = address
	}
	return &PublicCatalog{config: config, options: options, health: make(map[string]*PublicHealth), changed: make(chan struct{})}, nil
}

func (config PublicCatalogConfig) clone() PublicCatalogConfig {
	config.Enabled = maps.Clone(config.Enabled)
	config.Custom = slices.Clone(config.Custom)
	if config.DenyList != nil {
		list := config.DenyList.clone()
		config.DenyList = &list
	}
	return config
}

func publicKey(kind PublicKind, address string) string { return string(kind) + "\x00" + address }

func customPublicEndpoint(entry PublicEndpointConfig) PublicEndpoint {
	digest := sha256.Sum256([]byte(publicKey(entry.Kind, entry.Address)))
	endpoint := PublicEndpoint{ID: fmt.Sprintf("custom-%x", digest[:16]), Kind: entry.Kind,
		Address: entry.Address, Custom: true, Status: "allowed", Enabled: entry.Enabled}
	host := publicEndpointHost(endpoint)
	if host == "broker-cn.emqx.io" {
		endpoint.Status = "needs_permission"
	}
	for _, shipped := range shippedPublicEndpoints {
		if shipped.Status == "needs_permission" && publicEndpointHost(shipped) == host {
			endpoint.Status = "needs_permission"
			break
		}
	}
	return endpoint
}

func (catalog *PublicCatalog) locked(endpoint PublicEndpoint) bool {
	return endpoint.Denied || (endpoint.Status == "needs_permission" && !catalog.options.Dev)
}

func (catalog *PublicCatalog) describe(endpoint PublicEndpoint) PublicEndpoint {
	if catalog.config.DenyList != nil {
		endpoint.Denied = catalog.config.DenyList.denies(endpoint)
	}
	if catalog.locked(endpoint) {
		endpoint.Enabled = false
	}
	endpoint.Health = clonePublicHealth(catalog.health[endpoint.ID])
	return endpoint
}

func (catalog *PublicCatalog) endpoints() []PublicEndpoint {
	endpoints := make([]PublicEndpoint, 0, len(shippedPublicEndpoints)+len(catalog.config.Custom))
	for _, endpoint := range shippedPublicEndpoints {
		if enabled, found := catalog.config.Enabled[endpoint.ID]; found {
			endpoint.Enabled = enabled
		}
		endpoints = append(endpoints, catalog.describe(endpoint))
	}
	for _, entry := range catalog.config.Custom {
		endpoints = append(endpoints, catalog.describe(customPublicEndpoint(entry)))
	}
	return endpoints
}

func (catalog *PublicCatalog) Snapshot() PublicCatalogView {
	catalog.mu.RLock()
	defer catalog.mu.RUnlock()
	mode := "release"
	if catalog.options.Dev {
		mode = "dev"
	}
	return PublicCatalogView{NeverPublic: catalog.config.NeverPublic, PermissionMode: mode, Endpoints: catalog.endpoints()}
}

// ActiveEndpoints applies device policy. The caller still needs network-level opt-in.
func (catalog *PublicCatalog) ActiveEndpoints() []PublicEndpoint {
	catalog.mu.RLock()
	defer catalog.mu.RUnlock()
	if catalog.config.NeverPublic {
		return nil
	}
	return slices.DeleteFunc(catalog.endpoints(), func(endpoint PublicEndpoint) bool { return !endpoint.Enabled })
}

// Changed closes after a committed policy update. Obtain it before reading policy to avoid missing updates.
func (catalog *PublicCatalog) Changed() <-chan struct{} {
	catalog.mu.RLock()
	defer catalog.mu.RUnlock()
	return catalog.changed
}

func (catalog *PublicCatalog) commit(next PublicCatalogConfig) error {
	if catalog.options.Save != nil {
		if err := catalog.options.Save(next.clone()); err != nil {
			return fmt.Errorf("save public rendezvous settings: %w", err)
		}
	}
	catalog.config = next
	close(catalog.changed)
	catalog.changed = make(chan struct{})
	return nil
}

func (catalog *PublicCatalog) SetNeverPublic(never bool) error {
	catalog.mu.Lock()
	defer catalog.mu.Unlock()
	if catalog.config.NeverPublic == never {
		return nil
	}
	next := catalog.config
	next.NeverPublic = never
	return catalog.commit(next)
}

func (catalog *PublicCatalog) SetEndpointEnabled(id string, enabled bool) error {
	catalog.mu.Lock()
	defer catalog.mu.Unlock()
	next := catalog.config.clone()
	for _, endpoint := range shippedPublicEndpoints {
		if endpoint.ID != id {
			continue
		}
		if enabled && catalog.locked(catalog.describe(endpoint)) {
			return ErrPublicLocked
		}
		if previous, found := next.Enabled[id]; (found && previous == enabled) || (!found && endpoint.Enabled == enabled) {
			return nil
		}
		if next.Enabled == nil {
			next.Enabled = make(map[string]bool)
		}
		next.Enabled[id] = enabled
		return catalog.commit(next)
	}
	for index, entry := range next.Custom {
		endpoint := customPublicEndpoint(entry)
		if endpoint.ID != id {
			continue
		}
		if enabled && catalog.locked(catalog.describe(endpoint)) {
			return ErrPublicLocked
		}
		if entry.Enabled == enabled {
			return nil
		}
		next.Custom[index].Enabled = enabled
		return catalog.commit(next)
	}
	return ErrPublicMissing
}

func (catalog *PublicCatalog) AddEndpoint(kind PublicKind, raw string) (PublicEndpoint, error) {
	address, err := normalizePublicAddress(kind, raw)
	if err != nil {
		return PublicEndpoint{}, err
	}
	catalog.mu.Lock()
	defer catalog.mu.Unlock()
	for _, endpoint := range catalog.endpoints() {
		if endpoint.Kind == kind && endpoint.Address == address {
			return PublicEndpoint{}, ErrPublicDuplicate
		}
	}
	if len(catalog.config.Custom) >= maxCustomEndpoints {
		return PublicEndpoint{}, ErrPublicLimit
	}
	entry := PublicEndpointConfig{Kind: kind, Address: address, Enabled: true}
	endpoint := catalog.describe(customPublicEndpoint(entry))
	entry.Enabled = endpoint.Enabled
	next := catalog.config.clone()
	next.Custom = append(next.Custom, entry)
	if err := catalog.commit(next); err != nil {
		return PublicEndpoint{}, err
	}
	return endpoint, nil
}

func (catalog *PublicCatalog) RemoveEndpoint(id string) error {
	catalog.mu.Lock()
	defer catalog.mu.Unlock()
	for _, endpoint := range shippedPublicEndpoints {
		if endpoint.ID == id {
			return ErrPublicLocked
		}
	}
	for index, entry := range catalog.config.Custom {
		if customPublicEndpoint(entry).ID != id {
			continue
		}
		next := catalog.config.clone()
		next.Custom = slices.Delete(next.Custom, index, index+1)
		if err := catalog.commit(next); err != nil {
			return err
		}
		delete(catalog.health, id)
		return nil
	}
	return ErrPublicMissing
}

func clonePublicHealth(health *PublicHealth) *PublicHealth {
	if health == nil {
		return nil
	}
	copy := *health
	if copy.LastOK != nil {
		value := copy.LastOK.UTC()
		copy.LastOK = &value
	}
	if copy.LatencyMS != nil {
		value := *copy.LatencyMS
		copy.LatencyMS = &value
	}
	return &copy
}

// SetHealth records an observation for a known endpoint. A failure without a
// success timestamp preserves the last success and its latency. Nil clears health.
// The caller supplies a user-safe error string.
func (catalog *PublicCatalog) SetHealth(id string, health *PublicHealth) {
	catalog.mu.Lock()
	defer catalog.mu.Unlock()
	for _, endpoint := range catalog.endpoints() {
		if endpoint.ID == id {
			if health == nil {
				delete(catalog.health, id)
			} else {
				next := *health
				if previous := catalog.health[id]; previous != nil && next.Error != "" && next.LastOK == nil {
					next.LastOK = previous.LastOK
					next.LatencyMS = previous.LatencyMS
				}
				catalog.health[id] = clonePublicHealth(&next)
			}
			return
		}
	}
}
