package mesh

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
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
	// KindsOff are the kinds of service switched off as a whole.
	KindsOff map[PublicKind]bool `yaml:"kinds_off,omitempty"`
}

type PublicCatalogOptions struct {
	Dev bool
	// Save commits a complete config or returns an error. It must not call back into the catalog.
	Save func(PublicCatalogConfig) error
}

type PublicCatalogView struct {
	NeverPublic    bool             `json:"never_public"`
	PermissionMode string           `json:"permission_mode"`
	Endpoints      []PublicEndpoint `json:"endpoints"`
	Kinds          []PublicKindView `json:"kinds"`
}

// PublicKindView is one kind of service as a whole: on when it is not
// switched off and at least one of its endpoints may be used and is enabled;
// locked when none may be used (none at all, or all need permission in a
// release build, or all denied).
type PublicKindView struct {
	Kind    PublicKind `json:"kind"`
	Enabled bool       `json:"enabled"`
	Locked  bool       `json:"locked"`
	Count   int        `json:"count"`
}

// PublicKinds in display order.
var PublicKinds = []PublicKind{PublicDHT, PublicNostr, PublicMQTT, PublicSTUN}

type PublicCatalog struct {
	mu      sync.RWMutex
	config  PublicCatalogConfig
	options PublicCatalogOptions
	health  map[string]*PublicHealth
	changed chan struct{}
	// From the public-services list (SetList); nothing is built in.
	listed  []PublicEndpoint
	routers []netip.AddrPort
	deny    map[string]bool
}

// PublicListEntry is a relay, broker or STUN server from the list.
type PublicListEntry struct {
	Kind            PublicKind
	Address         string
	NeedsPermission bool
}

// PublicList is what the public-services list supplies: the endpoints, the
// Mainline DHT routers (the DHT endpoint exists only with routers) and hosts
// that may not be used, custom endpoints included.
type PublicList struct {
	Entries    []PublicListEntry
	DHTRouters []netip.AddrPort
	DenyHosts  []string
}

// PublicDHTID is the catalog id of the Mainline DHT.
const PublicDHTID = "dht-mainline"

func NewPublicCatalog(config PublicCatalogConfig, options PublicCatalogOptions) (*PublicCatalog, error) {
	if len(config.Custom) > maxCustomEndpoints {
		return nil, ErrPublicLimit
	}
	config = config.clone()
	seen := make(map[string]bool)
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

// SetList replaces the endpoints from the public-services list. Invalid
// entries are skipped; an entry equal to a custom endpoint stays custom.
// User choices (enabled or not) are kept by id across lists.
func (catalog *PublicCatalog) SetList(list PublicList) {
	catalog.mu.Lock()
	defer catalog.mu.Unlock()
	custom := make(map[string]bool)
	for _, entry := range catalog.config.Custom {
		custom[publicKey(entry.Kind, entry.Address)] = true
	}
	var listed []PublicEndpoint
	routers := slices.DeleteFunc(slices.Clone(list.DHTRouters), func(addr netip.AddrPort) bool { return !addr.IsValid() || addr.Port() == 0 })
	if len(routers) > 0 {
		listed = append(listed, PublicEndpoint{ID: PublicDHTID, Kind: PublicDHT,
			Address: "Mainline DHT (" + strconv.Itoa(len(routers)) + " routers)", Status: "allowed", Enabled: true})
	}
	seen := make(map[string]bool)
	for _, entry := range list.Entries {
		address, err := normalizeListedAddress(entry.Kind, entry.Address)
		if err != nil {
			continue
		}
		key := publicKey(entry.Kind, address)
		if seen[key] || custom[key] {
			continue
		}
		seen[key] = true
		digest := sha256.Sum256([]byte(key))
		endpoint := PublicEndpoint{ID: fmt.Sprintf("%s-%x", entry.Kind, digest[:6]), Kind: entry.Kind, Address: address, Status: "allowed", Enabled: true}
		if entry.NeedsPermission {
			endpoint.Status, endpoint.Enabled = "needs_permission", false
		}
		listed = append(listed, endpoint)
	}
	deny := make(map[string]bool)
	for _, host := range list.DenyHosts {
		if host = canonicalPublicHost(host); host != "" {
			deny[host] = true
		}
	}
	catalog.listed, catalog.routers, catalog.deny = listed, routers, deny
	close(catalog.changed)
	catalog.changed = make(chan struct{})
}

// DHTRouters are the Mainline DHT bootstrap routers from the list.
func (catalog *PublicCatalog) DHTRouters() []netip.AddrPort {
	catalog.mu.RLock()
	defer catalog.mu.RUnlock()
	return slices.Clone(catalog.routers)
}

func normalizeListedAddress(kind PublicKind, address string) (string, error) {
	if kind != PublicSTUN {
		return normalizePublicAddress(kind, address)
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return "", ErrPublicInvalid
	}
	number, err := strconv.ParseUint(port, 10, 16)
	host = canonicalPublicHost(host)
	if err != nil || number == 0 || host == "" {
		return "", ErrPublicInvalid
	}
	return net.JoinHostPort(host, strconv.FormatUint(number, 10)), nil
}

func (config PublicCatalogConfig) clone() PublicCatalogConfig {
	config.Enabled = maps.Clone(config.Enabled)
	config.Custom = slices.Clone(config.Custom)
	config.KindsOff = maps.Clone(config.KindsOff)
	return config
}

func publicKey(kind PublicKind, address string) string { return string(kind) + "\x00" + address }

func (catalog *PublicCatalog) customPublicEndpoint(entry PublicEndpointConfig) PublicEndpoint {
	digest := sha256.Sum256([]byte(publicKey(entry.Kind, entry.Address)))
	endpoint := PublicEndpoint{ID: fmt.Sprintf("custom-%x", digest[:16]), Kind: entry.Kind,
		Address: entry.Address, Custom: true, Status: "allowed", Enabled: entry.Enabled}
	host := publicEndpointHost(endpoint)
	for _, listed := range catalog.listed {
		if listed.Status == "needs_permission" && publicEndpointHost(listed) == host {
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
	endpoint.Denied = catalog.deny[publicEndpointHost(endpoint)]
	if catalog.locked(endpoint) {
		endpoint.Enabled = false
	}
	endpoint.Health = clonePublicHealth(catalog.health[endpoint.ID])
	return endpoint
}

func (catalog *PublicCatalog) endpoints() []PublicEndpoint {
	endpoints := make([]PublicEndpoint, 0, len(catalog.listed)+len(catalog.config.Custom))
	for _, endpoint := range catalog.listed {
		if enabled, found := catalog.config.Enabled[endpoint.ID]; found {
			endpoint.Enabled = enabled
		}
		endpoints = append(endpoints, catalog.describe(endpoint))
	}
	for _, entry := range catalog.config.Custom {
		endpoints = append(endpoints, catalog.describe(catalog.customPublicEndpoint(entry)))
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
	endpoints := catalog.endpoints()
	return PublicCatalogView{NeverPublic: catalog.config.NeverPublic, PermissionMode: mode, Endpoints: endpoints, Kinds: catalog.kinds(endpoints)}
}

func (catalog *PublicCatalog) kinds(endpoints []PublicEndpoint) []PublicKindView {
	out := make([]PublicKindView, 0, len(PublicKinds))
	for _, kind := range PublicKinds {
		view := PublicKindView{Kind: kind, Locked: true}
		for _, endpoint := range endpoints {
			if endpoint.Kind != kind {
				continue
			}
			view.Count++
			if !catalog.locked(endpoint) {
				view.Locked = false
				if endpoint.Enabled && !catalog.config.KindsOff[kind] {
					view.Enabled = true
				}
			}
		}
		out = append(out, view)
	}
	return out
}

// SetKindEnabled switches a kind of service as a whole. Switching it on also
// enables each of its endpoints that may be used; a kind none of whose
// endpoints may be used stays locked.
func (catalog *PublicCatalog) SetKindEnabled(kind PublicKind, enabled bool) error {
	if !slices.Contains(PublicKinds, kind) {
		return ErrPublicInvalid
	}
	catalog.mu.Lock()
	defer catalog.mu.Unlock()
	next := catalog.config.clone()
	if !enabled {
		if next.KindsOff[kind] {
			return nil
		}
		if next.KindsOff == nil {
			next.KindsOff = make(map[PublicKind]bool)
		}
		next.KindsOff[kind] = true
		return catalog.commit(next)
	}
	usable := false
	delete(next.KindsOff, kind)
	for _, endpoint := range catalog.listed {
		if endpoint.Kind != kind || catalog.locked(catalog.describe(endpoint)) {
			continue
		}
		usable = true
		if next.Enabled == nil {
			next.Enabled = make(map[string]bool)
		}
		if endpoint.Enabled {
			delete(next.Enabled, endpoint.ID) // the default
		} else {
			next.Enabled[endpoint.ID] = true
		}
	}
	for index, entry := range next.Custom {
		if entry.Kind != kind || catalog.locked(catalog.describe(catalog.customPublicEndpoint(entry))) {
			continue
		}
		usable = true
		next.Custom[index].Enabled = true
	}
	if !usable {
		return ErrPublicLocked
	}
	return catalog.commit(next)
}

// ActiveEndpoints applies device policy. The caller still needs network-level opt-in.
func (catalog *PublicCatalog) ActiveEndpoints() []PublicEndpoint {
	catalog.mu.RLock()
	defer catalog.mu.RUnlock()
	if catalog.config.NeverPublic {
		return nil
	}
	return slices.DeleteFunc(catalog.endpoints(), func(endpoint PublicEndpoint) bool {
		return !endpoint.Enabled || catalog.config.KindsOff[endpoint.Kind]
	})
}

// stunServers: the active STUN servers, those that failed last after the
// others: a punch has a few seconds for all of them.
func (catalog *PublicCatalog) stunServers() []PublicEndpoint {
	servers := slices.DeleteFunc(catalog.ActiveEndpoints(), func(endpoint PublicEndpoint) bool { return endpoint.Kind != PublicSTUN })
	failed := func(endpoint PublicEndpoint) int {
		if endpoint.Health != nil && endpoint.Health.Error != "" {
			return 1
		}
		return 0
	}
	slices.SortStableFunc(servers, func(left, right PublicEndpoint) int { return failed(left) - failed(right) })
	return servers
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
	for _, endpoint := range catalog.listed {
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
		endpoint := catalog.customPublicEndpoint(entry)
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
	endpoint := catalog.describe(catalog.customPublicEndpoint(entry))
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
	for _, endpoint := range catalog.listed {
		if endpoint.ID == id {
			return ErrPublicLocked
		}
	}
	for index, entry := range catalog.config.Custom {
		if catalog.customPublicEndpoint(entry).ID != id {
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
