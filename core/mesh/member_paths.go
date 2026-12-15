package mesh

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/FrankoonG/hy2scale/core/proto"
)

// Member paths: this device's paths to one member X of a network, each a
// complete path ending at @X. Built-in ones (direct, each node room, each
// member allowing relay) come and go with the network; custom ones are
// multi-hop paths the user adds. The order is the preference, the preferred
// group first; quality takes the first usable path (ordered failover),
// aggregate spreads connections over the usable preferred paths. The
// settings are local and decide only what this device sends.

type MemberPathMode string

const (
	PathQuality   MemberPathMode = "quality"
	PathAggregate MemberPathMode = "aggregate"

	maxCustomPaths = 8
)

// MemberPathConfig is this device's settings for its paths to one member.
type MemberPathConfig struct {
	Mode      MemberPathMode `yaml:"mode,omitempty" json:"mode"`
	Order     []string       `yaml:"order,omitempty" json:"order"`
	Preferred []string       `yaml:"preferred,omitempty" json:"preferred"` // nil = the default ["direct"]
	Disabled  []string       `yaml:"disabled,omitempty" json:"disabled"`
	Custom    []string       `yaml:"custom,omitempty" json:"custom"`
}

// Reasons a member path is not usable.
const (
	ReasonDisabled     = "disabled"
	ReasonNoDirect     = "no_direct"
	ReasonNotInRoom    = "not_in_room"
	ReasonRelayOff     = "relay_off"
	ReasonRelayOffline = "relay_offline"
	ReasonRelayBudget  = "relay_budget"
	ReasonInvalid      = "invalid"
	ReasonOffline      = "offline"
	ReasonProbing      = "probing"
	ReasonExitMismatch = "exit_mismatch"
)

type MemberPathView struct {
	ID        string   `json:"id"`
	Path      string   `json:"path"`
	Kind      string   `json:"kind"`
	Builtin   bool     `json:"builtin"`
	Disabled  bool     `json:"disabled"`
	Preferred bool     `json:"preferred"`
	Usable    bool     `json:"usable"`
	Reason    string   `json:"reason,omitempty"`
	Detail    string   `json:"detail,omitempty"` // invalid custom path: the check's message
	Active    bool     `json:"active"`
	LatencyMS *int64   `json:"latency_ms"`
	Lines     int      `json:"lines,omitempty"`
	Via       DeviceID `json:"via,omitempty"`
}

type MemberPathsView struct {
	Network   string           `json:"network"`
	Device    DeviceID         `json:"device"`
	Name      string           `json:"name"`
	Online    bool             `json:"online"`
	Mode      MemberPathMode   `json:"mode"`
	RelayOnly bool             `json:"relay_only"`
	Config    MemberPathConfig `json:"config"`
	Paths     []MemberPathView `json:"paths"`
}

// RelayBudget bounds what this device relays for other members (0 = no limit).
type RelayBudget struct {
	TotalKbps int `yaml:"total_kbps,omitempty" json:"total_kbps"`
	PairKbps  int `yaml:"pair_kbps,omitempty" json:"pair_kbps"`
}

type RelayUsage struct {
	Budget RelayBudget `json:"budget"`
	Kbps   int         `json:"kbps"`
	Pairs  []RelayPair `json:"pairs"`
}

type RelayPair struct {
	A       DeviceID `json:"a"`
	B       DeviceID `json:"b"`
	Kbps    int      `json:"kbps"`
	Limited bool     `json:"limited"`
}

func (manager *Manager) relayBudget() RelayBudget {
	if budget := manager.budget.Load(); budget != nil {
		return *budget
	}
	return RelayBudget{}
}

// memberDisplay names members in paths the way rules write them: "@name",
// qualified "@name.network" when the name is not unique among this device's
// networks.
type memberNames map[string]int

func (manager *Manager) memberNames() memberNames {
	names := memberNames{}
	for _, view := range manager.List() {
		seen := map[string]bool{}
		for _, member := range view.Members {
			if member.Name != "" && member.Device != view.Device && !seen[member.Name] {
				seen[member.Name] = true
				names[member.Name]++
			}
		}
	}
	return names
}

func (names memberNames) hop(name, network string) string {
	if names[name] > 1 && network != "" {
		return proto.ClientSegmentPrefix + name + "." + network
	}
	return proto.ClientSegmentPrefix + name
}

// parseCustomPath checks one custom path to device in current (current.mu
// held): node hops then member hops ending at @device. It returns the room
// of the first hop ("" = any), the relays, and a reason ("" = valid).
func (manager *Manager) parseCustomPath(current *network, device DeviceID, path string) (string, []DeviceID, string) {
	room, hops, reason, _ := manager.parseCustomPathDetail(current, device, path)
	return room, hops, reason
}

func (manager *Manager) parseCustomPathDetail(current *network, device DeviceID, path string) (string, []DeviceID, string, string) {
	if err := ValidateMemberPath(path); err != nil {
		return "", nil, ReasonInvalid, err.Error()
	}
	segments := strings.Split(path, "/")
	first := slices.IndexFunc(segments, func(hop string) bool { return strings.HasPrefix(hop, proto.ClientSegmentPrefix) })
	if first < 0 {
		return "", nil, ReasonInvalid, "path has no member"
	}
	room := ""
	if first > 0 {
		nodePath := strings.Join(segments[:first], "/")
		if provider, ok := coreRoomOf(manager.room); ok {
			for _, target := range provider.Targets() {
				if target.Path == nodePath && target.DERP {
					room = target.NodeID
				}
			}
		}
		if room == "" {
			return "", nil, ReasonInvalid, fmt.Sprintf("no reachable DERP room at %s", nodePath)
		}
	}
	var devices []DeviceID
	for _, hop := range segments[first:] {
		name, network, _ := splitMember(hop)
		if network != "" && network != current.cfg.Name {
			return "", nil, ReasonInvalid, fmt.Sprintf("member %s is not in this network", hop)
		}
		var found DeviceID
		for candidate, record := range current.records {
			if record.Name.Value == name && current.memberLocked(candidate) {
				if found != "" {
					return "", nil, ReasonInvalid, fmt.Sprintf("ambiguous member %s", hop)
				}
				found = candidate
			}
		}
		switch {
		case found == "":
			return "", nil, ReasonInvalid, fmt.Sprintf("unknown member %s", hop)
		case found == current.device || slices.Contains(devices, found):
			return "", nil, ReasonInvalid, fmt.Sprintf("repeated or local member hop %s", hop)
		}
		devices = append(devices, found)
	}
	if devices[len(devices)-1] != device {
		return "", nil, ReasonExitMismatch, "the last hop is not this member"
	}
	relays := devices[:len(devices)-1]
	if len(relays) == 0 && room == "" {
		return "", nil, ReasonInvalid, "a path straight to the member is built in"
	}
	if len(relays) == 0 {
		return "", nil, ReasonInvalid, "a room path to the member is built in"
	}
	return room, relays, "", ""
}

// CheckMemberPath checks a custom path to member device of network (the
// reason codes of MemberPathView; "" = valid).
func (manager *Manager) CheckMemberPath(network string, device DeviceID, path string) (string, string) {
	current := manager.networkByID(network)
	if current == nil {
		return ReasonInvalid, "network not found"
	}
	current.mu.Lock()
	defer current.mu.Unlock()
	_, _, reason, detail := manager.parseCustomPathDetail(current, device, path)
	return reason, detail
}

func (manager *Manager) networkByID(id string) *network {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	for room, current := range manager.networks {
		if room.String() == id {
			return current
		}
	}
	return nil
}

func latencyMS(rtt time.Duration) *int64 {
	if rtt <= 0 {
		return nil
	}
	ms := rtt.Milliseconds()
	return &ms
}

// MemberPaths is this device's path list to member device of network.
func (manager *Manager) MemberPaths(network string, device DeviceID) (MemberPathsView, error) {
	names := manager.memberNames()
	current := manager.networkByID(network)
	if current == nil {
		return MemberPathsView{}, ErrMembershipNotFound
	}
	now := time.Now()
	current.mu.Lock()
	defer current.mu.Unlock()
	if !current.memberLocked(device) || device == current.device {
		return MemberPathsView{}, ErrMembershipNotFound
	}
	cfg := normalizedConfig(current.cfg.MemberPaths[string(device)])
	view := MemberPathsView{Network: network, Device: device, Name: current.records[device].Name.Value, Mode: cfg.Mode, Config: cfg, Paths: []MemberPathView{}}
	link := current.linkLocked()
	if link == nil {
		return view, nil
	}
	routes := link.routesLocked(device)
	_, all := orderRoutes(routes, cfg)
	link.steer.mu.Lock()
	dest := link.steer.destLocked(device)
	dest.watched = now
	states := map[string]routeState{}
	for id, st := range dest.routes {
		states[id] = *st
	}
	chosen, tier := dest.chosen, slices.Clone(dest.tier)
	link.steer.mu.Unlock()
	others := make(map[string]*routeState, len(states))
	for id := range states {
		st := states[id]
		others[id] = &st
	}
	target := names.hop(view.Name, current.cfg.Name)
	usableAny, nonRelayUsable := false, false
	for _, id := range all {
		index := slices.IndexFunc(routes, func(route linkRoute) bool { return route.id == id })
		route := routes[index]
		st := states[id]
		path := MemberPathView{ID: id, Kind: route.kind, Builtin: route.kind != RouteCustom, Disabled: slices.Contains(cfg.Disabled, id),
			Preferred: slices.Contains(cfg.Preferred, id)}
		switch route.kind {
		case RouteDirect:
			path.Path = target
			path.Lines, _, _ = link.aliveDirects(device)
			if _, _, latency := link.direct(device); latency > 0 {
				path.LatencyMS = latencyMS(latency)
			}
		case RouteRoom:
			path.Path = route.room + "/" + target
			if provider, ok := coreRoomOf(manager.room); ok {
				for _, candidate := range provider.Targets() {
					if candidate.NodeID == route.room {
						path.Path = candidate.Path + "/" + target
					}
				}
			}
			path.LatencyMS = latencyMS(st.rtt)
		case RouteMember:
			relay := route.via[0]
			path.Via = relay
			path.Path = names.hop(current.records[relay].Name.Value, current.cfg.Name) + "/" + target
			path.LatencyMS = latencyMS(st.rtt)
		case RouteCustom:
			path.Path = route.path
			path.LatencyMS = latencyMS(st.rtt)
			if _, _, reason, detail := manager.parseCustomPathDetail(current, device, route.path); reason != "" {
				path.Reason, path.Detail = reason, detail
			}
		}
		stCopy := st
		path.Usable, path.Reason = link.routeUsableLocked(device, route, &stCopy, now, false)
		if path.Usable && link.routeDegradedLocked(device, route, &stCopy, others) {
			// still usable when every other path is down too (then active)
			path.Reason = ReasonDegraded
		}
		if route.kind == RouteCustom && path.Detail != "" {
			path.Usable, path.Reason = false, ReasonInvalid
			if strings.Contains(path.Detail, "last hop") {
				path.Reason = ReasonExitMismatch
			}
		}
		if path.Disabled {
			path.Usable, path.Reason = false, ReasonDisabled
		}
		if cfg.Mode == PathAggregate {
			path.Active = slices.Contains(tier, id) && path.Usable
		} else {
			path.Active = id == chosen && path.Usable
		}
		view.Paths = append(view.Paths, path)
	}
	sound := slices.ContainsFunc(view.Paths, func(path MemberPathView) bool { return path.Usable && path.Reason == "" })
	for index := range view.Paths {
		path := &view.Paths[index]
		if sound && path.Reason == ReasonDegraded {
			path.Usable, path.Active = false, false
		}
		if path.Usable {
			usableAny = true
			if path.Kind == RouteDirect || path.Kind == RouteRoom {
				nonRelayUsable = true
			}
		}
	}
	view.Online = link.peerOnlineLocked(device)
	view.RelayOnly = view.Online && usableAny && !nonRelayUsable
	return view, nil
}

// normalizedConfig fills the defaults a view reports.
func normalizedConfig(cfg MemberPathConfig) MemberPathConfig {
	if cfg.Mode == "" {
		cfg.Mode = PathQuality
	}
	if cfg.Preferred == nil {
		cfg.Preferred = []string{RouteDirect}
	}
	for _, list := range []*[]string{&cfg.Order, &cfg.Disabled, &cfg.Custom} {
		if *list == nil {
			*list = []string{}
		}
	}
	return cfg
}

// validateMemberPaths checks a member path config for device of current.
func (manager *Manager) validateMemberPaths(current *network, device DeviceID, cfg MemberPathConfig) (string, error) {
	if cfg.Mode != "" && cfg.Mode != PathQuality && cfg.Mode != PathAggregate {
		return "", fmt.Errorf("unknown path mode %q", cfg.Mode)
	}
	if len(cfg.Custom) > maxCustomPaths {
		return "", fmt.Errorf("at most %d custom paths", maxCustomPaths)
	}
	current.mu.Lock()
	defer current.mu.Unlock()
	if !current.memberLocked(device) || device == current.device {
		return "", ErrMembershipNotFound
	}
	for _, path := range cfg.Custom {
		if _, _, reason, detail := manager.parseCustomPathDetail(current, device, path); reason != "" {
			return reason, fmt.Errorf("%s: %s", path, detail)
		}
	}
	known := func(id string, builtinOnly bool) bool {
		if id == RouteDirect {
			return true
		}
		if room, ok := strings.CutPrefix(id, RouteRoom+":"); ok {
			return room != ""
		}
		if relay, ok := strings.CutPrefix(id, RouteMember+":"); ok {
			_, valid := parseDevice(relay)
			return valid
		}
		if path, ok := strings.CutPrefix(id, RouteCustom+":"); ok && !builtinOnly {
			return slices.Contains(cfg.Custom, path)
		}
		return false
	}
	for _, id := range cfg.Order {
		if !known(id, false) {
			return "", fmt.Errorf("unknown path %q in order", id)
		}
	}
	for _, id := range cfg.Preferred {
		if !known(id, false) {
			return "", fmt.Errorf("unknown path %q in preferred", id)
		}
		if slices.Contains(cfg.Disabled, id) {
			return "", fmt.Errorf("path %q is both preferred and disabled", id)
		}
	}
	for _, id := range cfg.Disabled {
		if !known(id, true) {
			return "", fmt.Errorf("only built-in paths can be disabled: %q", id)
		}
	}
	return "", nil
}

// SetMemberPaths replaces this device's settings for its paths to member
// device of network.
func (controller *Controller) SetMemberPaths(id string, device DeviceID, cfg MemberPathConfig) error {
	if err := controller.ready(); err != nil {
		return err
	}
	current := controller.manager.networkByID(id)
	if current == nil {
		return controlError(ControlNotFound, "network not found")
	}
	cfg = dropGoneCustom(cfg)
	if reason, err := controller.manager.validateMemberPaths(current, device, cfg); err != nil {
		if err == ErrMembershipNotFound {
			return controlError(ControlNotFound, "member not found")
		}
		if reason != "" {
			return controlError(ControlBadRequest, reason+": "+err.Error())
		}
		return controlError(ControlBadRequest, err.Error())
	}
	controller.mu.Lock()
	defer controller.mu.Unlock()
	return controller.edit(func(target *Config) error {
		index := networkIndex(*target, id)
		if index < 0 || target.Networks[index].Membership.Left {
			return controlError(ControlNotFound, "network not found")
		}
		network := &target.Networks[index]
		if network.MemberPaths == nil {
			network.MemberPaths = map[string]MemberPathConfig{}
		}
		network.MemberPaths[string(device)] = cloneMemberPaths(cfg)
		current.mu.Lock()
		for other := range network.MemberPaths {
			if !current.memberLocked(DeviceID(other)) { // removed by another member meanwhile
				delete(network.MemberPaths, other)
			}
		}
		current.mu.Unlock()
		return nil
	})
}

// MemberPaths is the controller form of Manager.MemberPaths.
func (controller *Controller) MemberPaths(id string, device DeviceID) (MemberPathsView, error) {
	if err := controller.ready(); err != nil {
		return MemberPathsView{}, err
	}
	view, err := controller.manager.MemberPaths(id, device)
	if err == ErrMembershipNotFound {
		return view, controlError(ControlNotFound, "member not found")
	}
	return view, err
}

// CheckMemberPath checks a custom path while it is typed.
func (controller *Controller) CheckMemberPath(id string, device DeviceID, path string) (string, string, error) {
	if err := controller.ready(); err != nil {
		return "", "", err
	}
	reason, detail := controller.manager.CheckMemberPath(id, device, path)
	return reason, detail, nil
}

// SetRelayBudget sets the bandwidth this device relays for other members.
func (controller *Controller) SetRelayBudget(budget RelayBudget) error {
	if err := controller.ready(); err != nil {
		return err
	}
	if budget.TotalKbps < 0 || budget.PairKbps < 0 {
		return controlError(ControlBadRequest, "relay budget must not be negative")
	}
	controller.mu.Lock()
	defer controller.mu.Unlock()
	return controller.edit(func(target *Config) error {
		target.RelayBudget = budget
		return nil
	})
}

// RelayUsage reports what this device relays for other members now.
func (controller *Controller) RelayUsage() RelayUsage {
	return controller.manager.RelayUsage()
}

func (manager *Manager) RelayUsage() RelayUsage {
	usage := RelayUsage{Budget: manager.relayBudget(), Pairs: []RelayPair{}}
	manager.mu.Lock()
	networks := make([]*network, 0, len(manager.networks))
	for _, current := range manager.networks {
		networks = append(networks, current)
	}
	manager.mu.Unlock()
	now := time.Now()
	total := int64(0)
	for _, current := range networks {
		current.mu.Lock()
		link := current.link
		current.mu.Unlock()
		if link == nil {
			continue
		}
		meter := &link.steer.relay
		meter.mu.Lock()
		for key, pair := range meter.pairs {
			bytes := max(pair.last, pair.bytes)
			total += bytes
			usage.Pairs = append(usage.Pairs, RelayPair{A: key[0], B: key[1], Kbps: int(bytes * 8 / 5 / 1000), Limited: now.Sub(pair.limited) < 5*time.Second})
		}
		meter.mu.Unlock()
	}
	usage.Kbps = int(total * 8 / 5 / 1000)
	slices.SortFunc(usage.Pairs, func(a, b RelayPair) int { return b.Kbps - a.Kbps })
	return usage
}

// dropGoneCustom removes ids of custom paths no longer in Custom from the
// lists (a list read before the path was deleted). Built-in ids that are not
// current (a room gone, relay turned off) stay: they apply when they return.
func dropGoneCustom(cfg MemberPathConfig) MemberPathConfig {
	keep := func(ids []string) []string {
		if ids == nil {
			return nil
		}
		out := []string{}
		for _, id := range ids {
			if path, custom := strings.CutPrefix(id, RouteCustom+":"); custom && !slices.Contains(cfg.Custom, path) {
				continue
			}
			out = append(out, id)
		}
		return out
	}
	cfg.Order, cfg.Preferred, cfg.Disabled = keep(cfg.Order), keep(cfg.Preferred), keep(cfg.Disabled)
	return cfg
}

func cloneMemberPaths(cfg MemberPathConfig) MemberPathConfig {
	cfg.Order, cfg.Disabled, cfg.Custom = slices.Clone(cfg.Order), slices.Clone(cfg.Disabled), slices.Clone(cfg.Custom)
	if cfg.Preferred != nil {
		cfg.Preferred = slices.Clone(cfg.Preferred)
	}
	return cfg
}
