package mesh

import (
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"
)

var ErrRangeConflict = errors.New("overlay network range conflict")

type rangeSpec struct {
	name       string
	ipv4, ipv6 netip.Prefix
}

type rangeClaim struct {
	spec     rangeSpec
	priority int64
}

func networkRange(room RoomID, settings MembershipSettings) rangeSpec {
	id := membershipIdentity(room, settings.IPv4)
	return rangeSpec{settings.Name, id.IPv4, id.IPv6}
}

func (spec rangeSpec) conflict(other rangeSpec) string {
	switch {
	case spec.ipv4.Overlaps(other.ipv4):
		return fmt.Sprintf("IPv4 range %s overlaps %s (%s)", spec.ipv4, other.ipv4, other.name)
	case spec.ipv6.Overlaps(other.ipv6):
		return fmt.Sprintf("IPv6 range %s overlaps %s (%s)", spec.ipv6, other.ipv6, other.name)
	case spec.name != "" && spec.name == other.name:
		return fmt.Sprintf("DNS name %s is already in use", spec.name)
	default:
		return ""
	}
}

func configuredRange(config NetworkConfig, restored restoredNetwork) (rangeSpec, bool) {
	state := restored.ledger.State()
	if !config.Enabled || restored.state.Left {
		return rangeSpec{}, false
	}
	if state.Members[restored.device] != "" {
		return networkRange(state.NetworkID, state.Settings), true
	}
	if pending := restored.state.PendingJoin; pending != nil {
		if pending.Invite.Settings != nil {
			return networkRange(state.NetworkID, *pending.Invite.Settings), true
		}
		return networkRange(state.NetworkID, MembershipSettings{}), true
	}
	return rangeSpec{}, false
}

func rangeConfigConflict(configs []NetworkConfig, specs map[string]rangeSpec, changed map[string]bool, restored map[string]restoredNetwork, loading bool) error {
	for index, config := range configs {
		spec, enabled := specs[config.NetworkID]
		if !enabled {
			continue
		}
		for _, other := range configs[:index] {
			otherSpec, otherEnabled := specs[other.NetworkID]
			if !otherEnabled || !changed[config.NetworkID] && !changed[other.NetworkID] {
				continue
			}
			if loading && (restored[config.NetworkID].state.RangeChangedAt != 0 || restored[other.NetworkID].state.RangeChangedAt != 0) {
				continue
			}
			if reason := spec.conflict(otherSpec); reason != "" {
				return fmt.Errorf("%w: %s", ErrRangeConflict, reason)
			}
		}
	}
	return nil
}

// ValidateRangeChange checks a local config transaction without rejecting existing remote conflicts.
func ValidateRangeChange(before, next Config) error {
	previous, err := validateConfig(before)
	if err != nil {
		return err
	}
	restored, err := validateConfig(next)
	if err != nil {
		return err
	}
	oldSpecs := make(map[string]rangeSpec, len(before.Networks))
	for _, config := range before.Networks {
		if spec, enabled := configuredRange(config, previous[config.NetworkID]); enabled {
			oldSpecs[config.NetworkID] = spec
		}
	}
	return checkRangeConfig(next, restored, oldSpecs, false)
}

func checkRangeConfig(cfg Config, restored map[string]restoredNetwork, oldSpecs map[string]rangeSpec, loading bool) error {
	specs := make(map[string]rangeSpec, len(cfg.Networks))
	changed := make(map[string]bool, len(cfg.Networks))
	for _, config := range cfg.Networks {
		if spec, enabled := configuredRange(config, restored[config.NetworkID]); enabled {
			specs[config.NetworkID] = spec
			changed[config.NetworkID] = oldSpecs[config.NetworkID] != spec
		}
	}
	return rangeConfigConflict(cfg.Networks, specs, changed, restored, loading)
}

func (manager *Manager) prepareRangeApply(cfg Config, restored map[string]restoredNetwork, device DeviceID) error {
	running := make(map[RoomID]bool, len(cfg.Networks))
	for _, config := range cfg.Networks {
		item := restored[config.NetworkID]
		if current := manager.networks[item.id.RoomID]; current != nil {
			current.mu.Lock()
			if current.keptLocked(config, device) {
				running[item.id.RoomID] = true
				item.ledger, item.state = current.membership, current.membershipState
			}
			current.mu.Unlock()
			restored[config.NetworkID] = item
		}
	}
	manager.rangeMu.Lock()
	defer manager.rangeMu.Unlock()
	if manager.rangeClaims == nil {
		manager.rangeClaims = make(map[RoomID]rangeClaim)
	}
	specs := make(map[string]rangeSpec, len(cfg.Networks))
	changed := make(map[string]bool, len(cfg.Networks))
	keep := make(map[RoomID]bool, len(cfg.Networks))
	for _, config := range cfg.Networks {
		item := restored[config.NetworkID]
		if running[item.id.RoomID] {
			if claim, exists := manager.rangeClaims[item.id.RoomID]; exists {
				if config.Enabled {
					specs[config.NetworkID], keep[item.id.RoomID] = claim.spec, true
				}
				continue
			}
		}
		if spec, enabled := configuredRange(config, item); enabled {
			specs[config.NetworkID], changed[config.NetworkID] = spec, true
		}
	}
	if err := rangeConfigConflict(cfg.Networks, specs, changed, restored, len(manager.networks) == 0); err != nil {
		return err
	}
	for room := range manager.rangeClaims {
		if !keep[room] {
			delete(manager.rangeClaims, room)
		}
	}
	return nil
}

func compareRangePriority(left int64, leftID string, right int64, rightID string) int {
	if order := cmp.Compare(left, right); order != 0 {
		return order
	}
	return cmp.Compare(leftID, rightID)
}

func (manager *Manager) rangeConflictLocked(room RoomID, spec rangeSpec, priority *int64) string {
	var first RoomID
	var reason string
	for other, claim := range manager.rangeClaims {
		if other == room || priority != nil && compareRangePriority(claim.priority, other.String(), *priority, room.String()) >= 0 {
			continue
		}
		if conflict := spec.conflict(claim.spec); conflict != "" && (reason == "" || cmp.Compare(other.String(), first.String()) < 0) {
			first, reason = other, conflict
		}
	}
	return reason
}

func (manager *Manager) checkRangeSettings(current *network, settings MembershipSettings) error {
	if !current.wantedEnabled {
		return nil
	}
	room := current.id.RoomID
	manager.rangeMu.Lock()
	defer manager.rangeMu.Unlock()
	if reason := manager.rangeConflictLocked(room, networkRange(room, settings), nil); reason != "" {
		return fmt.Errorf("%w: %s", ErrRangeConflict, reason)
	}
	return nil
}

func (manager *Manager) refreshRangeClaimLocked(current *network) {
	manager.rangeMu.Lock()
	defer manager.rangeMu.Unlock()
	room := current.id.RoomID
	current.rangeConflict = ""
	if current.ctx.Err() != nil {
		return
	}
	if !current.wantedEnabled || current.membershipState.Left {
		delete(manager.rangeClaims, room)
		return
	}
	settings := MembershipSettings{Name: current.cfg.Name, IPv4: current.id.IPv4}
	if !current.memberLocked(current.device) {
		pending := current.membershipState.PendingJoin
		if pending == nil {
			delete(manager.rangeClaims, room)
			return
		}
		settings = MembershipSettings{}
		if current.joinOfferedSettings != nil {
			settings = *current.joinOfferedSettings
		} else if pending.Invite.Settings != nil {
			settings = *pending.Invite.Settings
		}
	}
	spec := networkRange(room, settings)
	previous, exists := manager.rangeClaims[room]
	if exists && previous.spec != spec && current.membershipState.RangeChangedAt <= previous.priority {
		current.membershipState.RangeChangedAt = manager.nextRangePriorityLocked()
	}
	current.rangeConflict = manager.rangeConflictLocked(room, spec, &current.membershipState.RangeChangedAt)
	manager.rangeClaims[room] = rangeClaim{spec, current.membershipState.RangeChangedAt}
}

func (manager *Manager) nextRangePriorityLocked() int64 {
	priority := time.Now().UnixNano()
	for _, claim := range manager.rangeClaims {
		priority = max(priority, claim.priority+1)
	}
	return priority
}

func (manager *Manager) projectedRangePriorityLocked(current *network, settings MembershipSettings, priority int64) int64 {
	manager.rangeMu.Lock()
	defer manager.rangeMu.Unlock()
	if previous, exists := manager.rangeClaims[current.id.RoomID]; exists && previous.spec != networkRange(current.id.RoomID, settings) {
		return manager.nextRangePriorityLocked()
	}
	return priority
}

func sortRangeConfigs(configs []NetworkConfig, restored map[string]restoredNetwork) {
	slices.SortFunc(configs, func(left, right NetworkConfig) int {
		return compareRangePriority(restored[left.NetworkID].state.RangeChangedAt, left.NetworkID,
			restored[right.NetworkID].state.RangeChangedAt, right.NetworkID)
	})
}

func (manager *Manager) retryRangeConflict(current *network) {
	manager.rangeTxnMu.Lock()
	defer manager.rangeTxnMu.Unlock()
	current.mu.Lock()
	defer current.mu.Unlock()
	if current.rangeConflict == "" {
		return
	}
	manager.deriveMembershipLocked(current)
	current.refreshMembershipSelfLocked()
}
