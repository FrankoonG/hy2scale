package mesh

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/FrankoonG/hy2scale/core/congestion"
)

type Config struct {
	DeviceSeed string          `yaml:"device_seed,omitempty" json:"-"`
	DeviceName string          `yaml:"device_name,omitempty" json:"-"`
	Networks   []NetworkConfig `yaml:"networks,omitempty" json:"-"`
	// RelayBudget bounds what this device relays for other members.
	RelayBudget RelayBudget `yaml:"relay_budget,omitempty" json:"relay_budget"`
	// Direct: optional ways this device makes direct paths to members.
	Direct DirectSettings `yaml:"direct,omitempty" json:"direct"`
	// BBRProfile: this device's outbound BBR profile for member connections
	// ("" = standard, conservative, aggressive).
	BBRProfile string `yaml:"bbr_profile,omitempty" json:"bbr_profile"`
	// MemberRelay: how this device sends over member relays and relays for
	// others: ""/forward (the default) or terminate (member_relay_terminate.go).
	MemberRelay string `yaml:"member_relay,omitempty" json:"member_relay"`
	// Offline: member networks are switched off as a whole. Networks are off
	// by their own switch (Enabled); this also holds back what a network this
	// device left still has to hand over (leave.go). Its relay connections
	// close once idle, about half a minute later. Set by the embedder and not
	// stored: the Load of a ControllerStore has to set it too, as every change
	// applies what Load returned.
	Offline bool `yaml:"-" json:"-"`
}

type NetworkConfig struct {
	Code       string           `yaml:"code,omitempty" json:"-"`
	NetworkID  string           `yaml:"network_id" json:"-"`
	Membership MembershipConfig `yaml:"membership" json:"-"`
	Name       string           `yaml:"name" json:"name"`
	Enabled    bool             `yaml:"enabled" json:"enabled"`
	AllowExit  bool             `yaml:"allow_exit,omitempty" json:"allow_exit"`
	AllowRelay bool             `yaml:"allow_relay,omitempty" json:"allow_relay"`
	// AllowExitLAN: as an exit, members' flows may also reach this host's
	// networks (private, CGNAT, ULA, the prefixes and routes it is on, its
	// gateways) and the host's own addresses (ExitTargetAllowedOn). Off by
	// default.
	AllowExitLAN bool `yaml:"allow_exit_lan,omitempty" json:"allow_exit_lan"`
	// DiscoveryOff: this device neither sends discovery datagrams (mDNS,
	// SSDP, subnet broadcasts) to the network's members nor takes theirs.
	DiscoveryOff bool `yaml:"discovery_off,omitempty" json:"discovery_off"`
	// Deleted: the user deleted the network after leaving it, but no member
	// has the leave yet (leave.go): it is listed no more, and goes once one
	// has it.
	Deleted bool `yaml:"deleted,omitempty" json:"-"`
	// Rejoin: the invite with which the user joins that network again: the
	// join starts once a member has the leave (rejoin.go).
	Rejoin  string      `yaml:"rejoin,omitempty" json:"-"`
	DERP    []string    `yaml:"derp,omitempty" json:"derp"`
	Exit    *ExitConfig `yaml:"exit,omitempty" json:"exit"`
	Members []Record    `yaml:"members,omitempty" json:"-"`
	// MemberPaths: this device's settings for its paths to each member (by device).
	MemberPaths map[string]MemberPathConfig `yaml:"member_paths,omitempty" json:"-"`
	// MemberCongestion: the congestion records of this device's pairs with
	// each member (by device; congestion.go).
	MemberCongestion map[string]PairCongestion `yaml:"member_congestion,omitempty" json:"-"`
}

type ExitConfig struct {
	Device   DeviceID       `yaml:"device" json:"device"`
	All      bool           `yaml:"all" json:"all"`
	Prefixes []netip.Prefix `yaml:"prefixes,omitempty" json:"prefixes"`
}

func (cfg Config) Clone() Config {
	cfg.Networks = slices.Clone(cfg.Networks)
	for index := range cfg.Networks {
		network := &cfg.Networks[index]
		network.DERP = slices.Clone(network.DERP)
		network.Members = slices.Clone(network.Members)
		network.Membership = network.Membership.clone()
		if network.MemberPaths != nil {
			paths := make(map[string]MemberPathConfig, len(network.MemberPaths))
			for device, cfg := range network.MemberPaths {
				paths[device] = cloneMemberPaths(cfg)
			}
			network.MemberPaths = paths
		}
		if network.MemberCongestion != nil {
			pairs := make(map[string]PairCongestion, len(network.MemberCongestion))
			for device, pair := range network.MemberCongestion {
				pairs[device] = pair.clone()
			}
			network.MemberCongestion = pairs
		}
		if network.Exit != nil {
			exit := *network.Exit
			exit.Prefixes = slices.Clone(exit.Prefixes)
			network.Exit = &exit
		}
	}
	return cfg
}

func ValidateConfig(cfg Config) error {
	_, err := validateConfig(cfg)
	return err
}

type restoredNetwork struct {
	id     Identity
	device DeviceID
	ledger *Membership
	state  MembershipConfig
}

func validateConfig(cfg Config) (map[string]restoredNetwork, error) {
	deleted := 0
	for _, network := range cfg.Networks {
		if network.hidden() {
			deleted++
		}
	}
	if deleted > maxDeleted || len(cfg.Networks)-deleted > 32 || (cfg.DeviceName != "" && !ValidateName(cfg.DeviceName)) {
		return nil, errors.New("invalid overlay device name or too many networks")
	}
	key, keyErr := deviceKey(cfg.DeviceSeed)
	if len(cfg.Networks) != 0 || cfg.DeviceSeed != "" {
		if keyErr != nil {
			return nil, keyErr
		}
	}
	if !congestion.ValidProfile(cfg.BBRProfile) {
		return nil, errors.New("unknown BBR profile")
	}
	if !validMemberRelay(cfg.MemberRelay) {
		return nil, errors.New("member relay must be forward or terminate")
	}
	derived := make(map[string]restoredNetwork)
	rooms := make(map[RoomID]bool)
	for _, network := range cfg.Networks {
		if !ValidateName(network.Name) || len(network.Members) > MaxMembers {
			return nil, errors.New("invalid network name or too many members")
		}
		if !ValidDERPPaths(network.DERP) {
			return nil, errors.New("invalid DERP paths")
		}
		room, err := parseNetworkID(network.NetworkID)
		if err != nil || network.Code != "" {
			return nil, fmt.Errorf("network %s: %w", network.Name, ErrMembershipInvalid)
		}
		ledger, state, err := restoreMembership(room, key, network.Membership)
		if err != nil {
			return nil, err
		}
		id := membershipIdentity(room, ledger.State().Settings.IPv4)
		if rooms[id.RoomID] {
			return nil, errors.New("network is already joined")
		}
		rooms[id.RoomID] = true
		if exit := network.Exit; exit != nil {
			if _, ok := parseDevice(exit.Device); !ok || exit.All == (len(exit.Prefixes) != 0) || len(exit.Prefixes) > 256 {
				return nil, errors.New("invalid member exit selection")
			}
			for _, prefix := range exit.Prefixes {
				if !prefix.IsValid() || prefix != prefix.Masked() || prefix.Addr().Is4In6() || prefix.Bits() == 0 {
					return nil, errors.New("invalid member exit prefix")
				}
			}
		}
		device, _ := MembershipDeviceID(key)
		derived[network.NetworkID] = restoredNetwork{id: id, device: device, ledger: ledger, state: state}
	}
	return derived, nil
}
