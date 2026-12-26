package mesh

import (
	"errors"
	"slices"
)

// The members have a device as one of theirs until they have its leave, and
// answer no join of a member with another invite. So a join to a network this
// device left and deleted waits until its leave was taken (leave.go): the old
// network stays, listed as waiting for admission, and becomes the join then.

// hidden: deleted, and not joined again: not listed.
func (network *NetworkConfig) hidden() bool { return network.Deleted && network.Rejoin == "" }

// hide keeps network index for its untold leave after the user deleted it,
// maxDeleted of them at most, or deletes it.
func (cfg *Config) hide(index int, untold bool) {
	kept := 0
	for other := range cfg.Networks {
		if other != index && cfg.Networks[other].hidden() {
			kept++
		}
	}
	if !untold || kept >= maxDeleted {
		cfg.Networks = slices.Delete(cfg.Networks, index, index+1)
		return
	}
	cfg.Networks[index].Deleted, cfg.Networks[index].Rejoin = true, ""
}

// joinAgain is the join Rejoin stands for, with the local settings made since.
func (network *NetworkConfig) joinAgain(deviceSeed string) (NetworkConfig, error) {
	invite, err := ParseInvite(network.Rejoin)
	if err != nil {
		return NetworkConfig{}, err
	}
	joined := joinNetwork(network.Rejoin, invite)
	joined.Enabled, joined.AllowExit, joined.AllowRelay = network.Enabled, network.AllowExit, network.AllowRelay
	joined.AllowExitLAN, joined.DiscoveryOff = network.AllowExitLAN, network.DiscoveryOff
	joined.DERP, joined.Exit = network.DERP, network.Exit
	return joined, joined.BindMembershipJoin(deviceSeed)
}

// rejoinLocked joins network id again if it is one the user deleted
// (controller.mu held): at once if a member has the leave.
func (controller *Controller) rejoinLocked(id, invite string) (bool, error) {
	untold := controller.manager != nil && controller.manager.leaveUntold(id)
	errKept := errors.New("kept")
	err := controller.edit(func(cfg *Config) error {
		index := networkIndex(*cfg, id)
		if index < 0 || !cfg.Networks[index].Deleted || cfg.Networks[index].Rejoin == invite {
			return errKept
		}
		again := cfg.Networks[index]
		if again.Rejoin == "" {
			// as a new network; its nodes still serve the leave
			again.Enabled, again.AllowExit, again.AllowRelay = true, false, false
			again.AllowExitLAN, again.DiscoveryOff, again.Exit, again.MemberPaths = false, false, nil, nil
		}
		again.Rejoin = invite
		network, err := again.joinAgain(cfg.DeviceSeed)
		if err != nil {
			return controlError(ControlInvalid, "invalid network configuration")
		}
		started := cfg.Clone()
		started.Networks[index] = network
		if untold {
			if err := ValidateRangeChange(*cfg, started); errors.Is(err, ErrRangeConflict) {
				return err
			}
			cfg.Networks[index] = again
			return nil
		}
		*cfg = started
		return nil
	})
	if errors.Is(err, errKept) {
		return false, nil
	}
	if errors.Is(err, ErrRangeConflict) {
		err = classifyControlError(err)
	}
	return err == nil, err
}

// dropRejoinLocked gives up a join that waits for the leave; the network is a
// deleted one again (controller.mu held).
func (controller *Controller) dropRejoinLocked(id string) (bool, error) {
	untold := controller.manager.leaveUntold(id)
	errKept := errors.New("kept")
	err := controller.edit(func(cfg *Config) error {
		index := networkIndex(*cfg, id)
		if index < 0 || cfg.Networks[index].Rejoin == "" {
			return errKept
		}
		cfg.hide(index, untold)
		return nil
	})
	if errors.Is(err, errKept) {
		return false, nil
	}
	return err == nil, err
}

// keptLocked: Apply goes on with the running network current for config; not
// for a deleted one that is joined again.
func (current *network) keptLocked(config NetworkConfig, device DeviceID) bool {
	return current.device == device && (!current.cfg.Deleted || config.Deleted)
}
