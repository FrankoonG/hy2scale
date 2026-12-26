package mesh

import (
	"errors"
	"slices"
	"strings"
	"sync"
	"time"
)

type ControlErrorKind uint8

const (
	ControlNotFound ControlErrorKind = iota + 1
	ControlForbidden
	ControlConflict
	ControlBadRequest
	ControlInvalid
	ControlUnavailable
	ControlStorage
)

type ControlError struct {
	Kind   ControlErrorKind
	Reason string
	cause  error
}

func (err *ControlError) Error() string { return err.Reason }
func (err *ControlError) Unwrap() error { return err.cause }

func controlError(kind ControlErrorKind, reason string) *ControlError {
	return &ControlError{Kind: kind, Reason: reason}
}

func classifyControlError(err error) error {
	switch {
	case errors.Is(err, ErrMembershipNotFound):
		return &ControlError{ControlNotFound, "network not found", err}
	case errors.Is(err, ErrRangeConflict):
		return &ControlError{ControlConflict, err.Error(), err}
	case errors.Is(err, ErrMembershipForbidden):
		return &ControlError{ControlForbidden, err.Error(), err}
	case errors.Is(err, ErrMembershipInvalid):
		return &ControlError{ControlInvalid, "invalid network configuration", err}
	default:
		return err
	}
}

// ControllerStore serializes a config load/save pair with asynchronous member
// persistence. Load and Save are called under Lock; Apply never is.
type ControllerStore struct {
	Lock sync.Locker
	Load func() Config
	Save func(Config) error
}

// Controller is the transport-independent network management surface. The
// embedder owns the manager's lifetime and installs its persistence callbacks.
type Controller struct {
	mu        sync.Mutex
	manager   *Manager
	store     ControllerStore
	apply     func(Config) error
	reconcile func()
}

// NewController uses manager.Apply if apply is nil. A custom apply must apply
// the config to the manager as well as any embedder-specific state.
func NewController(manager *Manager, store ControllerStore, apply func(Config) error, reconcile func()) *Controller {
	if apply == nil && manager != nil {
		apply = manager.Apply
	}
	if store.Lock == nil {
		store.Lock = &sync.Mutex{}
	}
	controller := &Controller{manager: manager, store: store, apply: apply, reconcile: reconcile}
	controller.persistPairs()
	controller.dropDeleted()
	return controller
}

func (controller *Controller) ready() error {
	if controller == nil || controller.manager == nil {
		return controlError(ControlUnavailable, "network manager unavailable")
	}
	return nil
}

func networkIndex(cfg Config, id string) int {
	return slices.IndexFunc(cfg.Networks, func(network NetworkConfig) bool { return id != "" && network.NetworkID == id })
}

func (controller *Controller) commit(checkRanges bool, edit func(*Config) error) (before, after Config, err error) {
	store := controller.store
	if store.Load == nil || store.Save == nil {
		return before, after, controlError(ControlStorage, "network storage unavailable")
	}
	store.Lock.Lock()
	defer store.Lock.Unlock()
	before = store.Load().Clone()
	after = before.Clone()
	if err = edit(&after); err != nil {
		return
	}
	if checkRanges {
		err = ValidateRangeChange(before, after)
	} else {
		err = ValidateConfig(after)
	}
	if errors.Is(err, ErrRangeConflict) {
		return before, after, classifyControlError(err)
	}
	if err != nil {
		return before, after, controlError(ControlInvalid, "invalid network configuration")
	}
	if err = store.Save(after.Clone()); err != nil {
		return before, after, controlError(ControlStorage, "could not save network configuration")
	}
	return
}

func (controller *Controller) edit(edit func(*Config) error) error {
	before, next, err := controller.commit(true, edit)
	if err != nil {
		return err
	}
	applyErr := controller.apply(next)
	if applyErr == nil {
		return nil
	}
	_, restored, restoreErr := controller.commit(false, func(target *Config) error {
		for index := range before.Networks {
			previous := &before.Networks[index]
			if current := networkIndex(*target, previous.NetworkID); current >= 0 {
				previous.Members = target.Networks[current].Members
				previous.Membership = target.Networks[current].Membership
			}
		}
		*target = before
		return nil
	})
	if restoreErr != nil || (!errors.Is(applyErr, ErrRangeConflict) && controller.apply(restored) != nil) {
		return controlError(ControlStorage, "could not apply or restore previous network configuration")
	}
	if errors.Is(applyErr, ErrRangeConflict) {
		return classifyControlError(applyErr)
	}
	return controlError(ControlStorage, "could not apply network configuration")
}

func (controller *Controller) add(build func(string) (NetworkConfig, error)) (string, error) {
	if err := controller.ready(); err != nil {
		return "", err
	}
	controller.mu.Lock()
	defer controller.mu.Unlock()
	return controller.addLocked(build)
}

func (controller *Controller) addLocked(build func(string) (NetworkConfig, error)) (string, error) {
	var id string
	err := controller.edit(func(cfg *Config) error {
		if cfg.DeviceSeed == "" {
			cfg.DeviceSeed = NewDeviceSeed()
		}
		network, err := build(cfg.DeviceSeed)
		if err != nil || network.BindMembershipJoin(cfg.DeviceSeed) != nil {
			return controlError(ControlInvalid, "invalid network configuration")
		}
		id = network.NetworkID
		if networkIndex(*cfg, id) >= 0 {
			return controlError(ControlConflict, "network already exists")
		}
		cfg.Networks = append(cfg.Networks, network)
		return nil
	})
	if err != nil {
		return "", err
	}
	return id, nil
}

func (controller *Controller) Create(name, ipv4Range string) (string, error) {
	return controller.add(func(seed string) (NetworkConfig, error) { return NewMembershipNetwork(seed, name, ipv4Range) })
}

// Join joins with an invite. It takes the place of a join to the same network
// made with another invite and never admitted.
func (controller *Controller) Join(invite string) (string, error) {
	invite = strings.TrimSpace(invite)
	if err := controller.ready(); err != nil {
		return "", err
	}
	controller.mu.Lock()
	defer controller.mu.Unlock()
	if parsed, err := ParseInvite(invite); err == nil && parsed.ValidAt(time.Now().UnixMilli()) {
		_, err := controller.dropUnadmittedLocked(parsed.NetworkID.String(), func(pending *JoinRequest) bool {
			return pending == nil || pending.Invite.ID() != parsed.ID()
		})
		if err == nil {
			err = controller.dropDeletedLocked(parsed.NetworkID.String())
		}
		if err != nil {
			return "", err
		}
	}
	return controller.addLocked(func(string) (NetworkConfig, error) { return JoinMembershipNetwork(invite) })
}

// dropUnadmittedLocked deletes network id when this device was never admitted
// to it (still waiting, or given up while it waited) and drop accepts its
// pending request (nil once given up); it reports whether it did
// (controller.mu held).
func (controller *Controller) dropUnadmittedLocked(id string, drop func(*JoinRequest) bool) (bool, error) {
	errKept := errors.New("kept")
	err := controller.edit(func(cfg *Config) error {
		index := networkIndex(*cfg, id)
		if index < 0 {
			return errKept
		}
		membership := &cfg.Networks[index].Membership
		if membership.PendingJoin == nil && (!membership.Left || len(membership.Entries) != 0) || !drop(membership.PendingJoin) {
			return errKept
		}
		cfg.Networks = slices.Delete(cfg.Networks, index, index+1)
		return nil
	})
	if errors.Is(err, errKept) {
		return false, nil
	}
	return err == nil, err
}

type NetworkPatch struct {
	Name, IPv4Range, MyIPv4        *string
	Enabled, AllowExit, AllowRelay *bool
	AllowExitLAN                   *bool
	DiscoveryOff                   *bool
	DERP                           *[]string
	Exit                           **ExitConfig
}

func (controller *Controller) Patch(id string, patch NetworkPatch) error {
	if err := controller.ready(); err != nil {
		return err
	}
	controller.mu.Lock()
	defer controller.mu.Unlock()
	shared := patch.Name != nil || patch.IPv4Range != nil
	local := patch.Enabled != nil || patch.AllowExit != nil || patch.AllowExitLAN != nil || patch.DiscoveryOff != nil || patch.AllowRelay != nil || patch.DERP != nil || patch.Exit != nil
	if patch.MyIPv4 != nil && (shared || local) {
		return controlError(ControlBadRequest, "my_ipv4 requires a separate PATCH request")
	}
	if shared && local {
		return controlError(ControlBadRequest, "shared and local network settings require separate PATCH requests")
	}
	if !local {
		store := controller.store
		if store.Load == nil {
			return controlError(ControlStorage, "network storage unavailable")
		}
		store.Lock.Lock()
		cfg := store.Load()
		index := networkIndex(cfg, id)
		found := index >= 0 && !cfg.Networks[index].Membership.Left
		store.Lock.Unlock()
		if !found {
			return controlError(ControlNotFound, "network not found")
		}
		if !shared && patch.MyIPv4 == nil {
			return nil
		}
		value := func(pointer *string) string {
			if pointer == nil {
				return ""
			}
			return *pointer
		}
		err := controller.manager.changeMembership(id, "settings", "", value(patch.Name), value(patch.IPv4Range), value(patch.MyIPv4))
		if err == nil && controller.reconcile != nil {
			controller.reconcile()
		}
		return classifyControlError(err)
	}
	return controller.edit(func(cfg *Config) error {
		index := networkIndex(*cfg, id)
		if index < 0 || cfg.Networks[index].Membership.Left {
			return controlError(ControlNotFound, "network not found")
		}
		network := &cfg.Networks[index]
		if patch.Enabled != nil {
			network.Enabled = *patch.Enabled
		}
		if patch.AllowExit != nil {
			network.AllowExit = *patch.AllowExit
		}
		if patch.AllowExitLAN != nil {
			network.AllowExitLAN = *patch.AllowExitLAN
		}
		if patch.DiscoveryOff != nil {
			network.DiscoveryOff = *patch.DiscoveryOff
		}
		if patch.AllowRelay != nil {
			network.AllowRelay = *patch.AllowRelay
		}
		if patch.DERP != nil {
			network.DERP = slices.Clone(*patch.DERP)
		}
		if patch.Exit != nil {
			network.Exit = *patch.Exit
		}
		return nil
	})
}

func (controller *Controller) Invite(id, expires string, approval bool) (string, error) {
	if err := controller.ready(); err != nil {
		return "", err
	}
	controller.mu.Lock()
	defer controller.mu.Unlock()
	result, err := controller.manager.IssueInviteWithApproval(id, expires, approval)
	return result, classifyControlError(err)
}

// RevokeInvite makes an unused invite unusable (Manager.RevokeInvite).
func (controller *Controller) RevokeInvite(id, token string) error {
	if err := controller.ready(); err != nil {
		return err
	}
	controller.mu.Lock()
	defer controller.mu.Unlock()
	return classifyControlError(controller.manager.RevokeInvite(id, token))
}

func (controller *Controller) List() ([]NetworkView, error) {
	if err := controller.ready(); err != nil {
		return nil, err
	}
	return controller.manager.List(), nil
}

func (controller *Controller) Admissions(id string) ([]PendingAdmission, error) {
	if err := controller.ready(); err != nil {
		return nil, err
	}
	controller.mu.Lock()
	defer controller.mu.Unlock()
	result, err := controller.manager.PendingAdmissions(id)
	return result, classifyControlError(err)
}

func (controller *Controller) ResolveAdmission(id, admission string, approve bool) error {
	if err := controller.ready(); err != nil {
		return err
	}
	controller.mu.Lock()
	defer controller.mu.Unlock()
	return classifyControlError(controller.manager.ResolveAdmission(id, admission, approve))
}

func (controller *Controller) Forget(id, device string) error {
	if err := controller.ready(); err != nil {
		return err
	}
	controller.mu.Lock()
	defer controller.mu.Unlock()
	err := controller.manager.ForgetMember(id, device)
	if err == nil {
		controller.pruneMemberPathsLocked(id)
	}
	return classifyControlError(err)
}

func (controller *Controller) Role(id, device, role string) error {
	return controller.change(id, "role", device, role)
}
func (controller *Controller) Remove(id, device string) error {
	return controller.change(id, "remove", device, "")
}
func (controller *Controller) Transfer(id, device string) error {
	return controller.change(id, "transfer", device, "")
}

// Leave leaves network id; for one this device is no member of any more, it
// deletes it. A leave no member has yet is still offered after that
// (NetworkConfig.Deleted).
func (controller *Controller) Leave(id string) error {
	if err := controller.ready(); err != nil {
		return err
	}
	controller.mu.Lock()
	defer controller.mu.Unlock()
	if dropped, err := controller.dropUnadmittedLocked(id, func(*JoinRequest) bool { return true }); dropped || err != nil {
		return err
	}
	for _, view := range controller.manager.List() {
		if view.ID == id && (view.State == "left" || view.State == "removed") {
			untold := controller.manager.leaveUntold(id)
			return controller.edit(func(cfg *Config) error {
				index := networkIndex(*cfg, id)
				if index < 0 {
					return controlError(ControlNotFound, "network not found")
				}
				deleted := 0
				for _, network := range cfg.Networks {
					if network.Deleted {
						deleted++
					}
				}
				if untold && deleted < maxDeleted {
					cfg.Networks[index].Deleted = true
					return nil
				}
				cfg.Networks = slices.Delete(cfg.Networks, index, index+1)
				return nil
			})
		}
	}
	err := controller.manager.ChangeMembership(id, "leave", "", "", "", "")
	if err == nil && controller.reconcile != nil {
		controller.reconcile()
	}
	return classifyControlError(err)
}

func (controller *Controller) change(id, kind, device, value string) error {
	if err := controller.ready(); err != nil {
		return err
	}
	controller.mu.Lock()
	defer controller.mu.Unlock()
	err := controller.manager.ChangeMembership(id, kind, device, value, "", "")
	if err == nil && kind == "leave" && controller.reconcile != nil {
		controller.reconcile()
	}
	if err == nil && kind == "remove" {
		controller.pruneMemberPathsLocked(id)
	}
	return classifyControlError(err)
}

// pruneMemberPathsLocked drops this device's path settings for devices that
// are no longer members of network id (controller.mu held).
func (controller *Controller) pruneMemberPathsLocked(id string) {
	current := controller.manager.networkByID(id)
	if current == nil {
		return
	}
	_ = controller.edit(func(target *Config) error {
		index := networkIndex(*target, id)
		if index < 0 {
			return nil
		}
		network := &target.Networks[index]
		current.mu.Lock()
		for device := range network.MemberPaths {
			if !current.memberLocked(DeviceID(device)) {
				delete(network.MemberPaths, device)
			}
		}
		for device := range network.MemberCongestion {
			if !current.memberLocked(DeviceID(device)) {
				delete(network.MemberCongestion, device)
			}
		}
		current.mu.Unlock()
		return nil
	})
}
