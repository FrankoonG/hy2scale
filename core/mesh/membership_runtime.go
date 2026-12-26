package mesh

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/netip"
	"slices"
	"time"
)

var (
	ErrMembershipForbidden = errors.New("membership operation forbidden")
	ErrMembershipInvalid   = errors.New("invalid membership request")
	ErrMembershipNotFound  = errors.New("network or member not found")
)

type MembershipConfig struct {
	RangeChangedAt  int64                 `yaml:"range_changed_at,omitempty"`
	Founder         DeviceID              `yaml:"founder"`
	Entries         []MembershipEntry     `yaml:"entries,omitempty"`
	Invite          string                `yaml:"invite,omitempty"`
	PendingJoin     *JoinRequest          `yaml:"pending_join,omitempty"`
	JoinAdmitter    DeviceID              `yaml:"join_admitter,omitempty"`
	JoinCandidate   *LobbyOffer           `yaml:"join_candidate,omitempty"`
	MyIPv4          netip.Addr            `yaml:"my_ipv4,omitempty"`
	Forgotten       []DeviceID            `yaml:"forgotten,omitempty"`
	Left            bool                  `yaml:"left,omitempty"`
	EpochSecret     GroupKey              `yaml:"epoch_secret,omitempty"`
	RecoveryLobbies []RecoveryLobby       `yaml:"recovery_lobbies,omitempty"`
	MailboxPairs    map[DeviceID][32]byte `yaml:"mailbox_pairs,omitempty"`
	IssuedInvites   []string              `yaml:"issued_invites,omitempty"`
}

func (state MembershipConfig) clone() MembershipConfig {
	if state.JoinCandidate != nil {
		candidate := *state.JoinCandidate
		state.JoinCandidate = &candidate
	}
	state.Entries = slices.Clone(state.Entries)
	for index := range state.Entries {
		state.Entries[index] = CloneMembershipEntry(state.Entries[index])
	}
	if state.PendingJoin != nil {
		pending := *state.PendingJoin
		pending.Invite.DERP = slices.Clone(pending.Invite.DERP)
		pending.Invite.DHTBootstrap = slices.Clone(pending.Invite.DHTBootstrap)
		if pending.Invite.Settings != nil {
			settings := *pending.Invite.Settings
			pending.Invite.Settings = &settings
		}
		pending.Invite.Signature = slices.Clone(pending.Invite.Signature)
		pending.PossessionProof = slices.Clone(pending.PossessionProof)
		pending.NewcomerSignature = slices.Clone(pending.NewcomerSignature)
		state.PendingJoin = &pending
	}
	state.Forgotten = slices.Clone(state.Forgotten)
	state.MailboxPairs = maps.Clone(state.MailboxPairs)
	state.RecoveryLobbies = slices.Clone(state.RecoveryLobbies)
	state.IssuedInvites = slices.Clone(state.IssuedInvites)
	return state
}

func parseNetworkID(value string) (RoomID, error) {
	var room RoomID
	if len(value) != hex.EncodedLen(len(room)) {
		return room, ErrMembershipInvalid
	}
	if _, err := hex.Decode(room[:], []byte(value)); err != nil || value != room.String() || room == (RoomID{}) {
		return RoomID{}, ErrMembershipInvalid
	}
	return room, nil
}

func membershipIdentity(room RoomID, prefix netip.Prefix) Identity {
	digest := sha256.Sum256(append([]byte(membershipDomain+"ula\x00"), room[:]...))
	var v6 [16]byte
	v6[0] = 0xfd
	copy(v6[1:6], digest[:5])
	return Identity{RoomID: room, IPv4: prefix, IPv6: netip.PrefixFrom(netip.AddrFrom16(v6), 48)}
}

func NewMembershipNetwork(deviceSeed, name, ipv4Range string) (NetworkConfig, error) {
	key, err := deviceKey(deviceSeed)
	if err != nil || !ValidateName(name) {
		return NetworkConfig{}, ErrMembershipInvalid
	}
	settings := MembershipSettings{Name: name}
	if ipv4Range != "" {
		settings.IPv4, err = netip.ParsePrefix(ipv4Range)
		if err != nil || !ValidMembershipSettings(&settings) {
			return NetworkConfig{}, ErrMembershipInvalid
		}
	}
	ledger, err := NewMembership(key, settings, time.Now())
	if err != nil {
		return NetworkConfig{}, err
	}
	state := ledger.State()
	epochSecret, err := ledger.EpochKey(key)
	if err != nil {
		return NetworkConfig{}, err
	}
	return NetworkConfig{NetworkID: state.NetworkID.String(), Name: name, Enabled: true,
		Membership: MembershipConfig{Founder: state.Founder, Entries: ledger.Entries(), EpochSecret: epochSecret}}, nil
}

func JoinMembershipNetwork(token string) (NetworkConfig, error) {
	invite, err := ParseInvite(token)
	if err != nil || !invite.ValidAt(time.Now().UnixMilli()) {
		return NetworkConfig{}, ErrMembershipInvalid
	}
	return joinNetwork(token, invite), nil
}

func joinNetwork(token string, invite Invite) NetworkConfig {
	id := invite.NetworkID.String()
	return NetworkConfig{NetworkID: id, Name: "joining-" + id[:12], Enabled: true,
		Membership: MembershipConfig{Founder: invite.Founder, Invite: token}}
}

func (config *NetworkConfig) BindMembershipJoin(deviceSeed string) error {
	if config.Membership.Invite == "" {
		return nil
	}
	room, err := parseNetworkID(config.NetworkID)
	if err != nil {
		return err
	}
	key, err := deviceKey(deviceSeed)
	if err != nil {
		return ErrMembershipInvalid
	}
	defer clear(key)
	_, state, err := restoreMembership(room, key, config.Membership)
	if err != nil {
		return err
	}
	config.Membership = state
	return nil
}

func restoreMembership(room RoomID, key ed25519.PrivateKey, state MembershipConfig) (*Membership, MembershipConfig, error) {
	device, err := MembershipDeviceID(key)
	if err != nil {
		return nil, state, ErrMembershipInvalid
	}
	if _, valid := parseDevice(state.Founder); !valid {
		return nil, state, ErrMembershipInvalid
	}
	ledger := EmptyMembership(room, state.Founder)
	if len(state.Entries) != 0 {
		ledger, err = ReplayMembership(room, state.Founder, state.Entries)
		if err != nil {
			return nil, state, fmt.Errorf("%w: invalid persisted membership log", ErrMembershipInvalid)
		}
	}
	if state.Invite != "" {
		request, signErr := SignJoin(state.Invite, key)
		if signErr != nil || state.PendingJoin != nil && state.PendingJoin.Invite.ID() != request.Invite.ID() {
			return nil, state, ErrMembershipInvalid
		}
		state.PendingJoin = &request
		state.JoinAdmitter = request.Invite.Issuer
	}
	if request := state.PendingJoin; request != nil {
		if request.Invite.NetworkID != room || request.Invite.Founder != state.Founder || request.Newcomer != device || request.Verify() != nil {
			return nil, state, ErrMembershipInvalid
		}
	} else if len(state.Entries) == 0 && !state.Left {
		return nil, state, ErrMembershipInvalid
	}
	projection := ledger.State()
	if state.Left || !projection.HasMember(device) {
		state.RecoveryLobbies = nil
	} else {
		state.RecoveryLobbies = pruneRecoveryLobbies(state.RecoveryLobbies, projection.Epoch.Number, time.Now())
	}
	if state.EpochSecret != (GroupKey{}) {
		if state.Left && projection.NeedsRotation && !projection.HasMember(device) && ValidateEpochKey(room, projection.Epoch.Number, projection.Epoch.Commitment, state.EpochSecret) {
			return ledger, state, nil
		}
		if !ledger.InstallEpochKey(key, projection.Epoch.Number, projection.Epoch.Commitment, state.EpochSecret) {
			return nil, state, fmt.Errorf("%w: invalid persisted epoch secret", ErrMembershipInvalid)
		}
	}
	return ledger, state, nil
}

// toldRemovedLocked: this device was told, by a signed entry it could not
// merge yet (it is behind on the epochs), that it was removed; it stays out
// of every lobby. A join in progress (invited again) clears it.
func (current *network) toldRemovedLocked() bool {
	if current.toldRemoved == nil {
		return false
	}
	if current.membershipState.PendingJoin != nil {
		current.toldRemoved = nil
		return false
	}
	return true
}

func (current *network) memberLocked(device DeviceID) bool {
	return current.membership != nil && current.roles[device] != "" && (device != current.device || !current.membershipState.Left)
}

// staysLocked: a member that no entry this device has removes, one it has not
// saved yet included: what device has open is closed at once.
func (current *network) staysLocked(device DeviceID) bool {
	return current.memberLocked(device) && current.membership.HasMember(device)
}

func (current *network) dataRoomLocked() Identity { return current.dataRoom }

func (current *network) greatestEpochLocked() uint64 {
	return current.membership.MaxEpoch()
}

func (current *network) lobbyEnabledLocked() bool {
	if current.membershipState.Left {
		return !current.offline && len(current.membership.Entries()) != 0
	}
	_, departed := current.membership.departure(current.device)
	return current.wantedEnabled && !departed && !current.toldRemovedLocked()
}

func (current *network) lobbyHintsLocked() []string {
	if pending := current.membershipState.PendingJoin; pending != nil {
		return slices.Clone(pending.Invite.DERP)
	}
	return nil
}

func (manager *Manager) refreshMembershipLocked(current *network) {
	if current.ctx.Err() != nil {
		return
	}
	current.membershipRevision++
	current.refreshDirectoryPolicyLocked()
	state := current.membership.State()
	current.updateRecoveryLobbiesLocked(state, time.Now())
	pruneMailboxPairs(&current.membershipState, state, current.device)
	if state.NeedsRotation || state.Epoch.Commitment != current.membershipDurableEpoch || !state.HasMember(current.device) {
		current.setDataEpochLocked(Identity{})
	}
	if !current.membershipSaving {
		current.membershipSaving = true
		manager.membershipWrites.Go(func() { manager.saveMembershipLoop(current) })
	}
}

func (manager *Manager) deriveMembershipLocked(current *network) {
	current.refreshDirectoryPolicyLocked()
	if current.membershipRevision != current.membershipSaved {
		manager.refreshRangeClaimLocked(current)
		if current.membershipStoppingEpoch || !current.wantedEnabled || current.rangeConflict != "" {
			current.setDataEpochLocked(Identity{})
		} else {
			current.setDataEpochLocked(current.dataRoom)
		}
		return
	}
	state := current.membership.State()
	current.roles, current.creator = state.Members, state.Owner
	current.membershipEvents = current.membership.Events()
	if state.HasMember(current.device) {
		current.membershipState.PendingJoin = nil
		current.membershipState.Invite = ""
		current.membershipState.JoinAdmitter = ""
		current.membershipState.JoinCandidate = nil
	}
	if state.Settings.Name != "" {
		current.cfg.Name, current.id.IPv4 = state.Settings.Name, state.Settings.IPv4
	}
	order := current.membership.JoinOrder()
	current.id.ipv4Order = &order
	manager.refreshRangeClaimLocked(current)
	var wire Identity
	if current.ctx.Err() == nil && current.wantedEnabled && current.rangeConflict == "" && current.memberLocked(current.device) && !state.NeedsRotation &&
		!current.membershipStoppingEpoch && !current.membershipSaveFailed && state.Epoch.Commitment == current.membershipDurableEpoch {
		if key, err := current.membership.EpochKey(current.key); err == nil {
			wire.RoomID = RoomID(MembershipDerive("data-room", state.NetworkID, key[:]))
			wire.auth = MembershipDerive("data-auth", state.NetworkID, key[:])
			wire.frame = MembershipDerive("data-frame", state.NetworkID, key[:])
			clear(key[:])
		}
	}
	current.setDataEpochLocked(wire)
}

func (current *network) setDataEpochLocked(wire Identity) {
	if current.dataEpochCtx == nil || current.dataRoom != wire {
		if current.stopDataEpoch != nil {
			current.stopDataEpoch()
		}
		current.dataRoom = wire
		current.dataEpochCtx, current.stopDataEpoch = context.WithCancel(current.ctx)
	}
	current.cfg.Enabled = wire.RoomID != (RoomID{})
	current.refreshPermissionsLocked()
}

func (current *network) refreshMembershipSelfLocked() {
	if current.memberLocked(current.device) {
		current.clock = current.clock.Tick(time.Now(), Stamp{})
		current.mergeLocked(current.id.selfRecord(current.key, current.records[current.device], current.deviceName,
			current.cfg.AllowExit, current.cfg.AllowRelay, current.clock))
		current.refreshSelfIPv4Locked(current.membershipState.MyIPv4)
	}
}

func (current *network) refreshPermissionsLocked() {
	// Exit flows last while this device offers the exit, across epochs: a
	// rotation (every join and removal) must not cut every flow through it.
	// New flows still need the device enabled and the peer a current member
	// (serveFlowRequest); a removed member's connections and relay streams
	// are closed when it is removed.
	if current.cfg.AllowExit {
		if current.exitCtx == nil || current.exitCtx.Err() != nil {
			current.exitCtx, current.stopExit = context.WithCancel(current.ctx)
		}
	} else if current.exitCtx != nil {
		current.stopExit()
		current.exitCtx, current.stopExit = nil, nil
	}
	// relayed streams last across epochs too: each ends when its origin,
	// previous or next member is removed (whileMembers)
	if (current.cfg.Enabled || current.betweenEpochsLocked()) && current.cfg.AllowRelay {
		if current.relayCtx == nil || current.relayCtx.Err() != nil {
			current.relayCtx, current.stopRelay = context.WithCancel(current.ctx)
		}
	} else if current.relayCtx != nil {
		current.stopRelay()
		current.relayCtx, current.stopRelay = nil, nil
	}
}

func (manager *Manager) SetMembershipSaver(save func(string, MembershipConfig) error) {
	manager.membershipSaverMu.Lock()
	defer manager.membershipSaverMu.Unlock()
	manager.membershipSaver = save
}

func (manager *Manager) writeMembership(id string, state MembershipConfig) error {
	manager.membershipSaverMu.RLock()
	save := manager.membershipSaver
	manager.membershipSaverMu.RUnlock()
	if save == nil {
		return errors.New("membership persistence unavailable")
	}
	return save(id, state)
}

func (current *network) persistentMembershipLocked() MembershipConfig {
	state := current.membershipState.clone()
	state.Entries = current.membership.Entries()
	projection := current.membership.State()
	state.RecoveryLobbies = pruneRecoveryLobbies(state.RecoveryLobbies, projection.Epoch.Number, time.Now())
	if key, err := current.membership.StoredEpochKey(current.key); err == nil {
		state.EpochSecret = key
	} else if !state.Left || !projection.NeedsRotation || !ValidateEpochKey(projection.NetworkID, projection.Epoch.Number, projection.Epoch.Commitment, state.EpochSecret) {
		state.EpochSecret = GroupKey{}
	}
	pruneMailboxPairs(&state, projection, current.device)
	return state
}

func pruneMailboxPairs(local *MembershipConfig, projection MembershipState, self DeviceID) {
	if local.Left || !projection.HasMember(self) {
		local.MailboxPairs = nil
		return
	}
	maps.DeleteFunc(local.MailboxPairs, func(peer DeviceID, _ [32]byte) bool {
		return !projection.HasMember(peer)
	})
}

func (manager *Manager) saveMembershipLoop(current *network) {
	for {
		current.membershipIO.Lock()
		current.mu.Lock()
		revision := current.membershipRevision
		if revision == current.membershipSaved {
			current.membershipSaving = false
			current.mu.Unlock()
			current.membershipIO.Unlock()
			return
		}
		state, id := current.persistentMembershipLocked(), current.id.RoomID.String()
		projection := current.membership.State()
		epoch := projection.Epoch.Commitment
		if projection.HasMember(current.device) {
			state.PendingJoin, state.JoinAdmitter = nil, ""
			state.JoinCandidate = nil
			state.Invite = ""
			state.RangeChangedAt = manager.projectedRangePriorityLocked(current, projection.Settings, state.RangeChangedAt)
		}
		current.mu.Unlock()
		err := manager.writeMembership(id, state)
		current.mu.Lock()
		if err == nil {
			current.membershipSaved = revision
			current.membershipDurableEpoch = epoch
			current.membershipSaveFailed = false
			current.membershipState.RangeChangedAt = state.RangeChangedAt
			if revision == current.membershipRevision {
				manager.deriveMembershipLocked(current)
				current.refreshMembershipSelfLocked()
			}
		} else {
			if !current.membershipSaveFailed {
				log.Printf("[overlay] could not persist membership revision for %s: %v", id, err)
			}
			current.membershipSaveFailed = true
			current.setDataEpochLocked(Identity{})
		}
		current.mu.Unlock()
		current.membershipIO.Unlock()
		if err != nil {
			if current.ctx.Err() != nil {
				return
			}
			select {
			case <-current.ctx.Done():
			case <-time.After(time.Second):
			}
		}
	}
}

func (manager *Manager) membershipNetwork(id string) (*network, error) {
	room, err := parseNetworkID(id)
	if err != nil {
		return nil, ErrMembershipNotFound
	}
	manager.mu.Lock()
	defer manager.mu.Unlock()
	current := manager.networks[room]
	if current == nil {
		return nil, ErrMembershipNotFound
	}
	return current, nil
}

func (manager *Manager) IssueInvite(id, expires string) (string, error) {
	return manager.IssueInviteWithApproval(id, expires, false)
}

func (manager *Manager) IssueInviteWithApproval(id, expires string, requiresApproval bool) (string, error) {
	now := time.Now()
	var until time.Time
	switch expires {
	case "1h":
		until = now.Add(time.Hour)
	case "", "24h":
		until = now.Add(24 * time.Hour)
	case "7d":
		until = now.Add(168 * time.Hour)
	case "never":
		until = time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)
	default:
		return "", ErrMembershipInvalid
	}
	var token string
	err := manager.editMembership(id, func(current *network, local *MembershipConfig, ledger *Membership) (bool, error) {
		if !ledger.State().Members[current.device].Allows(MembershipJoin) {
			return false, ErrMembershipForbidden
		}
		local.IssuedInvites = slices.DeleteFunc(local.IssuedInvites, func(candidate string) bool {
			invite, err := ParseInvite(candidate)
			return err != nil || !invite.ValidAt(now.UnixMilli()) || ledger.InviteSpent(invite)
		})
		if len(local.IssuedInvites) >= 32 {
			return false, errors.New("too many outstanding invitations")
		}
		var err error
		var bootstrap []netip.AddrPort
		if public := manager.publicLanes.Load(); current.publicEnabledLocked() && public != nil && public.dhtEndpoint() != "" {
			if directory := public.directory.Load(); directory != nil {
				bootstrap = dhtBootstrapHints(directory.RoutingTable(), directory.usable)
			}
		}
		token, err = ledger.issueInvite(current.key, current.cfg.DERP, bootstrap, current.lanesInUse, now, until, requiresApproval)
		if err != nil {
			return false, err
		}
		local.IssuedInvites = append(local.IssuedInvites, token)
		return true, nil
	})
	if err != nil {
		return "", err
	}
	return token, nil
}

// RevokeInvite makes an unused invite of network id unusable: a revoke entry
// spends it in the membership (its issuer, the creator or an admin), and the
// issuer stops serving it.
func (manager *Manager) RevokeInvite(id, token string) error {
	invite, err := ParseInvite(token)
	if err != nil {
		return ErrMembershipInvalid
	}
	return manager.editMembership(id, func(current *network, local *MembershipConfig, ledger *Membership) (bool, error) {
		local.IssuedInvites = slices.DeleteFunc(local.IssuedInvites, func(candidate string) bool {
			other, err := ParseInvite(candidate)
			return err == nil && other.PossessionKey == invite.PossessionKey
		})
		if ledger.InviteSpent(invite) {
			return true, nil
		}
		state := ledger.State()
		role := state.Members[current.device]
		if invite.NetworkID != state.NetworkID || (invite.Issuer != current.device && role != RoleCreator && role != RoleAdmin) {
			return false, ErrMembershipForbidden
		}
		if _, err := ledger.RevokeInvite(current.key, invite, time.Now()); err != nil {
			return false, err
		}
		return true, nil
	})
}

func (manager *Manager) editMembership(id string, edit func(*network, *MembershipConfig, *Membership) (bool, error)) error {
	manager.rangeTxnMu.Lock()
	defer manager.rangeTxnMu.Unlock()
	current, err := manager.membershipNetwork(id)
	if err != nil {
		return err
	}
	current.membershipIO.Lock()
	defer current.membershipIO.Unlock()
	current.mu.Lock()
	if current.ctx.Err() != nil || current.membershipState.Left {
		current.mu.Unlock()
		return ErrMembershipNotFound
	}
	if current.membershipRevision != current.membershipSaved {
		current.mu.Unlock()
		return errors.New("membership persistence pending")
	}
	beforeRevision := current.membershipRevision
	state := current.persistentMembershipLocked()
	ledger := EmptyMembership(current.id.RoomID, state.Founder)
	if len(state.Entries) != 0 {
		ledger, err = ReplayMembership(current.id.RoomID, state.Founder, state.Entries)
		if err != nil {
			current.mu.Unlock()
			return err
		}
		projection := ledger.State()
		if state.EpochSecret != (GroupKey{}) {
			ledger.InstallEpochKey(current.key, projection.Epoch.Number, projection.Epoch.Commitment, state.EpochSecret)
		}
	}
	changed, err := edit(current, &state, ledger)
	if err != nil || !changed {
		current.mu.Unlock()
		return err
	}
	projected := ledger.State()
	pruneMailboxPairs(&state, projected, current.device)
	if state.Left || !projected.HasMember(current.device) {
		state.RecoveryLobbies = nil
	}
	if projected.HasMember(current.device) {
		state.RangeChangedAt = manager.projectedRangePriorityLocked(current, projected.Settings, state.RangeChangedAt)
	}
	if state.Left || projected.NeedsRotation || projected.Epoch.Commitment != current.membershipDurableEpoch {
		current.membershipStoppingEpoch = true
		manager.deriveMembershipLocked(current)
	}
	current.mu.Unlock()
	state.Entries = ledger.Entries()
	if key, keyErr := ledger.StoredEpochKey(current.key); keyErr == nil {
		state.EpochSecret = key
	} else if !state.Left || !projected.NeedsRotation || !ValidateEpochKey(projected.NetworkID, projected.Epoch.Number, projected.Epoch.Commitment, state.EpochSecret) {
		state.EpochSecret = GroupKey{}
	}
	err = manager.writeMembership(id, state.clone())
	current.mu.Lock()
	defer current.mu.Unlock()
	current.membershipStoppingEpoch = false
	if err != nil {
		manager.deriveMembershipLocked(current)
		return err
	}
	if current.membershipRevision != beforeRevision {
		// pairs made while this was being saved
		for peer, secret := range current.membershipState.MailboxPairs {
			if _, known := state.MailboxPairs[peer]; !known && projected.HasMember(peer) && projected.HasMember(current.device) {
				if state.MailboxPairs == nil {
					state.MailboxPairs = make(map[DeviceID][32]byte)
				}
				state.MailboxPairs[peer] = secret
			}
		}
	}
	current.membershipState = state
	for _, device := range state.Forgotten {
		if _, found := current.records[device]; found {
			delete(current.records, device)
			current.revision++
		}
	}
	if current.membershipRevision != beforeRevision {
		if err := current.membership.Merge(state.Entries); err != nil {
			manager.refreshMembershipLocked(current)
			return err
		}
		if state.EpochSecret != (GroupKey{}) {
			// made with the epoch, by this device alone: the entries do not
			// carry it (refused if the merge led to another epoch)
			current.membership.InstallEpochKey(current.key, projected.Epoch.Number, projected.Epoch.Commitment, state.EpochSecret)
		}
		manager.refreshMembershipLocked(current)
		return nil
	}
	current.membership = ledger
	current.updateRecoveryLobbiesLocked(projected, time.Now())
	current.membershipDurableEpoch = ledger.State().Epoch.Commitment
	manager.deriveMembershipLocked(current)
	current.refreshMembershipSelfLocked()
	current.membershipRevision++
	current.membershipSaved = current.membershipRevision
	return nil
}

func (manager *Manager) ChangeMembership(id, kind, device, value, ipv4Range, myIPv4 string) error {
	return manager.changeMembership(id, kind, device, value, ipv4Range, myIPv4)
}

func (manager *Manager) changeMembership(id, kind, device, value, ipv4Range, myIPv4 string) error {
	return manager.editMembership(id, func(current *network, local *MembershipConfig, ledger *Membership) (bool, error) {
		projection := ledger.State()
		role := projection.Members[current.device]
		if kind == "leave" {
			if role == RoleCreator && len(projection.Members) > 1 {
				return false, fmt.Errorf("%w: transfer ownership before leaving", ErrMembershipForbidden)
			}
			if role == RoleAdmin || role == RoleMember {
				if _, err := ledger.Append(current.key, MembershipChange{Kind: MembershipLeave, Target: current.device}, time.Now()); err != nil {
					return false, fmt.Errorf("%w: %v", ErrMembershipForbidden, err)
				}
			}
			local.Left, local.PendingJoin, local.Invite, local.JoinAdmitter = true, nil, "", ""
			local.JoinCandidate = nil
			return true, nil
		}
		if role == "" {
			return false, ErrMembershipForbidden
		}
		var change MembershipChange
		var localChanged bool
		switch kind {
		case "settings":
			settings := projection.Settings
			if value != "" {
				settings.Name = value
			}
			if ipv4Range != "" {
				prefix, err := netip.ParsePrefix(ipv4Range)
				if err != nil {
					return false, ErrMembershipInvalid
				}
				settings.IPv4 = prefix
			}
			if !ValidMembershipSettings(&settings) {
				return false, ErrMembershipInvalid
			}
			if myIPv4 != "" {
				wanted, err := netip.ParseAddr(myIPv4)
				if err != nil || !(Identity{IPv4: settings.IPv4}).usableMemberIPv4(wanted) {
					return false, ErrMembershipInvalid
				}
				localChanged, local.MyIPv4 = local.MyIPv4 != wanted, wanted
			}
			if settings == projection.Settings {
				return localChanged, nil
			}
			if err := manager.checkRangeSettings(current, settings); err != nil {
				return false, err
			}
			change = MembershipChange{Kind: MembershipSettingsChange, Settings: &settings}
		case "role", "transfer", "remove":
			if _, valid := parseDevice(device); !valid {
				return false, ErrMembershipInvalid
			}
			if !projection.HasMember(device) {
				return false, ErrMembershipNotFound
			}
			change = MembershipChange{Kind: MembershipKind(kind), Target: device}
			if kind == "role" {
				change.Role = MembershipRole(value)
				if change.Role != RoleMember && change.Role != RoleAdmin {
					return false, ErrMembershipInvalid
				}
			}
		default:
			return false, ErrMembershipInvalid
		}
		if _, err := ledger.Append(current.key, change, time.Now()); err != nil {
			return false, fmt.Errorf("%w: %v", ErrMembershipForbidden, err)
		}
		return true, nil
	})
}

func (manager *Manager) ForgetMember(id, device string) error {
	if _, valid := parseDevice(device); !valid {
		return ErrMembershipInvalid
	}
	return manager.editMembership(id, func(current *network, local *MembershipConfig, _ *Membership) (bool, error) {
		if device == current.device {
			return false, ErrMembershipForbidden
		}
		if _, live := current.peerLocked(device, ""); !live.seen.IsZero() {
			return false, fmt.Errorf("%w: cannot forget an online member", ErrMembershipForbidden)
		}
		if slices.Contains(local.Forgotten, device) {
			return false, nil
		}
		if current.roles[device] == "" && current.records[device].Device == "" {
			return false, ErrMembershipNotFound
		}
		local.Forgotten = append(local.Forgotten, device)
		return true, nil
	})
}
