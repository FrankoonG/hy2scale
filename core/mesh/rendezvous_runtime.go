package mesh

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"time"
)

func (current *network) publicEnabledLocked() bool {
	if current.membership == nil || current.membershipState.Left || current.toldRemovedLocked() {
		return false
	}
	if _, departed := current.membership.departure(current.device); departed {
		return false
	}
	// Public rendezvous is a device setting (the catalog's NeverPublic and its
	// lanes), so every network uses it. Settings.PublicDisabled, still found in
	// old signed memberships and invites, is ignored.
	return true
}

func (current *network) rendezvousScopesLocked(now time.Time) []RendezvousScope {
	if current.membership == nil || !current.lobbyEnabledLocked() {
		return nil
	}
	state := current.membership.State()
	if pending := current.membershipState.PendingJoin; pending != nil && !state.HasMember(current.device) {
		var scopes []RendezvousScope
		if invite, secret, err := InviteAdmission(current.membershipState.Invite); err == nil && invite.ValidAt(now.UnixMilli()) {
			scopes = append(scopes, AdmissionRendezvous(invite, secret, invite.Issuer))
		}
		if candidate := current.membershipState.JoinCandidate; candidate != nil && current.membershipRevision == current.membershipSaved &&
			candidate.Entry != (MembershipHash{}) && ValidateEpochKey(state.NetworkID, candidate.Number, candidate.Commitment, candidate.Key) {
			scopes = append(scopes, EpochRendezvous(state.NetworkID, candidate.Number, candidate.Key))
			if candidate.AdmissionPair != ([32]byte{}) {
				issuer := pending.Invite.Issuer
				scopes = append(scopes, MailboxRendezvous(state.NetworkID, issuer, issuer, candidate.AdmissionPair))
			}
		}
		return scopes
	}
	var scopes []RendezvousScope
	if key, err := current.membership.StoredEpochKey(current.key); err == nil {
		scopes = append(scopes, EpochRendezvous(state.NetworkID, state.Epoch.Number, key))
	} else if key := current.membershipState.EpochSecret; current.membershipState.Left && state.NeedsRotation && ValidateEpochKey(state.NetworkID, state.Epoch.Number, state.Epoch.Commitment, key) {
		return []RendezvousScope{EpochRendezvous(state.NetworkID, state.Epoch.Number, key)}
	}
	if state.HasMember(current.device) && !current.membershipState.Left {
		for _, lobby := range current.membershipState.RecoveryLobbies {
			if lobby.Room != current.membershipLobbyScope.Room && lobby.retained(state.Epoch.Number, now) {
				scopes = append(scopes, lobby.scope())
			}
		}
	}
	for peer, secret := range current.membershipState.MailboxPairs {
		if !state.HasMember(peer) || !state.HasMember(current.device) {
			continue
		}
		for _, receiver := range []DeviceID{current.device, peer} {
			scope := MailboxRendezvous(state.NetworkID, receiver, peer, secret)
			scope.Listen = receiver == current.device
			scopes = append(scopes, scope)
		}
	}
	if LobbyCanAdmit(state, current.device) && !current.membershipState.Left {
		for _, token := range current.membershipState.IssuedInvites {
			if invite, secret, err := InviteAdmission(token); err == nil && invite.ValidAt(now.UnixMilli()) &&
				(!current.membership.InviteSpent(invite) || current.membershipRevision != current.membershipSaved) {
				scopes = append(scopes, AdmissionRendezvous(invite, secret, ""))
			}
		}
	}
	return scopes
}

func (current *network) admissionRecoveryLocked(scope RendezvousScope) bool {
	candidate := current.membershipState.JoinCandidate
	if scope.Invite != (MembershipHash{}) || candidate == nil {
		return false
	}
	state := current.membership.State()
	if scope.Mailbox {
		issuer := current.membershipState.JoinAdmitter
		return issuer != "" && candidate.AdmissionPair != ([32]byte{}) && scope.Peer == issuer &&
			scope.Room == MailboxRendezvous(state.NetworkID, issuer, issuer, candidate.AdmissionPair).Room
	}
	return scope.Epoch == candidate.Number && scope.Room == EpochRendezvous(state.NetworkID, candidate.Number, candidate.Key).Room
}

// PendingAdmission is the local view of a device waiting for approval: one per
// device and invite, however many sessions the two devices have. ID is the same
// on both devices and does not change; SAS is the code of one of the sessions,
// the same one on both.
type PendingAdmission struct {
	ID     string   `json:"id"`
	Device DeviceID `json:"device"`
	SAS    string   `json:"sas"`
}

type liveAdmission struct {
	PendingAdmission
	invite   Invite
	seen     time.Time // last request
	decision int       // 0: none yet, 1: approved, -1: denied; for every session
	decided  time.Time
	incoming bool
	shown    string // the session SAS is of
	shownAt  time.Time
	sessions []admissionSession
}

type admissionSession struct{ name, sas string }

// admissionSessionName: the first 8 bytes of the session's id, in hex. It only
// tells apart the sessions of one device.
func admissionSessionName(session *Session) string {
	id := session.ID()
	return hex.EncodeToString(id[:8])
}

const (
	admissionLimit    = 64
	admissionSessions = 16
	// admissionForget: a device that stopped asking is no longer listed after
	// lobbyTransferIdle, but back within this long it has the same code
	admissionForget = 5 * time.Minute
	// admissionDecisionKeep: an approval outlives the device's last request by
	// this long, a denial the moment it was made: neither a new session nor a
	// short absence asks again, and a device denied by mistake can ask later
	admissionDecisionKeep = 10 * time.Minute
	// admissionCodeLife: the newcomer then shows a newer session's code (the
	// other side follows), so one that leaked is not good for as long as a
	// device waits
	admissionCodeLife = 15 * time.Minute
)

// admissionID names the admission of newcomer by invite, on both devices.
func admissionID(newcomer DeviceID, invite MembershipHash) string {
	sum := sha256.Sum256(fmt.Appendf(nil, "hy2scale admission\x00%s\x00%x", newcomer, invite))
	return hex.EncodeToString(sum[:])
}

func (item *liveAdmission) expired(now time.Time) bool {
	switch {
	case item.decision > 0:
		return now.Sub(item.seen) > admissionDecisionKeep
	case item.decision < 0:
		return now.Sub(item.decided) > admissionDecisionKeep
	}
	return now.Sub(item.seen) > admissionForget
}

// waits: the device asks now and nothing is decided.
func (item *liveAdmission) waits(now time.Time) bool {
	return item.decision == 0 && now.Sub(item.seen) <= lobbyTransferIdle
}

// makeAdmissionRoomLocked makes room for another admission when admissionLimit
// are held, in the place of the longest denied one or, with none, of the one
// longest without a request; false: every one waits or is approved.
func (current *network) makeAdmissionRoomLocked(now time.Time) bool {
	if len(current.lobby.approvals) < admissionLimit {
		return true
	}
	var last *liveAdmission
	for _, item := range current.lobby.approvals {
		if item.decision > 0 || item.waits(now) {
			continue
		}
		if last == nil || item.decision < last.decision ||
			item.decision == last.decision && (item.decision < 0 && item.decided.Before(last.decided) || item.decision == 0 && item.seen.Before(last.seen)) {
			last = item
		}
	}
	if last == nil {
		return false
	}
	delete(current.lobby.approvals, last.ID)
	return true
}

// expireAdmissionsLocked forgets those past their time and those of an invite
// that lets nobody in any more (used, revoked or over).
func (current *network) expireAdmissionsLocked(now time.Time) {
	for id, item := range current.lobby.approvals {
		if item.expired(now) || item.incoming && (!item.invite.ValidAt(now.UnixMilli()) || current.membership.InviteSpent(item.invite)) {
			delete(current.lobby.approvals, id)
		}
	}
}

// show displays the code of the session so named, if it is one of this
// admission's.
func (item *liveAdmission) show(name string, now time.Time) bool {
	for _, session := range item.sessions {
		if session.name == name {
			if item.shown != name {
				item.shown, item.SAS, item.shownAt = name, session.sas, now
			}
			return true
		}
	}
	return false
}

// observe records a session the admission is asked in. The first one is shown,
// by the newcomer for admissionCodeLife, then a later one.
func (item *liveAdmission) observe(session *Session, now time.Time) {
	name := admissionSessionName(session)
	defer func() {
		if item.shown == "" || !item.incoming && now.Sub(item.shownAt) > admissionCodeLife {
			item.show(name, now)
		}
	}()
	for _, known := range item.sessions {
		if known.name == name {
			return
		}
	}
	if len(item.sessions) >= admissionSessions {
		oldest := 0
		if item.sessions[0].name == item.shown {
			oldest = 1
		}
		item.sessions = slices.Delete(item.sessions, oldest, oldest+1)
	}
	item.sessions = append(item.sessions, admissionSession{name: name, sas: session.SAS()})
}

func (manager *Manager) PendingAdmissions(id string) ([]PendingAdmission, error) {
	current, err := manager.membershipNetwork(id)
	if err != nil {
		return nil, err
	}
	current.mu.Lock()
	defer current.mu.Unlock()
	result := make([]PendingAdmission, 0)
	now := time.Now()
	for _, item := range current.lobby.approvals {
		if !item.incoming && current.membershipState.PendingJoin == nil {
			continue // joined or left
		}
		if item.waits(now) {
			result = append(result, item.PendingAdmission)
		}
	}
	slices.SortFunc(result, func(left, right PendingAdmission) int {
		if left.ID < right.ID {
			return -1
		}
		if left.ID > right.ID {
			return 1
		}
		return 0
	})
	return result, nil
}

func (manager *Manager) ResolveAdmission(id, admissionID string, approve bool) error {
	current, err := manager.membershipNetwork(id)
	if err != nil {
		return err
	}
	current.mu.Lock()
	defer current.mu.Unlock()
	item, now := current.lobby.approvals[admissionID], time.Now()
	if item == nil || !item.incoming || !item.waits(now) {
		return ErrMembershipNotFound
	}
	if !LobbyCanAdmit(current.membership.State(), current.device) || current.membershipState.Left {
		return ErrMembershipForbidden
	}
	item.decision, item.decided = -1, now
	if approve {
		item.decision = 1
	}
	return nil
}

func (current *network) pairForLobbyLocked(peer DeviceID) (secret [32]byte, generated bool) {
	secret = current.membershipState.MailboxPairs[peer]
	if secret != ([32]byte{}) || current.device >= peer {
		return secret, false
	}
	rand.Read(secret[:])
	current.setPairLocked(peer, secret)
	return secret, true
}

func (current *network) setPairLocked(peer DeviceID, secret [32]byte) {
	if current.membershipState.MailboxPairs == nil {
		current.membershipState.MailboxPairs = make(map[DeviceID][32]byte)
	}
	current.membershipState.MailboxPairs[peer] = secret
}
