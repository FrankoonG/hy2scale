package overlay

import (
	"slices"
	"time"
)

// The states of an invite this device made.
const (
	InviteUnused  = "unused"
	InviteUsed    = "used"
	InviteExpired = "expired"
	InviteRevoked = "revoked"
)

// InviteRecord is an invite this device made and what became of it.
type InviteRecord struct {
	ID               string    `json:"id"`
	State            string    `json:"state"`
	IssuedAt         time.Time `json:"issued_at"`
	ExpiresAt        time.Time `json:"expires_at"`
	RequiresApproval bool      `json:"requires_approval"`
	// Token: the invite itself, of an unused one only (to copy it again).
	Token string `json:"invite,omitempty"`
	// At: when it was used or revoked. Device: who joined with it.
	At     *time.Time `json:"at,omitempty"`
	Device DeviceID   `json:"device,omitempty"`
}

// InviteRecords lists the invites self made in a network, newest first:
// the ones handed out and still kept, and those the membership's history
// tells were used or revoked.
func InviteRecords(self DeviceID, state MembershipConfig, now time.Time) []InviteRecord {
	out := []InviteRecord{}
	seen := map[DeviceID]bool{}
	add := func(invite Invite, status, token string, at int64, device DeviceID) {
		if invite.Issuer != self || seen[invite.PossessionKey] {
			return
		}
		seen[invite.PossessionKey] = true
		record := InviteRecord{ID: invite.ID().String(), State: status, Token: token, Device: device,
			IssuedAt: time.UnixMilli(invite.IssuedAt), ExpiresAt: time.UnixMilli(invite.ExpiresAt),
			RequiresApproval: invite.RequiresApproval}
		if at != 0 {
			when := time.UnixMilli(at)
			record.At = &when
		}
		out = append(out, record)
	}
	for _, entry := range state.Entries {
		switch {
		case entry.Join != nil:
			add(entry.Join.Invite, InviteUsed, "", entry.Clock.Physical, entry.Join.Newcomer)
		case entry.Revoke != nil:
			add(*entry.Revoke, InviteRevoked, "", entry.Clock.Physical, "")
		}
	}
	for _, token := range state.IssuedInvites {
		invite, err := ParseInvite(token)
		if err != nil {
			continue
		}
		if invite.ValidAt(now.UnixMilli()) {
			add(invite, InviteUnused, token, 0, "")
		} else {
			add(invite, InviteExpired, "", 0, "")
		}
	}
	slices.SortStableFunc(out, func(a, b InviteRecord) int { return b.IssuedAt.Compare(a.IssuedAt) })
	return out
}
