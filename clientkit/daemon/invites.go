package daemon

import (
	"net/http"
	"slices"
	"time"

	"github.com/FrankoonG/hy2scale/core/mesh"

	"github.com/FrankoonG/hy2scale/clientkit/overlay"
)

var errInviteMissing = &mesh.ControlError{Kind: mesh.ControlNotFound, Reason: "network or invite not found"}

// inviteRecords lists the invites this device made in network id. The
// caller holds k.overlay.mu.
func (k *Control) inviteRecords(id string) ([]overlay.InviteRecord, error) {
	views, err := k.overlay.controller.List()
	if err != nil {
		return nil, err
	}
	at := slices.IndexFunc(views, func(v overlay.NetworkView) bool { return v.ID == id })
	if at < 0 {
		return nil, errInviteMissing
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	idx := k.overlayIndex(k.file.Overlay, id)
	if idx < 0 {
		return nil, errInviteMissing
	}
	return overlay.InviteRecords(views[at].Device, k.file.Overlay.Networks[idx].Membership, time.Now()), nil
}

// networkInvites serves GET /v1/networks/{id}/invites.
func (k *Control) networkInvites(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	k.overlay.mu.Lock()
	defer k.overlay.mu.Unlock()
	records, err := k.inviteRecords(r.PathValue("id"))
	if err != nil {
		writeNetworkErr(w, err)
		return
	}
	writeJSON(w, records)
}

// revokeNetworkInvite serves DELETE /v1/networks/{id}/invites/{inviteId}:
// an unused invite can no longer be joined with.
func (k *Control) revokeNetworkInvite(w http.ResponseWriter, r *http.Request) {
	k.overlay.mu.Lock()
	defer k.overlay.mu.Unlock()
	id := r.PathValue("id")
	records, err := k.inviteRecords(id)
	if err != nil {
		writeNetworkErr(w, err)
		return
	}
	at := slices.IndexFunc(records, func(x overlay.InviteRecord) bool { return x.ID == r.PathValue("inviteId") && x.Token != "" })
	if at < 0 {
		writeNetworkErr(w, errInviteMissing)
		return
	}
	if err := k.overlay.controller.RevokeInvite(id, records[at].Token); err != nil {
		writeNetworkErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
