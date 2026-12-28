package app

import (
	"github.com/FrankoonG/hy2scale/core/proto"
)

// Restrictions on what a flow may reach from the node that dials it. A
// user's restrictions ride on the dial context here; flows that leave
// through another node carry them as a tag on the target (proto.Restrict),
// which a 1.4.0+ exit applies to its own dial.

// userClientChannel: the user's clients may use rooms (Grant.ClientChannel).
func (a *App) userClientChannel(username string) bool {
	a.usersMu.RLock()
	u, ok := a.userIndex[username]
	a.usersMu.RUnlock()
	return ok && u.ClientChannel
}

// userRestrict: the restrictions of a user's flows ("" = no user). A user
// that is gone (removed or renamed while connected) is restricted.
func (a *App) userRestrict(username string) proto.Restrict {
	if username == "" {
		return 0
	}
	a.usersMu.RLock()
	u, ok := a.userIndex[username]
	a.usersMu.RUnlock()
	if !ok || u.DenyInternal {
		return proto.DenyInternal
	}
	return 0
}
