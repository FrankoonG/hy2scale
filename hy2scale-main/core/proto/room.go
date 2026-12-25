package proto

import "encoding/json"

// Rooms ("客户端网"): access clients that hold the same secret meet in a
// room on a node and exchange frames through it (core/room). The node
// knows a room only by its id (32 bytes derived from the secret) and never
// reads the frames.
//
// A room is opened with StreamRoom:
//
//   - directly at the gateway, by an access client whose user may use the
//     client channel (Grant.ClientChannel), in either access mode;
//   - at the end of a via chain, at a node that serves rooms to the mesh
//     (DERP on, AttrDERP). The gateway admits the chain for a user with the
//     client channel; the DERP node sees only the peer that brought it.
//
// StreamReflect is the reflector of a DERP node (core/punch probe_token,
// probe_result, probe_back; nothing else), reachable the same two ways.

const (
	StreamRoom    = "_relay_room_:0"
	StreamReflect = "_relay_reflect_:0"
)

// AttrDERP: the node serves rooms (and reflection) to streams that reach
// it through the mesh. Absent = it does not.
const AttrDERP = "derp"

// DERPInfo is the value of AttrDERP.
type DERPInfo struct {
	V int `json:"v"`
	// Reflect: StreamReflect is served; the probe logins go to the node's
	// hy2 port Port at its public addresses (AttrEgress).
	Reflect bool `json:"reflect,omitempty"`
	Port    int  `json:"port,omitempty"`
}

// DERPOf reads AttrDERP from a node's attributes (ok = false: absent or
// unreadable).
func DERPOf(a Attrs) (DERPInfo, bool) {
	raw, ok := a[AttrDERP]
	if !ok {
		return DERPInfo{}, false
	}
	var d DERPInfo
	if json.Unmarshal(raw, &d) != nil || d.V < 1 {
		return DERPInfo{}, false
	}
	return d, true
}

// AttrPunchCreds: the node's punch target honours a request's creds_only
// (core/punch Msg.CredsOnly): it then offers no one-time token. A gateway
// forwards a restricted access user's punch request only to such a node.
const AttrPunchCreds = "punch_creds"
