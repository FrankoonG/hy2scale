package node

import (
	"context"
	"encoding/json"
	"net"
	"sync"
	"time"

	"github.com/FrankoonG/hy2scale/core/proto"
	"github.com/FrankoonG/hy2scale/core/room"
)

// Rooms and DERP (core/proto/room.go). Every node has a room hub. An access
// client of a user with the client channel opens rooms at its gateway
// directly (core/server); a room stream that reaches a node through the
// mesh is served only while DERP is on.

type roomState struct {
	once    sync.Once
	hub     *room.Hub
	mu      sync.RWMutex
	derp    bool
	reflect func(stream net.Conn)
}

// Rooms is this node's room hub.
func (n *Node) Rooms() *room.Hub {
	n.rooms.once.Do(func() { n.rooms.hub = room.NewHub(room.Limits{}) })
	return n.rooms.hub
}

func (n *Node) hub() *room.Hub { return n.Rooms() }

// SetDERP turns DERP on (info != nil) or off and publishes it (AttrDERP).
// With DERP on, room streams that reach this node through the mesh are
// served, and StreamReflect too when info.Reflect and a reflect handler is
// set (SetReflectHandler).
func (n *Node) SetDERP(info *proto.DERPInfo) {
	n.rooms.mu.Lock()
	n.rooms.derp = info != nil
	n.rooms.mu.Unlock()
	if info == nil {
		n.SetAttr(proto.AttrDERP, nil)
		return
	}
	d := *info
	if d.V == 0 {
		d.V = 1
	}
	b, _ := json.Marshal(d)
	n.SetAttr(proto.AttrDERP, b)
}

// DERP reports whether DERP is on.
func (n *Node) DERP() bool {
	n.rooms.mu.RLock()
	defer n.rooms.mu.RUnlock()
	return n.rooms.derp
}

// SetReflectHandler registers the reflector of StreamReflect (the
// application's core/punch.Reflect: probe_token, probe_result,
// probe_back only).
func (n *Node) SetReflectHandler(h func(stream net.Conn)) {
	n.rooms.mu.Lock()
	n.rooms.reflect = h
	n.rooms.mu.Unlock()
}

// ServeRoom serves a room stream admitted by the caller (an access client
// at its gateway).
func (n *Node) ServeRoom(ctx context.Context, stream net.Conn) {
	n.hub().Serve(ctx, stream)
}

// ServeRoomMesh serves a room stream that reached this node through the
// mesh: only while DERP is on.
func (n *Node) ServeRoomMesh(ctx context.Context, stream net.Conn) {
	if !n.DERP() {
		room.Refuse(stream, room.ReasonDERPOff)
		return
	}
	n.ServeRoom(ctx, stream)
}

// ServeReflect serves StreamReflect: only while DERP is on with a reflect
// handler.
func (n *Node) ServeReflect(stream net.Conn) {
	n.rooms.mu.RLock()
	h, on := n.rooms.reflect, n.rooms.derp
	n.rooms.mu.RUnlock()
	if !on || h == nil {
		RefuseReflect(stream, room.ReasonDERPOff)
		return
	}
	h(stream)
}

// RefuseReflect answers a reflect request (one JSON line, core/punch.Msg)
// with a refusal (core/punch.Reply) and closes the stream.
func RefuseReflect(stream net.Conn, reason string) {
	defer stream.Close()
	stream.SetDeadline(time.Now().Add(10 * time.Second))
	var b [1]byte
	for {
		if _, err := stream.Read(b[:]); err != nil || b[0] == '\n' {
			break
		}
	}
	out, _ := json.Marshal(struct {
		OK     bool   `json:"ok"`
		Reason string `json:"reason"`
	}{Reason: reason})
	stream.Write(append(out, '\n'))
}
