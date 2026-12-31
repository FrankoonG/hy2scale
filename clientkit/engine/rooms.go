package engine

import (
	"context"
	"net"
	"strings"
	"time"

	"github.com/FrankoonG/hy2scale/core/proto"
	"github.com/FrankoonG/hy2scale/core/punch"
	"github.com/FrankoonG/hy2scale/clientkit/overlay"
)

// RoomProvider gives the client-network rooms on the node tree. It is a
// punch room too: the connected gateways reflect for member punching, as
// they do for punching a gateway, so a member learns its NAT's mappings
// (and the NAT's kind) through a node room without asking anyone else.
func (e *Engine) RoomProvider() *NodeRooms {
	return &NodeRooms{CoreRoom: &overlay.CoreRoom{Targets: e.roomTargets, Dial: func(ctx context.Context, path string) (net.Conn, error) {
		if !strings.Contains(path, "/") {
			return e.node.DialTCP(ctx, path, proto.StreamRoom)
		}
		return e.node.DialVia(ctx, strings.Split(path, "/"), proto.StreamRoom)
	}}, e: e}
}

// NodeRooms is the client-network rooms on the node tree, with this
// device's gateways as punch reflectors.
type NodeRooms struct {
	*overlay.CoreRoom
	e *Engine
}

// PunchReflectors lists the connected gateways that can reflect.
func (r *NodeRooms) PunchReflectors() []punch.Reflector {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return r.e.punchReflectors(ctx, "")
}

// PunchReflectorCaller asks a gateway (or a node behind it) to reflect.
func (r *NodeRooms) PunchReflectorCaller() punch.Caller {
	return punch.DialCaller(func(ctx context.Context, path []string) (net.Conn, error) {
		if err := r.e.punchPathAllowed(path); err != nil {
			return nil, err
		}
		if len(path) == 1 {
			return r.e.node.DialTCP(ctx, path[0], proto.StreamPunch)
		}
		return r.e.node.DialVia(ctx, path, proto.StreamPunch)
	})
}

func (e *Engine) roomTargets() []overlay.RoomTarget {
	config := e.treeConfig()
	ids := make(map[string]string)
	versions := make(map[string]string)
	for _, peer := range e.node.Peers() {
		ids[peer.Name] = peer.NodeID
		versions[peer.Name] = peer.Version
	}
	var targets []overlay.RoomTarget
	var walk func(string, int, time.Duration, map[string]bool)
	walk = func(parent string, depth int, latency time.Duration, ancestors map[string]bool) {
		if depth >= 10 || !config.Authorised(parent) {
			return
		}
		for _, peer := range e.tree.Cached(parent) {
			path := parent + "/" + peer.Name
			if peer.Name == "" || strings.HasPrefix(peer.Name, proto.ClientSegmentPrefix) || strings.Contains(peer.Name, "/") ||
				ancestors[peer.Name] || !peer.Connected || peer.Disabled || config.Paths[path].Disabled ||
				!HasRooms(peer.Version) {
				continue // an older node serves no rooms, nor carries room streams further
			}
			distance := time.Duration(max(peer.LatencyMs, 0)) * time.Millisecond
			if distance > 0 && latency > 0 {
				distance += latency
			} else {
				distance = 0
			}
			_, derp := proto.DERPOf(peer.Attrs)
			targets = append(targets, overlay.RoomTarget{NodeID: peer.Name, Path: path, Latency: distance, DERP: derp})
			ancestors[peer.Name] = true
			walk(path, depth+1, distance, ancestors)
			delete(ancestors, peer.Name)
		}
	}
	for _, gateway := range e.Gateways() {
		if !gateway.Connected || gateway.Phase == "disabled" {
			continue
		}
		path := gateway.Actual
		if path == "" {
			path = gateway.Name
		}
		if strings.HasPrefix(path, proto.ClientSegmentPrefix) || config.Paths[path].Disabled ||
			!HasRooms(versions[path]) {
			continue
		}
		id := ids[path]
		if id == "" {
			id = path
		}
		latency := time.Duration(max(gateway.LatencyMs, 0)) * time.Millisecond
		_, derp := proto.DERPOf(e.node.PeerAttrs(path))
		targets = append(targets, overlay.RoomTarget{NodeID: id, Path: path, Latency: latency, DERP: derp, Gateway: true})
		walk(path, 1, latency, map[string]bool{config.SelfID: true, id: true, path: true})
	}
	return targets
}
