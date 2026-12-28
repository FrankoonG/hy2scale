package mesh

import (
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/FrankoonG/hy2scale/core/proto"
)

const MaxMemberPathHops = 8

func IsMemberPath(path string) bool {
	for hop := range strings.SplitSeq(path, "/") {
		if strings.HasPrefix(hop, proto.ClientSegmentPrefix) {
			return true
		}
	}
	return false
}

func splitMember(hop string) (name, network string, valid bool) {
	name, network, qualified := strings.Cut(strings.TrimPrefix(hop, proto.ClientSegmentPrefix), ".")
	return name, network, ValidateName(name) && (!qualified || ValidateName(network))
}

func ValidateMemberPath(path string) error {
	hops := strings.Split(path, "/")
	if len(hops) > MaxMemberPathHops {
		return fmt.Errorf("member path exceeds %d hops", MaxMemberPathHops)
	}
	member := false
	for _, hop := range hops {
		if strings.HasPrefix(hop, proto.ClientSegmentPrefix) {
			if _, _, valid := splitMember(hop); !valid {
				return fmt.Errorf("invalid member hop %q", hop)
			}
			member = true
		} else if member {
			return fmt.Errorf("node hop %q after a member is not supported", hop)
		}
	}
	return nil
}

func (manager *Manager) resolveMemberPath(path string) (RoomID, []DeviceID, error) {
	if err := ValidateMemberPath(path); err != nil {
		return RoomID{}, nil, err
	}
	if manager == nil {
		return RoomID{}, nil, fmt.Errorf("client networks are unavailable")
	}
	if manager.room == nil {
		return RoomID{}, nil, fmt.Errorf("client-network room provider is unavailable")
	}
	networks := manager.List()
	hops := strings.Split(path, "/")
	for len(hops) != 0 && !strings.HasPrefix(hops[0], proto.ClientSegmentPrefix) {
		hops = hops[1:]
	}
	if len(hops) == 0 {
		return RoomID{}, nil, fmt.Errorf("path has no client-network member")
	}
	// The path's network is the one holding every hop (a qualified hop
	// restricts it to its network): exactly one, or the path is ambiguous.
	var room RoomID
	var selected *NetworkView
	var peers []MemberView
	found := make([]bool, len(hops))
	for networkIndex := range networks {
		view := &networks[networkIndex]
		var members []MemberView
		holds, duplicate := true, ""
		for index, hop := range hops {
			name, network, _ := splitMember(hop)
			if network != "" && network != view.Name {
				holds = false
				continue
			}
			var match []MemberView
			for _, candidate := range view.Members {
				if candidate.Name == name {
					match = append(match, candidate)
				}
			}
			if len(match) == 0 {
				holds = false
				continue
			}
			found[index] = true
			if len(match) > 1 && duplicate == "" {
				duplicate = hop
			}
			members = append(members, match[0])
		}
		if !holds {
			continue
		}
		if duplicate != "" {
			return room, nil, fmt.Errorf("ambiguous member %s; rename duplicates in the same network", duplicate)
		}
		if selected != nil {
			return room, nil, fmt.Errorf("ambiguous member path %s: its members share more than one network; qualify a hop by network", path)
		}
		selected, peers = view, members
	}
	if selected == nil {
		for index, hop := range hops {
			if !found[index] {
				return room, nil, fmt.Errorf("unknown member %s", hop)
			}
		}
		for _, hop := range hops {
			if _, network, _ := splitMember(hop); network != "" {
				return room, nil, fmt.Errorf("members of %s are not all in network %s", path, network)
			}
		}
		return room, nil, fmt.Errorf("member relay hops must share a client network")
	}
	var devices []DeviceID
	for index, hop := range hops {
		peer := peers[index]
		switch {
		case peer.Device == selected.Device || slices.Contains(devices, peer.Device):
			return room, nil, fmt.Errorf("repeated or local member hop %s", hop)
		case !selected.Enabled:
			return room, nil, fmt.Errorf("network for %s is disabled", hop)
		case !peer.Online:
			return room, nil, fmt.Errorf("member %s is offline", hop)
		case index == len(hops)-1 && !peer.AllowExit:
			return room, nil, fmt.Errorf("member %s does not allow exit", hop)
		case index < len(hops)-1 && !peer.AllowRelay:
			return room, nil, fmt.Errorf("member %s does not allow relay", hop)
		}
		if index == 0 {
			if _, err := hex.Decode(room[:], []byte(selected.ID)); err != nil {
				return room, nil, err
			}
		}
		devices = append(devices, peer.Device)
	}
	return room, devices, nil
}

func (manager *Manager) MemberPathHealth(path string) error {
	_, _, _, err := manager.memberRoute(path)
	return err
}

func (manager *Manager) memberRoute(path string) (*network, *relay, []DeviceID, error) {
	var nodePath, nodeID string
	if prefix, _, found := strings.Cut(path, "/"+proto.ClientSegmentPrefix); found && !strings.HasPrefix(path, proto.ClientSegmentPrefix) {
		nodePath = prefix
		if manager != nil {
			if provider, ok := coreRoomOf(manager.room); ok {
				for _, candidate := range provider.Targets() {
					if candidate.Path == nodePath && candidate.DERP {
						nodeID = candidate.NodeID
						break
					}
				}
			}
		}
		if nodeID == "" {
			return nil, nil, nil, fmt.Errorf("no reachable DERP room at %s", nodePath)
		}
	}
	room, devices, err := manager.resolveMemberPath(path)
	if err != nil {
		return nil, nil, nil, err
	}
	manager.mu.Lock()
	current := manager.networks[room]
	manager.mu.Unlock()
	if current == nil {
		return nil, nil, nil, ErrUnreachable
	}
	current.mu.Lock()
	defer current.mu.Unlock()
	// One member without a pinned node: the member link, whatever carries it.
	if nodeID == "" && len(devices) == 1 {
		if link := current.linkLocked(); link != nil && current.cfg.Enabled {
			if link.reachableLocked(devices[0]) {
				return current, nil, devices, nil
			}
			link.watch(devices[0]) // its member relays get probed
		}
		return nil, nil, nil, fmt.Errorf("member is not reachable")
	}
	plane, _ := current.routePeerLocked(devices, nodeID)
	if plane == nil {
		if nodePath != "" {
			return nil, nil, nil, fmt.Errorf("members are not online together in the room at %s", nodePath)
		}
		return nil, nil, nil, fmt.Errorf("members are not online together in one room")
	}
	return current, plane, devices, nil
}

func (manager *Manager) DialMemberPath(ctx context.Context, path, protocol string, sourcePort uint16, target netip.AddrPort) (net.Conn, error) {
	current, plane, devices, err := manager.memberRoute(path)
	if err != nil {
		return nil, err
	}
	if manager.Covers(target.Addr()) {
		return nil, ErrUnreachable
	}
	if plane == nil {
		return dialMemberExit(ctx, current, devices[0], "", protocol, sourcePort, target)
	}
	if len(devices) == 1 {
		return dialMemberExit(ctx, current, devices[0], plane.roomID, protocol, sourcePort, target)
	}
	// written through a node (g1/d/@a/@b), not a member alone (@a/@b)
	return plane.openMemberExit(ctx, devices, !strings.HasPrefix(path, proto.ClientSegmentPrefix), protocol, sourcePort, target)
}
