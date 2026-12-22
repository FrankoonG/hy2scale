package mesh

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"net"
	"slices"
	"strings"
	"time"

	coreroom "github.com/FrankoonG/hy2scale/core/room"
)

type RoomTarget struct {
	NodeID, Path  string
	Latency       time.Duration
	DERP, Gateway bool
}

// CoreRoom uses the client's existing authenticated gateway sessions.
type CoreRoom struct {
	Targets func() []RoomTarget
	Dial    func(context.Context, string) (net.Conn, error)
}

// coreRoom returns provider itself. A room type that embeds *CoreRoom (to
// add PunchRoom, for example) gets it promoted and is run as node rooms too.
// (Unexported on purpose: an embedded *CoreRoom is a field named CoreRoom,
// which would hide a promoted method of that name.)
func (provider *CoreRoom) coreRoom() *CoreRoom { return provider }

// coreRoomOf: the node rooms of room — a *CoreRoom or a type embedding one.
func coreRoomOf(room Room) (*CoreRoom, bool) {
	if r, ok := room.(interface{ coreRoom() *CoreRoom }); ok {
		if provider := r.coreRoom(); provider != nil {
			return provider, true
		}
	}
	return nil, false
}

func (provider *CoreRoom) Join(ctx context.Context, id RoomID) (MemberStream, error) {
	targets := ChooseRoomTargets(id, provider.Targets(), nil, nil)
	if len(targets) == 0 {
		return nil, ErrUnreachable
	}
	return provider.join(ctx, id, targets[0].Path)
}

func (provider *CoreRoom) join(ctx context.Context, id RoomID, path string) (MemberStream, error) {
	wire, err := provider.Dial(ctx, path)
	if err != nil {
		return nil, err
	}
	return JoinCoreRoom(ctx, id, wire)
}

// ChooseRoomTargets ranks NodeIDs independently of latency and aliases. It
// retains the current path at equal hop count to avoid resetting a live room.
func ChooseRoomTargets(id RoomID, targets []RoomTarget, pins []string, active map[string]string) []RoomTarget {
	best := make(map[string]RoomTarget)
	for _, target := range targets {
		pinned := slices.Contains(pins, target.Path)
		if target.NodeID == "" || (len(pins) == 0 && !target.Gateway && !target.DERP) || (len(pins) != 0 && !pinned) {
			continue
		}
		old, exists := best[target.NodeID]
		if !exists || betterRoomPath(target, old, active[target.NodeID]) {
			best[target.NodeID] = target
		}
	}
	result := make([]RoomTarget, 0, len(best))
	for _, target := range best {
		result = append(result, target)
	}
	slices.SortFunc(result, func(left, right RoomTarget) int {
		if order := bytes.Compare(roomRank(id, left.NodeID), roomRank(id, right.NodeID)); order != 0 {
			return order
		}
		return strings.Compare(left.NodeID, right.NodeID)
	})
	if len(pins) == 0 && len(result) > 3 {
		result = result[:3]
	}
	return result
}

func roomRank(id RoomID, nodeID string) []byte {
	sum := sha256.Sum256(append(id[:len(id):len(id)], nodeID...))
	return sum[:]
}

func betterRoomPath(left, right RoomTarget, active string) bool {
	if leftHops, rightHops := strings.Count(left.Path, "/"), strings.Count(right.Path, "/"); leftHops != rightHops {
		return leftHops < rightHops
	}
	if (left.Path == active) != (right.Path == active) {
		return left.Path == active
	}
	if (left.Latency > 0) != (right.Latency > 0) {
		return left.Latency > 0
	}
	if left.Latency != right.Latency {
		return left.Latency < right.Latency
	}
	return left.Path < right.Path
}

// RoomFailure reports only a refusal actually returned by a room endpoint.
func RoomFailure(err error) (state, reason string) {
	var refusal *coreroom.RefusedError
	if errors.As(err, &refusal) {
		switch refusal.Reason {
		case coreroom.ReasonChannelOff, coreroom.ReasonDERPOff, coreroom.ReasonFull:
			return refusal.Reason, refusal.Reason
		case coreroom.ReasonLimit:
			return "full", refusal.Reason
		case coreroom.ReasonBadRequest:
			return "room_error", refusal.Reason
		}
	}
	return StateWaitingForMembers, ""
}
