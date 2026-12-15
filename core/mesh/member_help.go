package mesh

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"slices"
	"time"

	"golang.org/x/time/rate"
)

const (
	memberHelpFrame      = 4
	memberHelpRouteLimit = 4
	memberHelpHeader     = 2 + 2*ed25519.PublicKeySize + 8
	memberHelpOverhead   = memberHelpHeader + ed25519.SignatureSize + 28
)

type memberHelpRoute struct {
	helper, peer DeviceID
}

type memberHelpState struct {
	limiter *rate.Limiter
	next    time.Time
	cursor  int
	latest  map[Tag]int64
}

type memberHelpStream struct {
	ctx                      context.Context
	stop                     context.CancelFunc
	hop                      *relay
	route                    memberHelpRoute
	helperTag, local, remote Tag
	inbox                    chan Frame
	started                  time.Time
}

func (stream *memberHelpStream) Tag() Tag { return stream.local }

func (stream *memberHelpStream) check(plane *relay) {
	// it punches for memberHelpFast; a few seconds later it must have done
	if time.Since(stream.started) < memberHelpLife {
		return
	}
	current := plane.current
	current.mu.Lock()
	active, _ := current.link.planeDirect(plane, stream.route.peer)
	helpLive := current.dataRoomLocked().RoomID == plane.epochRoom &&
		stream.hop.memberHelpPeerLocked(stream.route.helper, stream.helperTag)
	current.mu.Unlock()
	if active == nil || !helpLive {
		if active == nil {
			// no direct path came of it: asked again later, later each time
			current.mu.Lock()
			current.noteHelpFailedLocked(stream.route, time.Now())
			current.mu.Unlock()
		}
		stream.stop()
	}
}

// Member help that brought no direct path is asked again of the same helper
// for the same peer after helpRetryFirst, doubling up to helpRetryMax: a
// pair that cannot punch does not keep a help stream (and its punching pace)
// going for good, and a helper that does not help holds back only itself.
const (
	memberHelpLife = 15 * time.Second // a help stream lasts this long without a direct path
	helpRetryFirst = 30 * time.Second
	helpRetryMax   = 10 * time.Minute
)

type helpRetry struct {
	until    time.Time
	failures int
}

func (current *network) noteHelpFailedLocked(route memberHelpRoute, now time.Time) {
	if current.helpRetry == nil {
		current.helpRetry = make(map[memberHelpRoute]helpRetry)
	}
	retry := current.helpRetry[route]
	if now.Sub(retry.until) > helpRetryMax {
		retry.failures = 0
	}
	retry.until = now.Add(min(helpRetryMax, helpRetryFirst<<min(retry.failures, 8)))
	retry.failures++
	current.helpRetry[route] = retry
	if len(current.helpRetry) > 2*MaxMembers {
		for known, old := range current.helpRetry {
			if now.Sub(old.until) > helpRetryMax || !current.memberLocked(known.peer) || !current.memberLocked(known.helper) {
				delete(current.helpRetry, known)
			}
		}
	}
}

// helpHeldLocked: help along route failed lately; not asked again yet.
func (current *network) helpHeldLocked(route memberHelpRoute, now time.Time) bool {
	return now.Before(current.helpRetry[route].until)
}

func (stream *memberHelpStream) Close() error {
	stream.stop()
	return nil
}

func (stream *memberHelpStream) Receive(ctx context.Context) (Frame, error) {
	select {
	case frame := <-stream.inbox:
		return frame, nil
	case <-ctx.Done():
		return Frame{}, ctx.Err()
	case <-stream.ctx.Done():
		return Frame{}, stream.ctx.Err()
	}
}

func (stream *memberHelpStream) Send(ctx context.Context, to Tag, body []byte) error {
	if stream.ctx.Err() != nil || to != (Tag{}) && to != stream.remote || !helpInner(body) {
		return ErrRoomClosed
	}
	current := stream.hop.current
	current.mu.Lock()
	valid := stream.hop.memberHelpPeerLocked(stream.route.helper, stream.helperTag)
	current.mu.Unlock()
	if !valid {
		stream.stop()
		return ErrRoomClosed
	}
	return stream.hop.sendMemberHelp(ctx, stream.helperTag, false, stream.hop.current.device, stream.route.peer, body)
}

func helpInner(body []byte) bool {
	return len(body) > 1 && len(body) <= publicBodyLimit-memberHelpOverhead && (body[0] == 0 || body[0] == punchFrame)
}

func (plane *relay) sendMemberHelp(ctx context.Context, to Tag, forwarded bool, origin, target DeviceID, body []byte) error {
	originKey, ok := ParseDevice(origin)
	targetKey, targetOK := ParseDevice(target)
	if !ok || !targetOK || !helpInner(body) {
		return ErrRoomClosed
	}
	flag := byte(0)
	if forwarded {
		flag = 1
	}
	message := append(append([]byte{memberHelpFrame, flag}, originKey...), targetKey...)
	message = binary.BigEndian.AppendUint64(message, uint64(time.Now().UnixNano()))
	message = append(message, body...)
	aad := memberHelpAAD(plane.wireID.RoomID, plane.packets.stream.Tag(), to)
	message = append(message, ed25519.Sign(plane.current.key, append(slices.Clone(aad), message...))...)
	sealed := memberCipher(plane.wireID).Seal([]byte{memberHelpFrame}, nil, message, aad)
	if path, remote := plane.memberLink().roomDirect(plane, to); path != nil {
		if err := path.write(remote, directControl, sealed); err == nil {
			return nil
		}
	}
	return plane.packets.stream.Send(ctx, to, sealed)
}

func (plane *relay) memberHelpPeerLocked(device DeviceID, tag Tag) bool {
	if tag == (Tag{}) || plane.presence[device].tag != tag || plane.packets.ctx.Err() != nil || !plane.current.memberLocked(device) {
		return false
	}
	if plane.validPeerLocked(device, tag) {
		return true
	}
	path, _ := plane.current.link.planeDirect(plane, device)
	return path != nil
}

func memberHelpAAD(room RoomID, from, to Tag) []byte {
	return append(append(append([]byte(domain+"member-help/1/"), room[:]...), from[:]...), to[:]...)
}

func (plane *relay) receiveMemberHelp(frame Frame) {
	if len(frame.Body) > publicBodyLimit || len(frame.Body) <= memberHelpOverhead || frame.Sender == (Tag{}) {
		return
	}
	if plane.help.limiter == nil {
		plane.help.limiter = rate.NewLimiter(8, 16)
		plane.help.latest = make(map[Tag]int64)
	}
	if !plane.help.limiter.Allow() {
		return
	}
	aad := memberHelpAAD(plane.wireID.RoomID, frame.Sender, plane.packets.stream.Tag())
	message, err := memberCipher(plane.wireID).Open(nil, nil, frame.Body[1:], aad)
	if err != nil || len(message) <= memberHelpHeader+ed25519.SignatureSize || message[0] != memberHelpFrame || message[1] > 1 {
		return
	}
	origin := hex.EncodeToString(message[2:34])
	target := hex.EncodeToString(message[34:66])
	stamp := int64(binary.BigEndian.Uint64(message[66:74]))
	body := message[memberHelpHeader : len(message)-ed25519.SignatureSize]
	now := time.Now()
	if !helpInner(body) || origin == target || stamp <= plane.help.latest[frame.Sender] ||
		stamp < now.Add(-time.Minute).UnixNano() || stamp > now.Add(time.Minute).UnixNano() {
		return
	}
	current := plane.current
	var sender DeviceID
	current.mu.Lock()
	for device := range plane.presence {
		if device != current.device && plane.memberHelpPeerLocked(device, frame.Sender) {
			sender = device
			break
		}
	}
	current.mu.Unlock()
	key, ok := ParseDevice(sender)
	if !ok || !ed25519.Verify(key, append(aad, message[:len(message)-ed25519.SignatureSize]...), message[len(message)-ed25519.SignatureSize:]) {
		return
	}
	if len(plane.help.latest) >= 256 {
		for tag, previous := range plane.help.latest {
			if previous < now.Add(-time.Minute).UnixNano() {
				delete(plane.help.latest, tag)
			}
		}
		if len(plane.help.latest) >= 256 && plane.help.latest[frame.Sender] == 0 {
			return
		}
	}
	plane.help.latest[frame.Sender] = stamp
	current.mu.Lock()
	if current.dataRoomLocked().RoomID != plane.epochRoom || !plane.memberHelpPeerLocked(sender, frame.Sender) || !current.memberLocked(origin) || !current.memberLocked(target) {
		current.mu.Unlock()
		return
	}
	if message[1] == 0 {
		if sender != origin || target == current.device || plane.memberHelpPeerLocked(target, plane.presence[target].tag) {
			current.mu.Unlock()
			return
		}
		var next *relay
		var nextTag Tag
		for _, candidate := range current.rooms {
			if candidate != plane && !candidate.assisted && candidate.epochRoom == plane.epochRoom &&
				candidate.memberHelpPeerLocked(target, candidate.presence[target].tag) && (next == nil || next.public && !candidate.public) {
				next, nextTag = candidate, candidate.presence[target].tag
			}
		}
		current.mu.Unlock()
		if next != nil {
			ctx, stop := context.WithTimeout(plane.packets.ctx, 150*time.Millisecond)
			defer stop()
			_ = next.sendMemberHelp(ctx, nextTag, true, origin, target, body)
		}
		return
	}
	if target == current.device && sender != origin && !current.memberHelpPresentLocked(origin) {
		route := memberHelpRoute{helper: sender, peer: origin}
		stream := current.helpRoutes[route]
		if stream == nil && body[0] == 0 && origin < target {
			stream = plane.openMemberHelpLocked(route, frame.Sender)
		}
		if stream != nil && stream.hop == plane && frame.Sender == stream.helperTag {
			select {
			case stream.inbox <- Frame{Sender: stream.remote, Body: body}:
			default:
			}
		}
	}
	current.mu.Unlock()
}

func (current *network) memberHelpPresentLocked(peer DeviceID) bool {
	for _, plane := range current.rooms {
		if !plane.assisted && plane.memberHelpPeerLocked(peer, plane.presence[peer].tag) {
			return true
		}
	}
	return false
}

func (plane *relay) requestMemberHelp() {
	if now := time.Now(); now.Before(plane.help.next) {
		return
	} else {
		plane.help.next = now.Add(5 * time.Second)
	}
	current := plane.current
	current.mu.Lock()
	defer current.mu.Unlock()
	if len(current.helpRoutes) >= memberHelpRouteLimit || current.membership == nil || !current.memberLocked(current.device) {
		return
	}
	var routes []memberHelpRoute
	now := time.Now()
	for peer := range current.membership.State().Members {
		if peer <= current.device || !current.memberLocked(peer) || current.memberHelpPresentLocked(peer) {
			continue
		}
		for helper, live := range plane.presence {
			if helper != current.device && helper != peer && plane.memberHelpPeerLocked(helper, live.tag) {
				route := memberHelpRoute{helper: helper, peer: peer}
				if current.helpRoutes[route] == nil && !current.helpHeldLocked(route, now) {
					routes = append(routes, route)
				}
			}
		}
	}
	if len(routes) == 0 {
		return
	}
	slices.SortFunc(routes, func(left, right memberHelpRoute) int {
		if left.peer != right.peer {
			if left.peer < right.peer {
				return -1
			}
			return 1
		}
		if left.helper < right.helper {
			return -1
		}
		if left.helper == right.helper {
			return 0
		}
		return 1
	})
	route := routes[plane.help.cursor%len(routes)]
	plane.help.cursor++
	plane.openMemberHelpLocked(route, plane.presence[route.helper].tag)
}

func (plane *relay) openMemberHelpLocked(route memberHelpRoute, helperTag Tag) *memberHelpStream {
	current := plane.current
	if len(current.helpRoutes) >= memberHelpRouteLimit || current.helpRoutes[route] != nil || helperTag == (Tag{}) {
		return nil
	}
	left, right := min(current.device, route.peer), max(current.device, route.peer)
	label := string(left) + "/" + string(right) + "/" + string(route.helper)
	wireID := current.dataRoomLocked()
	epochRoom := wireID.RoomID
	if epochRoom != plane.epochRoom {
		return nil
	}
	key := hmac.New(sha256.New, wireID.frame[:])
	key.Write([]byte(domain + "member-help/frame/" + label))
	copy(wireID.frame[:], key.Sum(nil))
	derive := func(device DeviceID) Tag {
		hash := hmac.New(sha256.New, wireID.frame[:])
		hash.Write([]byte(domain + "member-help/tag/" + label + "/" + string(device)))
		return Tag(hash.Sum(nil)[:16])
	}
	ctx, stop := context.WithCancel(plane.packets.ctx)
	stream := &memberHelpStream{ctx: ctx, stop: stop, route: route, hop: plane, helperTag: helperTag,
		local: derive(current.device), remote: derive(route.peer), inbox: make(chan Frame, 16), started: time.Now()}
	if current.helpRoutes == nil {
		current.helpRoutes = make(map[memberHelpRoute]*memberHelpStream)
	}
	current.helpRoutes[route] = stream
	go func() {
		defer func() {
			current.mu.Lock()
			delete(current.helpRoutes, route)
			current.mu.Unlock()
		}()
		plane.manager.syncMemberPlane(ctx, current, wireID, epochRoom, stream, "help/"+label, true)
	}()
	return stream
}
