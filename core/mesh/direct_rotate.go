package mesh

import (
	"math/rand/v2"
	"time"

	"github.com/FrankoonG/hy2scale/core/punch"
)

// Rotating direct paths (DirectSettings.Rotate, off by default): when both
// members' NATs keep their port per destination, the side that punched a
// path asks, about every RotateEvery, to retire the older of the two paths
// it keeps. The other side agrees only if it rotates too (an older device
// never answers: nothing changes). Both then stop choosing the retiring
// path, traffic moves to the other one, and after retireGrace both close
// it; the usual standby punch makes a fresh one. A rotation never closes a
// member's last sound path: it is called off instead.
const (
	retireGrace = 5 * time.Second
	retireAsk   = time.Second
)

// RotateEvery is the mean age at which a path is rotated (±20 %); a
// variable so tests can shrink it.
var RotateEvery = 10 * time.Minute

type pathRotation struct {
	rotatable bool      // this side punched it and both NATs are easy
	due       time.Time // ask to retire it from then on
	asked     time.Time // last retire request sent
	retiring  time.Time // both sides retire it (zero = in use)
}

func newPathRotation(rotatable bool) pathRotation {
	return pathRotation{rotatable: rotatable, due: rotationDue(time.Now())}
}

func rotationDue(now time.Time) time.Time {
	every := RotateEvery
	jitter := every / 5
	return now.Add(every - jitter + time.Duration(rand.Int64N(int64(2*jitter)+1)))
}

// natEasy: a NAT that keeps its port per destination (or a router port
// mapping), as the punch learnt it; unknown counts as not easy.
func natEasy(nat *punch.NAT) bool {
	return nat != nil && (nat.Mapping == punch.MapEIM || nat.PortMap)
}

// otherSound: device has a healthy path besides except that is not retiring.
func (link *memberLink) otherSound(device DeviceID, except *directPath) bool {
	now := time.Now()
	link.mu.Lock()
	defer link.mu.Unlock()
	for _, path := range link.paths[device] {
		if path == except {
			continue
		}
		path.mu.Lock()
		sound := path.healthyLocked(now) && path.rotation.retiring.IsZero()
		path.mu.Unlock()
		if sound {
			return true
		}
	}
	return false
}

// rotateDirect asks to retire device's oldest due path, when rotation is on
// and another path carries on (called with the punch rounds).
func (link *memberLink) rotateDirect(device DeviceID) {
	if link == nil || !link.manager.directSettings().Rotate {
		return
	}
	now := time.Now()
	link.mu.Lock()
	var oldest *directPath
	var oldestDue time.Time
	for _, path := range link.paths[device] {
		path.mu.Lock()
		if !path.rotation.retiring.IsZero() {
			path.mu.Unlock()
			link.mu.Unlock()
			return // one at a time
		}
		if path.rotation.rotatable && !now.Before(path.rotation.due) && (oldest == nil || path.rotation.due.Before(oldestDue)) {
			oldest, oldestDue = path, path.rotation.due
		}
		path.mu.Unlock()
	}
	link.mu.Unlock()
	if oldest == nil || !link.otherSound(device, oldest) {
		return
	}
	oldest.mu.Lock()
	remote := oldest.remote
	ask := remote != nil && now.Sub(oldest.rotation.asked) >= retireAsk
	if ask {
		oldest.rotation.asked = now
	}
	oldest.mu.Unlock()
	if ask {
		oldest.write(remote, directRetire, nil)
	}
}

// receiveRetire handles the rotation packets on path.
func (path *directPath) receiveRetire(kind byte) {
	link := path.link
	switch kind {
	case directRetire:
		if !link.manager.directSettings().Rotate || !link.otherSound(path.device, path) {
			return
		}
		path.mu.Lock()
		if path.rotation.retiring.IsZero() {
			path.rotation.retiring = time.Now()
		}
		remote := path.remote
		path.mu.Unlock()
		if remote != nil {
			path.write(remote, directRetireAck, nil)
		}
	case directRetireAck:
		path.mu.Lock()
		if !path.rotation.asked.IsZero() && path.rotation.retiring.IsZero() {
			path.rotation.retiring = time.Now()
		}
		path.mu.Unlock()
	}
}

// retireDue: the path has been retiring for retireGrace; it closes when the
// member keeps another sound path, otherwise the rotation is called off.
func (path *directPath) retireDue(now time.Time) bool {
	path.mu.Lock()
	retiring := path.rotation.retiring
	path.mu.Unlock()
	if retiring.IsZero() || now.Sub(retiring) < retireGrace {
		return false
	}
	if path.link.otherSound(path.device, path) {
		return true
	}
	path.mu.Lock()
	path.rotation.retiring, path.rotation.asked, path.rotation.due = time.Time{}, time.Time{}, rotationDue(now)
	path.mu.Unlock()
	return false
}
