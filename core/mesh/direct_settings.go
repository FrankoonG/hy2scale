package mesh

import (
	"sync"
	"time"
)

// DirectSettings: optional ways this device makes direct paths to members.
type DirectSettings struct {
	// NoBirthday turns off the birthday method (on by default): when one
	// side's NAT gives a new random port per destination and the other's does
	// not, the hard side opens many sockets and the easy side sends to random
	// ports of its address (core/punch Birthday). Both sides must allow it.
	// To network equipment it looks like a port scan.
	NoBirthday bool `yaml:"no_birthday,omitempty" json:"no_birthday"`
	// Rotate: with both sides behind easy NATs, move to a fresh direct path
	// now and then (over the standby).
	Rotate bool `yaml:"rotate,omitempty" json:"rotate"`
}

func (manager *Manager) directSettings() DirectSettings {
	if settings := manager.direct.Load(); settings != nil {
		return *settings
	}
	return DirectSettings{}
}

// Direct reports this device's direct path settings.
func (controller *Controller) Direct() DirectSettings {
	if controller == nil || controller.manager == nil {
		return DirectSettings{}
	}
	return controller.manager.directSettings()
}

// SetDirect saves and applies this device's direct path settings.
func (controller *Controller) SetDirect(settings DirectSettings) error {
	if err := controller.ready(); err != nil {
		return err
	}
	controller.mu.Lock()
	defer controller.mu.Unlock()
	return controller.edit(func(target *Config) error {
		target.Direct = settings
		return nil
	})
}

// The birthday method's limits on this device: one attempt at a time (it
// opens up to punch's 256 sockets, or sends 100 packets a second, for 20 s),
// and towards one member at most every birthdayEvery, doubled after each
// failure up to birthdayMax.
const (
	birthdayHold  = 25 * time.Second
	birthdayEvery = 10 * time.Minute
	birthdayMax   = time.Hour
)

type birthdayGate struct {
	mu    sync.Mutex
	until time.Time
	peers map[DeviceID]*birthdayPeer
}

type birthdayPeer struct {
	next time.Time
	wait time.Duration
}

// take reserves the birthday method towards device now, if allowed.
func (gate *birthdayGate) take(device DeviceID, now time.Time) bool {
	gate.mu.Lock()
	defer gate.mu.Unlock()
	if now.Before(gate.until) {
		return false
	}
	if gate.peers == nil {
		gate.peers = make(map[DeviceID]*birthdayPeer)
	}
	for other, peer := range gate.peers {
		if now.Sub(peer.next) > birthdayMax {
			delete(gate.peers, other)
		}
	}
	peer := gate.peers[device]
	if peer == nil {
		if len(gate.peers) >= MaxMembers {
			return false
		}
		peer = &birthdayPeer{}
		gate.peers[device] = peer
	}
	if now.Before(peer.next) {
		return false
	}
	switch {
	case peer.wait == 0:
		peer.wait = birthdayEvery
	default:
		peer.wait = min(2*peer.wait, birthdayMax) // the last one did not succeed
	}
	peer.next = now.Add(peer.wait)
	gate.until = now.Add(birthdayHold)
	return true
}

// done ends an attempt towards device; succeeded resets its back-off.
func (gate *birthdayGate) done(device DeviceID, succeeded bool) {
	gate.mu.Lock()
	defer gate.mu.Unlock()
	gate.until = time.Time{}
	if peer := gate.peers[device]; peer != nil && succeeded {
		peer.wait = 0
	}
}
