package client

import (
	"sync"
	"time"

	"github.com/FrankoonG/hy2scale/clientkit/engine"
)

// uplinkFamiliesTTL: how long one look at the uplink serves (the DNS asks
// for every address it answers).
const uplinkFamiliesTTL = 5 * time.Second

type uplinkFamilyCache struct {
	mu    sync.Mutex
	at    time.Time
	f     engine.Families
	known bool
}

// forget: the uplink changed, look again.
func (u *uplinkFamilyCache) forget() {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.at = time.Time{}
}

// uplinkFamilies: the families this device's uplink has a default route
// for, for flows the rules leave to this device. Unknown when the uplink
// cannot be read or has neither (then nothing is refused on a guess).
func (c *Client) uplinkFamilies() (engine.Families, bool) {
	u := &c.uplinkFam
	u.mu.Lock()
	defer u.mu.Unlock()
	if !u.at.IsZero() && time.Since(u.at) < uplinkFamiliesTTL {
		return u.f, u.known
	}
	u.at, u.f, u.known = time.Now(), engine.All, false
	if up, err := c.plat.Uplink(); err == nil && (up.V4 || up.V6) {
		u.f, u.known = engine.Families{V4: up.V4, V6: up.V6}, true
	}
	return u.f, u.known
}
