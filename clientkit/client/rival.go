package client

import (
	"sync"
	"time"

	"github.com/FrankoonG/hy2scale/clientkit/platform"
)

// rivalTTL: how long one look at the routing table serves (the status is
// read every second).
const rivalTTL = 5 * time.Second

type rivalCache struct {
	mu   sync.Mutex
	at   time.Time
	name string
}

// Rival names the tunnel interface of another program (a proxy, a VPN)
// that also takes the whole of the host's traffic; "" when there is none.
// Two of them at once do not work together: the capture guard stops what
// the other one sends to its servers.
func (c *Client) Rival() string {
	reader, ok := c.plat.(platform.HostReader)
	if !ok {
		return ""
	}
	r := &c.rival
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.at.IsZero() && time.Since(r.at) < rivalTTL {
		return r.name
	}
	r.at = time.Now()
	hn, err := reader.HostNetworks()
	if err != nil {
		return r.name
	}
	name := hn.CatchAll()
	if name != r.name && name != "" {
		c.logf("another program's tunnel also takes all traffic: %s", name)
	}
	r.name = name
	return name
}
