package portmap

import (
	"errors"
	"net/netip"
)

var errNoGateway = errors.New("portmap: no default gateway")

// pickGateway returns the gateway of the best default route: the lowest
// metric among the candidates (route order breaks ties).
type gwRoute struct {
	gw     netip.Addr
	metric uint32
}

func pickGateway(rs []gwRoute) (netip.Addr, error) {
	best := -1
	for i, r := range rs {
		if !r.gw.IsValid() || r.gw.IsUnspecified() || r.gw.IsLoopback() {
			continue
		}
		if best < 0 || r.metric < rs[best].metric {
			best = i
		}
	}
	if best < 0 {
		return netip.Addr{}, errNoGateway
	}
	return rs[best].gw, nil
}
