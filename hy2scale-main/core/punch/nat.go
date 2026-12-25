package punch

import (
	"net"
	"net/netip"
	"strconv"
)

// Mapping behaviours.
const (
	MapUnknown    = ""
	MapEIM        = "eim"        // one port for every destination
	MapSequential = "sequential" // a new port per destination, in steps of Delta
	MapRandom     = "random"     // a new, unpredictable port per destination
)

// Filtering behaviours.
const (
	FilterUnknown = ""
	FilterOpen    = "open" // packets from another port of a contacted host pass
	FilterPort    = "port" // only the exact address and port contacted
)

// NAT is what a side learnt about its NAT.
type NAT struct {
	Mapping   string `json:"mapping,omitempty"`
	Delta     int    `json:"delta,omitempty"` // sequential: the port step
	Filtering string `json:"filtering,omitempty"`
	// CGNAT: the side looks to be behind a carrier-grade NAT (its address,
	// or its router's external one, is shared or private space): many
	// mappings at once may eat its port quota
	CGNAT bool `json:"cgnat,omitempty"`
	// PortMap: the router forwards a port (a map candidate)
	PortMap bool `json:"portmap,omitempty"`
}

// Hard: the side cannot be reached through its mappings without help: its
// mapping changes per destination and no router port mapping replaces it.
// A sequential NAT is hard but predictable.
func (n *NAT) Hard() bool {
	return n != nil && !n.PortMap && (n.Mapping == MapRandom || n.Mapping == MapSequential)
}

// Random: hard and unpredictable (the birthday method's case).
func (n *NAT) Random() bool { return n.Hard() && n.Mapping == MapRandom }

// SeqMax: the largest port step still taken for sequential allocation.
const SeqMax = 16

// Classify judges the mapping from the ports reflectors saw, in probing
// order (each probe a new destination).
func Classify(mapped []string) (string, int) {
	if len(mapped) < 2 {
		return MapUnknown, 0
	}
	ports := make([]int, 0, len(mapped))
	for _, m := range mapped {
		p, err := strconv.Atoi(portOf(m))
		if err != nil {
			return MapUnknown, 0
		}
		ports = append(ports, p)
	}
	same := true
	for _, p := range ports[1:] {
		if p != ports[0] {
			same = false
		}
	}
	if same {
		return MapEIM, 0
	}
	// sequential: every step the same sign and small (other flows of the
	// NAT may take ports in between); the step is the smallest one
	delta := 0
	for i := 1; i < len(ports); i++ {
		d := ports[i] - ports[i-1]
		if d == 0 || d > SeqMax || d < -SeqMax || delta != 0 && (d > 0) != (delta > 0) {
			return MapRandom, 0
		}
		if delta == 0 || abs(d) < abs(delta) {
			delta = d
		}
	}
	return MapSequential, delta
}

func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}

// PredictN: predicted candidates of a sequential NAT.
const PredictN = 16

// Predict lists the next ports a sequential NAT gives after the last
// mapping seen.
func Predict(last string, delta int) []string {
	host, p, err := net.SplitHostPort(last)
	if err != nil || delta == 0 {
		return nil
	}
	port, err := strconv.Atoi(p)
	if err != nil {
		return nil
	}
	var out []string
	for j := 1; j <= PredictN; j++ {
		q := port + delta*j
		if q < 1024 || q > 65535 {
			break
		}
		out = append(out, net.JoinHostPort(host, strconv.Itoa(q)))
	}
	return out
}

// cgnat: shared address space (RFC 6598), where carrier-grade NATs number
// their customers.
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// BehindCGNAT judges from this side's own addresses and its router's
// external address (zero = unknown).
func BehindCGNAT(host []netip.Addr, routerExt netip.Addr) bool {
	for _, ip := range host {
		if cgnat.Contains(ip) {
			return true
		}
	}
	if routerExt.IsValid() {
		ip := routerExt.Unmap()
		if cgnat.Contains(ip) || ip.IsPrivate() {
			return true
		}
	}
	return false
}
