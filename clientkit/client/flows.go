package client

import (
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/FrankoonG/hy2scale/clientkit/platform"
	"github.com/FrankoonG/hy2scale/core/policy"
)

// Flow actions.
const (
	ActionExit    = "exit"    // through a hy2scale exit
	ActionDefault = "default" // the system default route, from this device
	ActionDeny    = "deny"    // dropped
	ActionReject  = "reject"  // refused (TCP reset, ICMP unreachable)
	ActionFailed  = "failed"  // the dial failed
)

// FlowInfo describes one flow the client handled.
type FlowInfo struct {
	ID     uint64 `json:"id"`
	Net    string `json:"net"` // tcp, udp
	Src    string `json:"src"`
	Dst    string `json:"dst"`
	Source string `json:"source,omitempty"`
	// Host: the name the destination was reached by (sniffed or from the
	// client's DNS), "" = unknown.
	Host   string `json:"host,omitempty"`
	Action string `json:"action"`
	// Exit: the paths and mode of the exit decision.
	Paths []string `json:"paths,omitempty"`
	Mode  string   `json:"mode,omitempty"`
	// Via lists the actual exit carriers known at dial completion.
	Via         []string `json:"via,omitempty"`
	Process     string   `json:"process,omitempty"`
	PID         int      `json:"pid,omitempty"`
	ProcessPath string   `json:"process_path,omitempty"`
	// The app the program belongs to (see platform.Process).
	App     string `json:"app,omitempty"`
	AppPath string `json:"app_path,omitempty"`
	AppRoot string `json:"app_root,omitempty"`
	// The deciding rule: policy set id and name, rule id and name, and its
	// position ([2, 1] = rule 1 of the flow in rule 2). Reason: how the
	// terminal was reached (policy.Reason*).
	Policy     string `json:"policy,omitempty"`
	PolicyName string `json:"policy_name,omitempty"`
	Rule       string `json:"rule,omitempty"`
	RuleName   string `json:"rule_name,omitempty"`
	RulePath   []int  `json:"rule_path,omitempty"`
	Reason     string `json:"reason,omitempty"`

	Start time.Time `json:"start"`
	End   time.Time `json:"end,omitzero"`
	Up    uint64    `json:"up"`   // bytes from this device
	Down  uint64    `json:"down"` // bytes to this device
	Err   string    `json:"error,omitempty"`
}

// Traffic totals since the daemon started, split by where flows went.
type Traffic struct {
	ExitUp      uint64 `json:"exit_up"`
	ExitDown    uint64 `json:"exit_down"`
	DirectUp    uint64 `json:"direct_up"`
	DirectDown  uint64 `json:"direct_down"`
	Active      int    `json:"active"`
	Total       uint64 `json:"total"` // flows handled
	DeniedTotal uint64 `json:"denied_total"`
}

type flow struct {
	info     FlowInfo         // immutable after add
	process  platform.Process // guarded by the table lock
	up, down atomic.Uint64
	close    func()
}

// flows is the table of live flows and a ring of recently ended ones.
type flows struct {
	mu     sync.Mutex
	next   uint64
	live   map[uint64]*flow
	recent []FlowInfo // oldest first, at most recentMax

	exitUp, exitDown, directUp, directDown atomic.Uint64
	total, denied                          atomic.Uint64
}

const recentMax = 256

func newFlows() *flows { return &flows{live: map[uint64]*flow{}} }

func describe(network string, src, dst netip.AddrPort, host string, d policy.Decision) FlowInfo {
	fi := FlowInfo{Net: network, Src: src.String(), Dst: dst.String(), Host: host, Reason: d.Reason, Start: time.Now()}
	switch d.Terminal.Type {
	case policy.TermExit:
		fi.Action, fi.Paths, fi.Mode = ActionExit, d.Terminal.Paths, d.Terminal.Mode
	case policy.TermDeny:
		fi.Action = ActionDeny
		if d.Terminal.Reject {
			fi.Action = ActionReject
		}
	default:
		fi.Action = ActionDefault
	}
	if n := len(d.Chain); n > 0 {
		h := d.Chain[n-1]
		fi.Policy, fi.PolicyName, fi.Rule, fi.RuleName, fi.RulePath = h.Policy, h.PolicyName, h.Rule, h.RuleName, h.Path
	}
	if fi.Host == "" {
		fi.Host = d.Fields["dst_domain"]
	}
	return fi
}

// add registers a live flow; done must be called when it ends.
func (t *flows) add(fi FlowInfo, closeFn func()) *flow {
	f := &flow{info: fi, close: closeFn}
	t.total.Add(1)
	t.mu.Lock()
	t.next++
	f.info.ID = t.next
	t.live[f.info.ID] = f
	t.mu.Unlock()
	return f
}

// ended records a flow that never went live (denied, or the dial failed).
func (t *flows) ended(fi FlowInfo, err error) uint64 {
	t.total.Add(1)
	if fi.Action == ActionDeny || fi.Action == ActionReject {
		t.denied.Add(1)
	}
	if err != nil && fi.Action != ActionDeny && fi.Action != ActionReject {
		fi.Action, fi.Err = ActionFailed, err.Error()
	}
	fi.End = time.Now()
	t.mu.Lock()
	t.next++
	fi.ID = t.next
	t.pushLocked(fi)
	t.mu.Unlock()
	return fi.ID
}

func (t *flows) setProcess(id uint64, process platform.Process) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if live := t.live[id]; live != nil {
		live.process = process
		return
	}
	for i := len(t.recent) - 1; i >= 0; i-- {
		if info := &t.recent[i]; info.ID == id {
			info.setProcess(process)
			return
		}
	}
}

func (fi *FlowInfo) setProcess(process platform.Process) {
	fi.Process, fi.PID, fi.ProcessPath = process.Name, process.PID, process.Path
	fi.App, fi.AppPath, fi.AppRoot = process.App, process.AppPath, process.AppRoot
}

func (t *flows) pushLocked(fi FlowInfo) {
	if len(t.recent) >= recentMax {
		t.recent = slices.Delete(t.recent, 0, len(t.recent)-recentMax+1)
	}
	t.recent = append(t.recent, fi)
}

func (t *flows) done(f *flow, err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.live[f.info.ID]; !ok {
		return
	}
	delete(t.live, f.info.ID)
	fi := f.snapshot()
	fi.End = time.Now()
	if err != nil {
		fi.Err = err.Error()
	}
	t.pushLocked(fi)
}

func (f *flow) snapshot() FlowInfo {
	fi := f.info
	fi.Up, fi.Down = f.up.Load(), f.down.Load()
	fi.setProcess(f.process)
	return fi
}

// count adds n bytes in one direction to the flow and the totals.
func (t *flows) count(f *flow, up bool, n int) {
	if n <= 0 {
		return
	}
	exit := f.info.Action == ActionExit
	switch {
	case up:
		f.up.Add(uint64(n))
		if exit {
			t.exitUp.Add(uint64(n))
		} else {
			t.directUp.Add(uint64(n))
		}
	default:
		f.down.Add(uint64(n))
		if exit {
			t.exitDown.Add(uint64(n))
		} else {
			t.directDown.Add(uint64(n))
		}
	}
}

// Live lists the live flows, oldest first.
func (t *flows) Live() []FlowInfo {
	t.mu.Lock()
	out := make([]FlowInfo, 0, len(t.live))
	for _, f := range t.live {
		fi := f.snapshot()
		fi.Via = slices.Clone(fi.Via)
		out = append(out, fi)
	}
	t.mu.Unlock()
	slices.SortFunc(out, func(a, b FlowInfo) int { return int(a.ID - b.ID) })
	return out
}

// Recent lists recently ended flows, oldest first.
func (t *flows) Recent() []FlowInfo {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := slices.Clone(t.recent)
	for i := range out {
		out[i].Via = slices.Clone(out[i].Via)
	}
	return out
}

// Close ends a live flow; false when there is none with that id.
func (t *flows) Close(id uint64) bool {
	t.mu.Lock()
	f := t.live[id]
	t.mu.Unlock()
	if f == nil {
		return false
	}
	f.close()
	return true
}

// CloseAll ends every live flow.
func (t *flows) CloseAll() int {
	t.mu.Lock()
	all := make([]*flow, 0, len(t.live))
	for _, f := range t.live {
		all = append(all, f)
	}
	t.mu.Unlock()
	for _, f := range all {
		f.close()
	}
	return len(all)
}

func (t *flows) traffic() Traffic {
	t.mu.Lock()
	n := len(t.live)
	t.mu.Unlock()
	return Traffic{
		ExitUp: t.exitUp.Load(), ExitDown: t.exitDown.Load(),
		DirectUp: t.directUp.Load(), DirectDown: t.directDown.Load(),
		Active: n, Total: t.total.Load(), DeniedTotal: t.denied.Load(),
	}
}

// countWriter counts what passes into w for a flow.
type countWriter struct {
	w  net.Conn
	t  *flows
	f  *flow
	up bool
}

func (c countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.t.count(c.f, c.up, n)
	return n, err
}
