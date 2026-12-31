// Package api is the daemon's control API: the shapes it answers and
// accepts on the control socket. The user interface and the command-line
// tool speak it; the routes are:
//
//	GET    /v1/status              Status
//	GET    /v1/system              System
//	GET    /v1/tree                Tree
//	GET    /v1/config              ConfigDoc
//	PUT    /v1/config              ConfigPut → ConfigDoc (409 on a stale revision, 422 invalid)
//	POST   /v1/connect             State (start capturing)
//	POST   /v1/disconnect          State
//	GET    /v1/flows               Flows
//	DELETE /v1/flows               Closed (every live flow)
//	DELETE /v1/flows/{id}          Closed
//	GET    /v1/logs?after=SEQ      []LogEntry
//	GET    /v1/traffic             []TrafficSample (the last five minutes)
//	GET    /v1/traffic/minutes     []TrafficSample (the last seven days, an average a minute)
//	GET    /v1/capture             Capture
//	POST   /v1/explain             Explain → Decision
//	POST   /v1/gateways/{name}/retry
//	POST   /v1/dns/flush
//	POST   /v1/geoip               GeoQuery → GeoAnswer
//	GET    /v1/apps/icon?path=P    image/png (P: a flow's process_path; 404 without icon)
//	GET    /v1/events?flows=1      newline-delimited Event
//
// Errors are {"error": "..."} with a 4xx or 5xx status.
package api

import (
	"encoding/json"
	"time"

	"github.com/FrankoonG/hy2scale/clientkit/client"
	"github.com/FrankoonG/hy2scale/clientkit/engine"
	"github.com/FrankoonG/hy2scale/core/node"
)

// Status is the daemon's state at a glance.
type Status struct {
	Version     string    `json:"version"`      // this client
	CoreVersion string    `json:"core_version"` // the embedded hy2scale core
	Name        string    `json:"name"`
	Started     time.Time `json:"started"`

	State        client.State               `json:"state"`
	Capture      CaptureSummary             `json:"capture"`
	Gateways     []engine.GatewayStatus     `json:"gateways"`
	PacketRoutes []client.PacketRouteStatus `json:"packet_routes"`
	Traffic      TrafficNow                 `json:"traffic"`
	// Reconcile: how the client keeps the system state.
	Reconcile client.Stats `json:"reconcile"`
	// PublicIP: this device's public addresses when it connects directly
	// (the exit address of direct connections).
	PublicIP PublicIP `json:"public_ip"`
	// ConfigRevision: the revision of the configuration now (GET
	// /v1/config), so that every window sees a change made elsewhere.
	ConfigRevision string `json:"config_revision"`
}

// PublicIP: public addresses per family; a family not found is left out.
type PublicIP struct {
	IPv4 string `json:"ipv4,omitempty"`
	IPv6 string `json:"ipv6,omitempty"`
}

// Capture modes.
const (
	ModeSelective = "selective" // only what the rules may send elsewhere
	ModeFull      = "full"      // a whole family (a rule decides without the address)
)

// CaptureSummary is the size of the capture set.
type CaptureSummary struct {
	Mode        string `json:"mode"`
	CaptureMode string `json:"capture_mode"`
	Scope       string `json:"scope,omitempty"`
	// GroupUnusable: the rule mode's group cannot take traffic (its
	// primary set cannot be used): every flow the rules decide is rejected.
	GroupUnusable  bool   `json:"group_unusable,omitempty"`
	Full4          bool   `json:"full4,omitempty"`
	Full6          bool   `json:"full6,omitempty"`
	Prefixes       int    `json:"prefixes"`
	HostRoutes     int    `json:"host_routes"`
	OnLoss         string `json:"on_loss"`
	GuardInstalled bool   `json:"guard_installed"`
	// Rival: while capture is on, the tunnel interface of another program
	// that also takes all traffic ("" when there is none).
	Rival string `json:"rival,omitempty"`
	// ExitsDown: while capture is on, the exits flows are sent to that do
	// not answer (told by the flows, not by the node tree, which lists a
	// node as long as another path to it works).
	ExitsDown []engine.ExitDown `json:"exits_down,omitempty"`
	// FullBy: the rules that capture a whole family.
	FullBy []Cause `json:"full_by,omitempty"`
	// DynamicFullBy: the rules that make the rule mode's dynamic way take
	// over everything (as full), whatever way is chosen now: a rule that
	// decides without the destination's address (a country, say).
	DynamicFullBy []Cause `json:"dynamic_full_by,omitempty"`
}

// Cause is a rule that adds to the capture set.
type Cause struct {
	Policy string `json:"policy,omitempty"` // policy set id
	Path   string `json:"path"`             // rule position ("2.1", "default")
	Rule   string `json:"rule,omitempty"`   // rule id
	Reason string `json:"reason"`
	Full   bool   `json:"full,omitempty"`
}

// TrafficNow: totals since the daemon started and the rates over the
// last second (bytes/s).
type TrafficNow struct {
	client.Traffic
	UpRate       uint64 `json:"up_rate"`
	DownRate     uint64 `json:"down_rate"`
	ExitUpRate   uint64 `json:"exit_up_rate"`
	ExitDownRate uint64 `json:"exit_down_rate"`
}

// TrafficSample is one second of traffic, or the average of a minute (bytes/s).
type TrafficSample struct {
	T          int64  `json:"t"` // unix seconds
	ExitUp     uint64 `json:"exit_up"`
	ExitDown   uint64 `json:"exit_down"`
	DirectUp   uint64 `json:"direct_up"`
	DirectDown uint64 `json:"direct_down"`
}

// System describes the device and the daemon's place on it.
type System struct {
	OS          string   `json:"os"`
	Arch        string   `json:"arch"`
	Version     string   `json:"version"`
	CoreVersion string   `json:"core_version"`
	Hostname    string   `json:"hostname"`
	Instance    string   `json:"instance"`
	Tun         string   `json:"tun,omitempty"` // capture interface while on
	Uplink      string   `json:"uplink,omitempty"`
	UplinkV4    bool     `json:"uplink_v4"`
	UplinkV6    bool     `json:"uplink_v6"`
	UplinkDNS   []string `json:"uplink_dns,omitempty"`
	ConfigPath  string   `json:"config_path"`
	// BlockOtherDNS: the platform can keep other interfaces' resolvers
	// from answering (Windows).
	BlockOtherDNS bool `json:"block_other_dns"`
}

// Tree is the node tree: for every path whose children the client knows,
// those children (paths start at a gateway's node name).
type Tree map[string][]node.TreePeer

type MemberPathStatus struct {
	Path   string `json:"path"`
	Usable bool   `json:"usable"`
	Reason string `json:"reason,omitempty"`
	// Code: why it is not usable, for the UI (no_exit, no_relay, offline,
	// unknown, ambiguous, no_derp, apart, node_after_member, disabled,
	// repeated, too_long, invalid, unavailable, other)
	Code string `json:"code,omitempty"`
}

// ConfigDoc is the configuration with its revision (for PUT).
type ConfigDoc struct {
	Revision string          `json:"revision"`
	Path     string          `json:"path"`
	Config   json.RawMessage `json:"config"`
}

// ConfigPut replaces the configuration. Revision: the one it was based
// on ("" = do not check).
type ConfigPut struct {
	Revision string          `json:"revision"`
	Config   json.RawMessage `json:"config"`
}

// Flows lists the live flows and the recently ended ones (oldest first).
type Flows struct {
	Live   []client.FlowInfo `json:"live"`
	Recent []client.FlowInfo `json:"recent"`
}

// Closed: how many flows were closed.
type Closed struct {
	Closed int `json:"closed"`
}

// LogEntry is one line of the daemon's log.
type LogEntry struct {
	Seq    uint64    `json:"seq"`
	Time   time.Time `json:"time"`
	Level  string    `json:"level"`  // info, warn, error
	Source string    `json:"source"` // the [tag] the line began with ("" = none)
	Msg    string    `json:"msg"`
}

// Capture is the capture set in full.
type Capture struct {
	CaptureSummary
	List       []string `json:"list"` // prefixes, at most 4096
	Truncated  bool     `json:"truncated,omitempty"`
	HostList   []string `json:"host_list"`
	Causes     []Cause  `json:"causes"`
	Always     []string `json:"always"` // the client's own addresses
	DNSServers []string `json:"dns_servers"`
}

// Explain asks how a hypothetical flow would be decided.
type Explain struct {
	Net  string `json:"net"`  // tcp (default), udp, icmp
	Host string `json:"host"` // a name or an address
	Port uint16 `json:"port"`
	// Group: the rules of this rule group alone ("" = the default group),
	// whatever the mode in use; absent = as the client decides now.
	Group *string `json:"group,omitempty"`
}

// Decision answers Explain.
type Decision struct {
	Action     string            `json:"action"` // exit, default, deny, reject
	Paths      []string          `json:"paths,omitempty"`
	Mode       string            `json:"mode,omitempty"`
	Policy     string            `json:"policy,omitempty"`
	PolicyName string            `json:"policy_name,omitempty"`
	Rule       string            `json:"rule,omitempty"`
	RuleName   string            `json:"rule_name,omitempty"`
	RulePath   []int             `json:"rule_path,omitempty"`
	Reason     string            `json:"reason,omitempty"`
	Chain      []json.RawMessage `json:"chain,omitempty"` // the policy hops
	Fields     map[string]string `json:"fields,omitempty"`
	// Captured: whether the address would reach the client at all (with
	// a name: true when the name's answers would get host routes).
	Captured    bool               `json:"captured"`
	Error       string             `json:"error,omitempty"`
	MemberPaths []MemberPathStatus `json:"member_paths,omitempty"`
}

// GeoQuery asks the GeoIP databases about addresses (at most 512).
type GeoQuery struct {
	IPs  []string `json:"ips"`
	Lang string   `json:"lang"`
}

// GeoAnswer: per address, core/geoip's Result; Available is false when
// no database is loaded.
type GeoAnswer struct {
	Available bool           `json:"available"`
	Results   map[string]any `json:"results"`
}

// Event is one line of the event stream.
type Event struct {
	Type string `json:"type"` // status, log, tree, flows
	Data any    `json:"data"`
}
