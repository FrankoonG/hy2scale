// Package daemon is the client service's control: the configuration file, the
// log buffer and the control API's handlers (package api has the shapes).
package daemon

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/FrankoonG/hy2scale/clientkit/api"
	"github.com/FrankoonG/hy2scale/clientkit/capture"
	"github.com/FrankoonG/hy2scale/clientkit/client"
	"github.com/FrankoonG/hy2scale/clientkit/engine"
	"github.com/FrankoonG/hy2scale/clientkit/geostore"
	"github.com/FrankoonG/hy2scale/clientkit/overlay"
	"github.com/FrankoonG/hy2scale/core/mesh"
	"github.com/FrankoonG/hy2scale/core/node"
	"github.com/FrankoonG/hy2scale/core/policy"
	"go.yaml.in/yaml/v3"
)

// File is the configuration file.
type File struct {
	engine.Config `yaml:",inline"`
	Tun           struct {
		Name   string `yaml:"name" json:"name"`
		MTU    int    `yaml:"mtu" json:"mtu"`
		OnLoss string `yaml:"on_loss,omitempty" json:"on_loss,omitempty"`
	} `yaml:"tun" json:"tun"`
	// Connect: capture is on; kept so that the daemon starts as it was
	// left (the switch in the user interface sets it).
	Connect bool `yaml:"connect" json:"connect"`

	Overlay           overlay.Config           `yaml:"overlay,omitempty" json:"-"`
	Rendezvous        mesh.PublicCatalogConfig `yaml:"rendezvous,omitempty" json:"-"`
	RendezvousRouting []mesh.DHTNode           `yaml:"rendezvous_routing,omitempty" json:"-"`
	// Update: settings of the program's own updates (UpdateSettings).
	Update yaml.Node `yaml:"update,omitempty" json:"-"`
}

// Load reads a configuration file and writes back startup migrations.
func Load(path string) (*File, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f File
	if err := yaml.Unmarshal(b, &f); err != nil {
		return nil, err
	}
	f.Capture = f.Capture.Defaults()
	if err := f.Capture.Validate(); err != nil {
		return nil, err
	}
	grouped := len(f.RuleGroups) > 0
	upgraded := f.Upgrade()
	if _, err := client.NormalizeOnLoss(f.Tun.OnLoss); err != nil {
		return nil, err
	}
	networkCount := len(f.Overlay.Networks)
	f.Overlay.Networks = slices.DeleteFunc(f.Overlay.Networks, func(network overlay.NetworkConfig) bool {
		return network.Code != "" && network.NetworkID == ""
	})
	dropped := networkCount - len(f.Overlay.Networks)
	if err := overlay.ValidateConfig(f.Overlay); err != nil {
		return nil, errNetworkInvalid
	}
	newInstance := f.Instance == ""
	if newInstance {
		var id [8]byte
		rand.Read(id[:])
		f.Instance = hex.EncodeToString(id[:])
	}
	if grouped {
		// for going back to an older version, which does not find the groups
		// where they are now
		if err := os.WriteFile(path+".before-rule-groups", b, 0o600); err != nil {
			return nil, fmt.Errorf("keep the configuration as it was: %w", err)
		}
	}
	if newInstance || dropped != 0 || upgraded {
		if err := saveFile(path, &f); err != nil {
			return nil, fmt.Errorf("save configuration migration: %w", err)
		}
	}
	if dropped != 0 {
		log.Printf("[overlay] dropped %d legacy shared-code network(s); rejoin using an invitation", dropped)
	}
	return &f, nil
}

// Control is the daemon's backend for the control channel.
type Control struct {
	c       *client.Client
	path    string // configuration file, rewritten after a change
	logs    *LogBuf
	started time.Time

	mu         sync.Mutex // committed file and control-plane mutations
	file       *File
	revFile    *File     // the file rev was worked out for
	rev        string    // its revision (configRevision)
	namesRetry time.Time // adoptNames failed: not before (Sample only)
	// contactsRetry: the same of keepContacts
	contactsRetry time.Time
	eventSlots    chan struct{}
	overlay       overlayControl
	rendezvous    rendezvousControl
	icons         appIcons
	publicIP      *PublicIP
	geo           *geostore.Store // GeoIP databases (nil without a configuration directory)
	canvasOnce    sync.Once
	canvases      *graphCanvases // the Nodes topology's custom canvases

	product, version string // of the program (WithProduct)
	attach           []func(*Control) Extension
	extensions       []Extension

	forwards forwardSet // ports opened through an exit (forward.go)

	tmu     sync.Mutex
	now     api.TrafficNow
	history []api.TrafficSample // oldest first, at most historyMax
	minutes *TrafficMinutes     // the last seven days
}

const historyMax = 300

// New returns the control of client c, whose configuration f was read
// from path; logs receives the daemon's log (NewLogBuf).
func New(c *client.Client, path string, f *File, logs *LogBuf, opts ...Option) *Control {
	if c != nil {
		return NewWithOverlayRoom(c, path, f, logs, c.Engine().RoomProvider(), opts...)
	}
	return NewWithOverlayRoom(c, path, f, logs, nil, opts...)
}

// Sample computes traffic rates and reconciles overlay system state until ctx ends.
func (k *Control) Sample(ctx context.Context) {
	go k.runPublicList(ctx)
	go k.keepConnected(ctx)
	if k.publicIP != nil {
		go k.publicIP.Run(ctx)
	}
	for _, x := range k.extensions {
		go x.Run(ctx)
	}
	t := time.NewTicker(time.Second)
	defer t.Stop()
	prev := k.c.Traffic()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			cur := k.c.Traffic()
			s := api.TrafficSample{T: now.Unix(),
				ExitUp: cur.ExitUp - prev.ExitUp, ExitDown: cur.ExitDown - prev.ExitDown,
				DirectUp: cur.DirectUp - prev.DirectUp, DirectDown: cur.DirectDown - prev.DirectDown}
			prev = cur
			k.tmu.Lock()
			k.now = api.TrafficNow{Traffic: cur,
				UpRate: s.ExitUp + s.DirectUp, DownRate: s.ExitDown + s.DirectDown,
				ExitUpRate: s.ExitUp, ExitDownRate: s.ExitDown}
			if len(k.history) >= historyMax {
				k.history = append(k.history[:0], k.history[len(k.history)-historyMax+1:]...)
			}
			k.history = append(k.history, s)
			k.tmu.Unlock()
			if k.minutes.Add(s) {
				k.saveMinutes()
			}
			k.reconcileOverlaySystem()
			k.adoptNames()
			k.keepContacts()
		}
	}
}

func (k *Control) saveMinutes() {
	if err := k.minutes.Save(); err != nil {
		log.Printf("traffic history not saved: %v", err)
	}
}

// Status is the daemon's state.
func (k *Control) Status() api.Status {
	s := api.Status{Version: k.version, CoreVersion: engine.CoreVersion, Started: k.started,
		State: k.c.State(), Gateways: nonNil(k.c.Engine().Gateways()), Reconcile: k.c.Stats()}
	s.Name = k.c.Engine().Config().Name
	s.ConfigRevision = k.configRevision()
	s.PacketRoutes = k.c.PacketRoutes()
	s.Capture = summarize(k.c.Capture(), k.c.Engine().Config())
	if s.State.State == client.StateOff {
		s.Capture.CaptureMode = "off"
	}
	s.Capture.HostRoutes = len(k.c.HostRoutes())
	s.Capture.OnLoss, s.Capture.GuardInstalled = k.c.CaptureGuardStatus()
	if s.State.State != client.StateOff && s.Capture.Scope != engine.ScopeMembers {
		s.Capture.Rival = k.c.Rival()
		s.Capture.ExitsDown = k.c.Engine().ExitsDown()
	}
	k.tmu.Lock()
	s.Traffic = k.now
	k.tmu.Unlock()
	s.Traffic.Traffic = k.c.Traffic()
	s.PublicIP = k.publicIPStatus()
	return s
}

// tree lists, for every path whose children the client knows, those
// children (only nested-enabled paths have any, by hy2scale's rules).
func (k *Control) tree() api.Tree {
	out := api.Tree{}
	var walk func(path string, depth int)
	walk = func(path string, depth int) {
		if depth > 8 {
			return
		}
		kids := k.c.Engine().Tree().Cached(path)
		if len(kids) == 0 {
			return
		}
		out[path] = kids
		for _, p := range kids {
			walk(path+"/"+p.Name, depth+1)
		}
	}
	for _, g := range k.c.Engine().Gateways() {
		if !g.Connected {
			continue
		}
		name := g.Name
		if g.Actual != "" {
			name = g.Actual
		}
		walk(name, 1)
	}
	for _, status := range k.memberPaths() {
		out[""] = append(out[""], node.TreePeer{Name: status.Path, ExitNode: status.Usable, Disabled: !status.Usable})
	}
	return out
}

func (k *Control) memberPathStatus(path string) api.MemberPathStatus {
	status := api.MemberPathStatus{Path: path, Usable: true}
	if err := k.c.Engine().MemberPathHealth(path); err != nil {
		status.Usable, status.Reason, status.Code = false, err.Error(), memberPathCode(err.Error())
	}
	return status
}

// memberPathCode sorts core's reasons (plain errors) into codes the UI
// can put into words; the first match wins.
func memberPathCode(reason string) string {
	for _, c := range []struct{ text, code string }{
		{"does not allow exit", "no_exit"},
		{"does not allow relay", "no_relay"},
		{"after a member", "node_after_member"},
		{"exceeds", "too_long"},
		{"invalid member hop", "invalid"},
		{"repeated or local member", "repeated"},
		{"ambiguous member", "ambiguous"},
		{"unknown member", "unknown"},
		{"no reachable DERP room", "no_derp"},
		{"not online together", "apart"},
		{"is disabled", "disabled"},
		{"is offline", "offline"},
		{"must share a client network", "apart"},
		{"unavailable", "unavailable"},
	} {
		if strings.Contains(reason, c.text) {
			return c.code
		}
	}
	return "other"
}

func (k *Control) memberPaths() []api.MemberPathStatus {
	paths := make([]api.MemberPathStatus, 0)
	k.overlay.mu.Lock()
	manager := k.overlay.manager
	k.overlay.mu.Unlock()
	if manager == nil {
		return paths
	}
	networks := manager.List()
	counts := make(map[string]int)
	for _, network := range networks {
		for _, member := range network.Members {
			counts[member.Name]++
		}
	}
	seen := make(map[string]bool)
	for _, network := range networks {
		for _, member := range network.Members {
			if member.Device == network.Device {
				continue
			}
			path := "@" + member.Name
			if counts[member.Name] > 1 {
				path += "." + network.Name
			}
			if !seen[path] {
				paths = append(paths, k.memberPathStatus(path))
				seen[path] = true
			}
		}
	}
	return paths
}

func (k *Control) system() api.System {
	host, _ := os.Hostname()
	s := api.System{OS: runtime.GOOS, Arch: runtime.GOARCH, Version: k.version, CoreVersion: engine.CoreVersion,
		Hostname: host, Instance: k.c.Engine().Config().Instance, Tun: k.c.TunName(), ConfigPath: k.path,
		BlockOtherDNS: k.c.Platform().Capabilities().BlockOtherDNS}
	if u, err := k.c.Platform().Uplink(); err == nil {
		s.Uplink, s.UplinkV4, s.UplinkV6 = u.Name, u.V4, u.V6
	}
	s.UplinkDNS = k.c.UplinkDNS()
	if len(s.UplinkDNS) == 0 {
		if ups, err := k.c.Platform().UplinkDNS(); err == nil {
			for _, a := range ups {
				s.UplinkDNS = append(s.UplinkDNS, a.String())
			}
		}
	}
	return s
}

func revision(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:6])
}

// configRevision is the revision of the configuration now; it is worked
// out again only after the file changed (every change replaces k.file).
func (k *Control) configRevision() string {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.revFile != k.file {
		doc, err := k.doc(k.file)
		if err != nil {
			return ""
		}
		k.revFile, k.rev = k.file, doc.Revision
	}
	return k.rev
}

func (k *Control) configDoc() (api.ConfigDoc, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.doc(k.file)
}

func (k *Control) doc(file *File) (api.ConfigDoc, error) {
	copy := withoutContacts(*file)
	copy.Capture = copy.Capture.Defaults()
	b, err := json.Marshal(&copy)
	if err != nil {
		return api.ConfigDoc{}, err
	}
	return api.ConfigDoc{Revision: revision(b), Path: k.path, Config: b}, nil
}

// errStale: the configuration changed since the revision the caller had.
var errStale = errors.New("the configuration changed meanwhile")

// putConfig applies a configuration given as JSON (the File shape) and,
// when it took effect, writes it to the configuration file.
func (k *Control) putConfig(p api.ConfigPut) (api.ConfigDoc, error) {
	var f File
	dec := json.NewDecoder(bytes.NewReader(p.Config))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return api.ConfigDoc{}, fmt.Errorf("config: %w", err)
	}
	if _, err := client.NormalizeOnLoss(f.Tun.OnLoss); err != nil {
		return api.ConfigDoc{}, err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if p.Revision != "" {
		cur, err := k.doc(k.file)
		if err != nil {
			return api.ConfigDoc{}, err
		}
		if cur.Revision != p.Revision {
			return api.ConfigDoc{}, errStale
		}
	}
	if f.Instance == "" {
		f.Instance = k.file.Instance
	}
	f.Connect = k.file.Connect // the switch sets it, not the editor
	f.Overlay = k.file.Overlay
	f.Rendezvous = k.file.Rendezvous
	f.Update = k.file.Update
	takeContacts(&f, k.file)
	f.Capture = f.Capture.Defaults()
	f.Upgrade()
	// the client has no nesting of its own any more (the gateways decide)
	f.Nested = nil
	// database paths are installed into the store, not kept in the file
	if k.geo != nil && len(f.GeoIP) > 0 {
		k.installGeoPaths(f.GeoIP)
		f.GeoIP = nil
	}
	doc, err := k.doc(&f)
	if err != nil {
		return api.ConfigDoc{}, err
	}
	tmp, err := stageFile(k.path, &f)
	if err != nil {
		return api.ConfigDoc{}, fmt.Errorf("stage configuration: %w", err)
	}
	defer os.Remove(tmp)
	if err := k.c.ReloadAndCommit(&f.Config, func() error { return os.Rename(tmp, k.path) }); err != nil {
		return api.ConfigDoc{}, err
	}
	if f.Tun != k.file.Tun {
		log.Printf("[config] TUN settings take effect at the next connect")
	}
	k.file = &f
	return doc, nil
}

func stageFile(path string, file *File) (string, error) {
	b, err := yaml.Marshal(file)
	if err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		return "", err
	}
	_, err = tmp.Write(b)
	if err == nil {
		err = tmp.Sync()
	}
	if err = errors.Join(err, tmp.Close()); err != nil {
		os.Remove(tmp.Name())
		return "", err
	}
	return tmp.Name(), nil
}

func saveFile(path string, file *File) error {
	tmp, err := stageFile(path, file)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	return os.Rename(tmp, path)
}

// setConnect turns the main switch: capture and the member networks. It
// remembers the switch, so that the daemon starts the same way. Off takes
// the networks offline before capture stops; on brings them back after
// capture is on, so that the session is made with the device settings.
func (k *Control) setConnect(on bool) (client.State, error) {
	k.overlay.mu.Lock()
	defer k.overlay.mu.Unlock()
	if !on {
		k.setOverlayOnline(false)
	}
	state, err := k.setCapture(on)
	if on && (state.State == client.StateOn || state.State == client.StateConnecting) {
		k.setOverlayOnline(true)
	}
	return state, err
}

func (k *Control) setCapture(on bool) (client.State, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if on {
		if err := k.c.ConnectWithTunOnLoss(k.file.Tun.Name, k.file.Tun.MTU, k.file.Tun.OnLoss); err != nil {
			return k.c.State(), nil
		}
	} else {
		k.c.Disconnect()
	}
	state := k.c.State()
	if k.file.Connect == on {
		return state, nil
	}
	next := *k.file
	next.Connect = on
	if err := saveFile(k.path, &next); err != nil {
		return state, fmt.Errorf("capture state is %s but saving the startup setting failed: %w", state.State, err)
	}
	k.file = &next
	return state, nil
}

// summarize: a capture set's mode, size and the rules that make it full.
// The analysis marks a rule full when the flow reached it without any
// look at the destination; when an earlier rule did look, a full set may
// have no such rule, and the rules that decide without the destination
// themselves (by their own condition, p) are named instead.
func summarize(set *capture.Set, cfg *engine.Config) api.CaptureSummary {
	p := cfg.ActivePolicy()
	mode := cfg.Capture.Defaults()
	s := api.CaptureSummary{Mode: api.ModeSelective, Full4: set.Full4, Full6: set.Full6, Prefixes: len(set.Prefixes)}
	s.CaptureMode = mode.Mode
	if mode.Mode == engine.CaptureRule {
		s.Scope = cfg.EffectiveScope()
		s.GroupUnusable = cfg.ActiveUnusable()
		// what the dynamic way would take over, whichever is chosen
		if dyn := set.Dynamic; dyn != nil {
			s.DynamicFullBy = drawsAll(dyn, p)
		} else if s.Scope == engine.ScopeDynamic {
			s.DynamicFullBy = drawsAll(set, p)
		}
	}
	// full: the whole family, or all but the local and reserved addresses
	// (a rule ahead keeping the LAN direct leaves those out)
	if !set.Full4 && !set.Full6 && !mostOf(set.Prefixes) {
		return s
	}
	s.Mode = api.ModeFull
	s.FullBy = drawsAll(set, p)
	return s
}

// drawsAll: the rules that make set take over all but the local and
// reserved addresses (a rule ahead keeping the LAN direct leaves those
// out; it is all the same), none when it does not. A rule that decides
// without a range of the destination's address (by a country or an ASN,
// which cannot be turned into ranges, or by nothing of the address) is
// named.
func drawsAll(set *capture.Set, p *policy.Config) []api.Cause {
	if !set.Full4 && !set.Full6 && !mostOf(set.Prefixes) {
		return nil
	}
	var out []api.Cause
	for _, c := range set.Causes {
		if r := findRule(p, c.Policy, c.Rule); c.Full || r != nil && !readsRange(r.When, 0) {
			out = append(out, api.Cause{Policy: c.Policy, Path: c.Path, Rule: c.Rule, Reason: c.Reason, Full: true})
		}
	}
	return out
}

// mostOf: prefixes cover 97% of IPv4 (all but the private and reserved
// ranges), or the whole of IPv6's global unicast block.
func mostOf(prefixes []netip.Prefix) bool {
	var v4 float64
	// the first address of IPv6's global unicast block (2 followed by zeros)
	global := netip.AddrFrom16([16]byte{0x20})
	for _, pf := range prefixes {
		if pf.Addr().Is4() {
			v4 += math.Ldexp(1, 32-pf.Bits())
		} else if pf.Bits() <= 3 && pf.Contains(global) {
			return true
		}
	}
	return v4 >= 0.97*math.Ldexp(1, 32)
}

// readsRange: the condition reads a range of the destination's address
// (dst_ip, dst_domain); a country or an ASN is no range.
func readsRange(c *policy.Condition, depth int) bool {
	if c == nil {
		return false
	}
	if depth > 32 {
		return true
	}
	switch c.Type {
	case policy.CondMatch:
		return c.Field == policy.FieldDstIP || c.Field == policy.FieldDstDomain
	case policy.CondRef:
		return true
	}
	if readsRange(c.Item, depth+1) {
		return true
	}
	for i := range c.Items {
		if readsRange(&c.Items[i], depth+1) {
			return true
		}
	}
	return false
}

// findRule: rule id of policy set id, at any depth of its flows.
func findRule(p *policy.Config, set, id string) *policy.Rule {
	if p == nil || id == "" {
		return nil
	}
	var in func(rules []policy.Rule) *policy.Rule
	in = func(rules []policy.Rule) *policy.Rule {
		for i := range rules {
			if rules[i].ID == id {
				return &rules[i]
			}
			if r := in(rules[i].Then.Rules); r != nil {
				return r
			}
		}
		return nil
	}
	for i := range p.Policies {
		if p.Policies[i].ID == set {
			return in(p.Policies[i].Rules)
		}
	}
	return nil
}

// previewCapture: what a configuration (the File shape, as PUT takes it)
// would capture, without applying it.
func (k *Control) previewCapture(p api.ConfigPut) (api.CaptureSummary, error) {
	var f File
	dec := json.NewDecoder(bytes.NewReader(p.Config))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return api.CaptureSummary{}, fmt.Errorf("config: %w", err)
	}
	f.Upgrade()
	set, err := k.c.PreviewCapture(&f.Config)
	if err != nil {
		return api.CaptureSummary{}, err
	}
	return summarize(set, &f.Config), nil
}

func (k *Control) capture() api.Capture {
	set := k.c.Capture()
	out := api.Capture{CaptureSummary: k.Status().Capture, List: []string{}, HostList: []string{}, Causes: []api.Cause{}}
	for i, p := range set.Prefixes {
		if i == 4096 {
			out.Truncated = true
			break
		}
		out.List = append(out.List, p.String())
	}
	for _, p := range k.c.HostRoutes() {
		out.HostList = append(out.HostList, p.String())
	}
	for _, c := range set.Causes {
		out.Causes = append(out.Causes, api.Cause{Policy: c.Policy, Path: c.Path, Rule: c.Rule, Reason: c.Reason, Full: c.Full})
	}
	for _, a := range []netip.Addr{client.DNSAddr4, client.DNSAddr6} {
		out.Always = append(out.Always, netip.PrefixFrom(a, a.BitLen()).String())
		out.DNSServers = append(out.DNSServers, a.String())
	}
	return out
}

func (k *Control) explain(ctx context.Context, x api.Explain) api.Decision {
	if x.Net == "" {
		x.Net = "tcp"
	}
	host := strings.TrimSuffix(strings.TrimSpace(x.Host), ".")
	ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
	eng := k.c.Engine()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var d policy.Decision
	var out api.Decision
	// one rule group's rules alone, or the client's decision now
	target := eng.ExplainTarget
	if x.Group != nil {
		group := *x.Group
		target = func(ctx context.Context, network, host string, ip netip.Addr, port uint16) (policy.Decision, netip.Addr, error) {
			return eng.ExplainInGroup(ctx, group, network, host, ip, port)
		}
	}
	if err == nil {
		ip = ip.Unmap()
		var gerr error
		d, _, gerr = target(ctx, x.Net, "", ip, x.Port)
		if gerr != nil {
			out.Error = gerr.Error()
		}
		out.Captured = k.c.Capture().Contains(ip)
	} else {
		var chosen netip.Addr
		var lerr error
		d, chosen, lerr = target(ctx, x.Net, host, netip.Addr{}, x.Port)
		if lerr != nil {
			out.Error = lerr.Error()
		}
		var addrs []netip.Addr
		if chosen.IsValid() {
			addrs = []netip.Addr{chosen}
		}
		out.Captured = k.c.Capture().Contains(chosen) || k.c.Analyzer().Domain(host, addrs)
	}
	out.Action, out.Reason, out.Fields = client.ActionDefault, d.Reason, d.Fields
	switch d.Terminal.Type {
	case policy.TermExit:
		out.Action, out.Paths, out.Mode = client.ActionExit, d.Terminal.Paths, d.Terminal.Mode
		for _, path := range out.Paths {
			if overlay.IsMemberPath(path) {
				out.MemberPaths = append(out.MemberPaths, k.memberPathStatus(path))
			}
		}
	case policy.TermDeny:
		out.Action = client.ActionDeny
		if d.Terminal.Reject {
			out.Action = client.ActionReject
		}
	}
	if n := len(d.Chain); n > 0 {
		h := d.Chain[n-1]
		out.Policy, out.PolicyName, out.Rule, out.RuleName, out.RulePath = h.Policy, h.PolicyName, h.Rule, h.RuleName, h.Path
	}
	for _, h := range d.Chain {
		b, _ := json.Marshal(h)
		out.Chain = append(out.Chain, b)
	}
	return out
}

// ---- HTTP ----

// Handler serves the control API.
func (k *Control) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, k.Status()) })
	mux.HandleFunc("GET /v1/system", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, k.system()) })
	mux.HandleFunc("GET /v1/tree", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, k.tree()) })
	// the sets that cannot be used, per rule group ("" = the default group)
	mux.HandleFunc("GET /v1/rules/check", func(w http.ResponseWriter, r *http.Request) {
		cfg := k.c.Engine().Config()
		out := map[string]policy.SetIssues{"": policy.CheckSets(cfg.GroupRules(""))}
		if cfg.Policy != nil {
			for _, g := range cfg.Policy.Groups {
				out[g.ID] = policy.CheckSets(cfg.GroupRules(g.ID))
			}
		}
		writeJSON(w, out)
	})
	mux.HandleFunc("GET /v1/manage", k.manage)
	k.forwardRoutes(mux)
	mux.HandleFunc("GET /v1/member-paths", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, k.memberPaths()) })
	// any member path (G1/@nas, @relay/@nas ...): usable, or why not
	mux.HandleFunc("GET /v1/member-paths/check", func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimSpace(r.URL.Query().Get("path"))
		if !overlay.IsMemberPath(path) {
			http.Error(w, "not a member path", http.StatusBadRequest)
			return
		}
		writeJSON(w, k.memberPathStatus(path))
	})
	mux.HandleFunc("GET /v1/config", func(w http.ResponseWriter, r *http.Request) {
		doc, err := k.configDoc()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, doc)
	})
	mux.HandleFunc("PUT /v1/config", func(w http.ResponseWriter, r *http.Request) {
		var p api.ConfigPut
		if !readJSON(w, r, &p) {
			return
		}
		doc, err := k.putConfig(p)
		if err == nil {
			// one outbound BBR profile for this device: member links too
			k.syncMemberProfile()
		}
		if err != nil {
			code := http.StatusUnprocessableEntity
			if errors.Is(err, errStale) {
				code = http.StatusConflict
			}
			writeErr(w, code, err)
			return
		}
		writeJSON(w, doc)
	})
	setConnect := func(on bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			state, err := k.setConnect(on)
			if err != nil {
				writeErr(w, http.StatusInternalServerError, err)
				return
			}
			writeJSON(w, state)
		}
	}
	mux.HandleFunc("POST /v1/connect", setConnect(true))
	mux.HandleFunc("POST /v1/disconnect", setConnect(false))
	mux.HandleFunc("GET /v1/flows", func(w http.ResponseWriter, r *http.Request) {
		live, recent := k.c.Flows()
		writeJSON(w, api.Flows{Live: nonNil(live), Recent: nonNil(recent)})
	})
	mux.HandleFunc("DELETE /v1/flows", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, api.Closed{Closed: k.c.CloseFlow(0)})
	})
	mux.HandleFunc("DELETE /v1/flows/{id}", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
		if err != nil || id == 0 {
			writeErr(w, http.StatusBadRequest, errors.New("bad flow id"))
			return
		}
		writeJSON(w, api.Closed{Closed: k.c.CloseFlow(id)})
	})
	mux.HandleFunc("GET /v1/logs", func(w http.ResponseWriter, r *http.Request) {
		after, _ := strconv.ParseUint(r.URL.Query().Get("after"), 10, 64)
		writeJSON(w, k.logs.After(after))
	})
	mux.HandleFunc("GET /v1/traffic", func(w http.ResponseWriter, r *http.Request) {
		k.tmu.Lock()
		h := slices.Clone(k.history)
		k.tmu.Unlock()
		writeJSON(w, nonNil(h))
	})
	mux.HandleFunc("GET /v1/traffic/minutes", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, k.minutes.All()) })
	mux.HandleFunc("GET /v1/capture", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, k.capture()) })
	mux.HandleFunc("POST /v1/capture/preview", func(w http.ResponseWriter, r *http.Request) {
		var p api.ConfigPut
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<20)).Decode(&p); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		s, err := k.previewCapture(p)
		if err != nil {
			writeErr(w, http.StatusUnprocessableEntity, err)
			return
		}
		writeJSON(w, s)
	})
	mux.HandleFunc("POST /v1/explain", func(w http.ResponseWriter, r *http.Request) {
		var x api.Explain
		if !readJSON(w, r, &x) {
			return
		}
		if strings.TrimSpace(x.Host) == "" {
			writeErr(w, http.StatusBadRequest, errors.New("no host"))
			return
		}
		writeJSON(w, k.explain(r.Context(), x))
	})
	mux.HandleFunc("POST /v1/gateways/{name}/retry", func(w http.ResponseWriter, r *http.Request) {
		if !k.c.Engine().Retry(r.PathValue("name")) {
			writeErr(w, http.StatusNotFound, errors.New("no such gateway, or it is disabled"))
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /v1/dns/flush", func(w http.ResponseWriter, r *http.Request) {
		if err := k.c.Platform().FlushDNSCache(); err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /v1/geoip", func(w http.ResponseWriter, r *http.Request) {
		var q api.GeoQuery
		if !readJSON(w, r, &q) {
			return
		}
		if len(q.IPs) > 512 {
			writeErr(w, http.StatusBadRequest, errors.New("at most 512 addresses"))
			return
		}
		out := api.GeoAnswer{Results: map[string]any{}}
		for _, s := range q.IPs {
			a, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(s), "[]"))
			if err != nil {
				continue
			}
			res, ok := k.c.Engine().GeoLookup(a, q.Lang)
			if !ok {
				break
			}
			out.Available = true
			out.Results[s] = res
		}
		writeJSON(w, out)
	})
	mux.HandleFunc("GET /v1/apps/icon", k.appIcon)
	mux.HandleFunc("GET /v1/events", k.events)
	k.overlayRoutes(mux)
	k.geoRoutes(mux)
	k.graphCanvasRoutes(mux)
	k.rendezvousRoutes(mux)
	for _, x := range k.extensions {
		x.Routes(mux)
	}
	return mux
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// events streams newline-delimited JSON: the status every second, new log
// lines as they come, the tree when it changes (checked every 3 s) and,
// with ?flows=1, the flows every second.
func (k *Control) events(w http.ResponseWriter, r *http.Request) {
	select {
	case k.eventSlots <- struct{}{}:
		defer func() { <-k.eventSlots }()
	default:
		writeErr(w, http.StatusServiceUnavailable, errors.New("too many event subscribers"))
		return
	}
	controller := http.NewResponseController(w)
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Cache-Control", "no-store")
	enc := json.NewEncoder(w)
	send := func(typ string, data any) bool {
		if r.Context().Err() != nil || controller.SetWriteDeadline(time.Now().Add(time.Second)) != nil {
			return false
		}
		return enc.Encode(api.Event{Type: typ, Data: data}) == nil &&
			controller.Flush() == nil && controller.SetWriteDeadline(time.Time{}) == nil
	}
	logs, cancel := k.logs.Subscribe()
	defer cancel()
	withFlows := r.URL.Query().Get("flows") == "1"
	var lastTree []byte
	sendTree := func() bool {
		b, _ := json.Marshal(k.tree())
		if bytes.Equal(b, lastTree) {
			return true
		}
		lastTree = b
		return send("tree", json.RawMessage(b))
	}
	if !send("status", k.Status()) || !sendTree() {
		return
	}
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for n := 1; ; {
		select {
		case <-r.Context().Done():
			return
		case e := <-logs:
			if !send("log", e) {
				return
			}
		case <-tick.C:
			n++
			if !send("status", k.Status()) {
				return
			}
			if n%3 == 0 && !sendTree() {
				return
			}
			if withFlows {
				live, recent := k.c.Flows()
				if !send("flows", api.Flows{Live: nonNil(live), Recent: nonNil(recent)}) {
					return
				}
			}
		}
	}
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	b, err := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	if err == nil {
		err = json.Unmarshal(b, v)
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("bad request: %w", err))
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, err error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
}
