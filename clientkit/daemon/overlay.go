package daemon

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/FrankoonG/hy2scale/core/mesh"
	"github.com/FrankoonG/hy2scale/clientkit/client"
	"github.com/FrankoonG/hy2scale/clientkit/overlay"
)

type overlayControl struct {
	// Serialize API edits, Apply and Close. Member callbacks only take Control.mu.
	mu           sync.Mutex
	manager      *overlay.Manager
	controller   *mesh.Controller
	system       []client.OverlaySystemNetwork
	systemFailed bool
	// offline: the main switch is off, so every network is taken offline;
	// each network's own switch stays as saved.
	offline bool
}

// overlayOnline is cfg as the main switch allows it: off takes every
// network offline without changing the saved switches, and holds back what a
// left network still has to hand over.
func overlayOnline(cfg overlay.Config, offline bool) overlay.Config {
	if !offline {
		return cfg
	}
	cfg = cfg.Clone()
	cfg.Offline = true
	for i := range cfg.Networks {
		cfg.Networks[i].Enabled = false
	}
	return cfg
}

// NewWithOverlayRoom attaches a room implementation to the daemon control.
// A nil room starts the manager without a node transport.
func NewWithOverlayRoom(c *client.Client, path string, file *File, logs *LogBuf, room overlay.Room, opts ...Option) *Control {
	k := &Control{c: c, path: path, file: file, logs: logs, started: time.Now(), eventSlots: make(chan struct{}, 16),
		product: "hy2scale", version: "dev"}
	for _, opt := range opts {
		opt(k)
	}
	k.minutes = OpenTrafficMinutes(besideConfig(path, TrafficFile))
	k.openGeoStore() // before the public-services list is restored: it supplies the sources
	manager := overlay.NewManager(room, k.saveOverlayMembers)
	manager.SetMembershipSaver(k.saveOverlayMembership)
	if c != nil {
		// as an exit, members' DNS is answered with this device's own resolvers
		// (core has none to fall back to on Windows)
		manager.SetExitResolvers(c.Engine().OwnResolvers)
		// as an exit, the host's routes and gateways are refused like its
		// addresses (core reads routes only on Linux)
		if source := exitHostSource(c.Platform()); source != nil {
			manager.SetExitHost(source)
		}
	}
	// relay and STUN names resolved over DNS over HTTPS, not the (maybe
	// polluted) system resolver, as the node does
	mesh.SetPublicResolver(mesh.DoHResolver())
	manager.SetPublicRendezvous(k.RendezvousCatalog(), NewPublicRendezvousLane, k.dhtOptions())
	k.publicIP = k.newPublicIP() // after the catalog: the list is restored
	k.startGeoStore()
	// the main switch covers the member networks (without a client there
	// is no switch)
	k.overlay.offline = c != nil && !file.Connect
	startup := overlayOnline(file.Overlay.Clone(), k.overlay.offline)
	// one outbound BBR profile for this device: gateways and member links
	startup.BBRProfile = file.Config.BBRProfile
	if err := manager.Apply(startup); err != nil {
		manager.Close()
		log.Print("[overlay] invalid startup configuration")
	} else {
		k.overlay.manager = manager
		k.overlay.controller = mesh.NewController(manager, mesh.ControllerStore{
			Lock: &k.mu,
			Load: func() mesh.Config { return k.file.Overlay },
			Save: func(cfg mesh.Config) error {
				next := *k.file
				next.Overlay = cfg
				if err := saveFile(k.path, &next); err != nil {
					return err
				}
				k.file = &next
				return nil
			},
		}, k.applyOverlay, k.reconcileOverlaySystemLocked)
		if err := k.refreshOverlaySystemLocked(true); err != nil {
			log.Printf("[overlay] startup system setup: %v", err)
		}
	}
	for _, attach := range k.attach {
		k.extensions = append(k.extensions, attach(k))
	}
	return k
}

// OverlayManager returns the manager borrowed from the control, or nil if it
// is unavailable. The caller must not close it or use it after Control.Close.
func (k *Control) OverlayManager() *overlay.Manager {
	k.overlay.mu.Lock()
	defer k.overlay.mu.Unlock()
	return k.overlay.manager
}

// Close releases the overlay manager. It is safe to call more than once.
func (k *Control) Close() {
	k.saveMinutes()
	k.forwards.closeAll()
	if k.geo != nil {
		k.geo.DisableAuto()
	}
	k.overlay.mu.Lock()
	defer k.overlay.mu.Unlock()
	if k.overlay.manager != nil {
		k.overlay.manager.Close()
		k.overlay.manager = nil
		k.overlay.controller = nil
		if k.c != nil {
			_ = k.c.SetOverlay(nil)
		}
	}
}

func (k *Control) overlayIndex(cfg overlay.Config, id string) int {
	return slices.IndexFunc(cfg.Networks, func(network overlay.NetworkConfig) bool {
		return network.NetworkID != "" && network.NetworkID == id
	})
}

func (k *Control) saveOverlayMembers(id string, members []overlay.Record) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	idx := k.overlayIndex(k.file.Overlay, id)
	if idx < 0 {
		return nil
	}
	next := *k.file
	next.Overlay = next.Overlay.Clone()
	next.Overlay.Networks[idx].Members = slices.Clone(members)
	if err := saveFile(k.path, &next); err != nil {
		return errors.New("could not save network members")
	}
	k.file = &next
	return nil
}

func (k *Control) saveOverlayMembership(id string, state overlay.MembershipConfig) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	idx := k.overlayIndex(k.file.Overlay, id)
	if idx < 0 {
		return errNetworkMissing
	}
	next := *k.file
	next.Overlay = next.Overlay.Clone()
	next.Overlay.Networks[idx].Membership = state
	if err := saveFile(k.path, &next); err != nil {
		return errNetworkSave
	}
	k.file = &next
	return nil
}

var (
	errNetworkMissing = errors.New("network not found")
	errNetworkInvalid = errors.New("invalid network configuration")
	errNetworkSave    = errors.New("could not save network configuration")
)

func (k *Control) applyOverlay(cfg overlay.Config) error {
	if err := k.overlay.manager.Apply(overlayOnline(cfg, k.overlay.offline)); err != nil {
		return err
	}
	return k.refreshOverlaySystemLocked(true)
}

func (k *Control) refreshOverlaySystemLocked(force bool) error {
	if k.c == nil || k.overlay.manager == nil {
		return nil
	}
	next := client.OverlaySystemState(k.overlay.manager)
	if !force && !k.overlay.systemFailed && slices.Equal(k.overlay.system, next) {
		return nil
	}
	if err := k.c.SetOverlay(k.overlay.manager); err != nil {
		return err
	}
	k.overlay.system = next
	k.overlay.systemFailed = false
	return nil
}

func (k *Control) reconcileOverlaySystem() {
	k.overlay.mu.Lock()
	defer k.overlay.mu.Unlock()
	k.reconcileOverlaySystemLocked()
}

func (k *Control) reconcileOverlaySystemLocked() {
	if err := k.refreshOverlaySystemLocked(false); err != nil {
		if !k.overlay.systemFailed {
			log.Printf("[overlay] system setup: %v", err)
		}
		k.overlay.systemFailed = true
	}
}

func writeNetworkErr(w http.ResponseWriter, err error) {
	var failure *mesh.ControlError
	if !errors.As(err, &failure) {
		writeErr(w, http.StatusInternalServerError, errors.New("network operation failed"))
		return
	}
	status := http.StatusInternalServerError
	switch failure.Kind {
	case mesh.ControlNotFound:
		status = http.StatusNotFound
	case mesh.ControlForbidden:
		status = http.StatusForbidden
	case mesh.ControlConflict:
		status = http.StatusConflict
	case mesh.ControlBadRequest:
		status = http.StatusBadRequest
	case mesh.ControlInvalid:
		status = http.StatusUnprocessableEntity
	case mesh.ControlUnavailable:
		status = http.StatusServiceUnavailable
	}
	writeErr(w, status, failure)
}

type createNetwork struct {
	Name      string `json:"name"`
	IPv4Range string `json:"ipv4_range"`
}

type joinNetwork struct {
	Invite string `json:"invite"`
}

type patchNetwork struct {
	Public    *bool   `json:"public"`
	Name      *string `json:"name"`
	IPv4Range *string `json:"ipv4_range"`
	MyIPv4    *string `json:"my_ipv4"`
	Enabled   *bool   `json:"enabled"`
	AllowExit *bool   `json:"allow_exit"`
	// AllowExitLAN: as an exit, members may also reach this host's own
	// networks (its LAN, its addresses)
	AllowExitLAN *bool `json:"allow_exit_lan"`
	AllowRelay   *bool `json:"allow_relay"`
	// DiscoveryOff: no mDNS, SSDP or subnet broadcasts to and from members
	DiscoveryOff *bool           `json:"discovery_off"`
	DERP         json.RawMessage `json:"derp"`
	Exit         json.RawMessage `json:"exit"`
}

func decodeOverlayJSON(dec *json.Decoder, target any) bool {
	dec.DisallowUnknownFields()
	return dec.Decode(target) == nil && dec.Decode(new(any)) == io.EOF
}

func readOverlayJSON[T any](w http.ResponseWriter, r *http.Request, dst *T) bool {
	var body *T
	if !decodeOverlayJSON(json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)), &body) || body == nil {
		writeErr(w, http.StatusBadRequest, errors.New("invalid network request"))
		return false
	}
	*dst = *body
	return true
}

func (k *Control) addNetwork(w http.ResponseWriter, operation func(*mesh.Controller) (string, error)) {
	k.overlay.mu.Lock()
	defer k.overlay.mu.Unlock()
	id, err := operation(k.overlay.controller)
	if err != nil {
		writeNetworkErr(w, err)
		return
	}
	writeNetworkCreated(w, "id", id)
}

func writeNetworkCreated(w http.ResponseWriter, key, value string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	writeJSON(w, map[string]string{key: value})
}

func (k *Control) overlayRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/networks", func(w http.ResponseWriter, r *http.Request) {
		k.overlay.mu.Lock()
		defer k.overlay.mu.Unlock()
		items, err := k.overlay.controller.List()
		if err != nil {
			writeNetworkErr(w, err)
			return
		}
		k.showSavedSwitches(items)
		k.explainNoRooms(items)
		// host_conflict: why this host keeps a network off (its range
		// overlaps an address or route the host already has).
		// allow_exit_lan: the saved switch (the view does not carry it)
		type view struct {
			overlay.NetworkView
			AllowExitLAN bool   `json:"allow_exit_lan"`
			HostConflict string `json:"host_conflict,omitempty"`
		}
		var conflicts map[string]string
		if k.c != nil {
			conflicts = k.c.OverlayHostConflicts()
		}
		k.mu.Lock()
		lan := map[string]bool{}
		for _, network := range k.file.Overlay.Networks {
			lan[network.NetworkID] = network.AllowExitLAN
		}
		k.mu.Unlock()
		out := make([]view, 0, len(items))
		for _, item := range items {
			out = append(out, view{item, lan[item.ID], conflicts[item.Name]})
		}
		writeJSON(w, out)
	})
	mux.HandleFunc("POST /v1/networks/create", func(w http.ResponseWriter, r *http.Request) {
		var req createNetwork
		if readOverlayJSON(w, r, &req) {
			k.addNetwork(w, func(controller *mesh.Controller) (string, error) {
				return controller.Create(req.Name, req.IPv4Range)
			})
		}
	})
	mux.HandleFunc("POST /v1/networks/join", func(w http.ResponseWriter, r *http.Request) {
		var req joinNetwork
		if readOverlayJSON(w, r, &req) {
			k.addNetwork(w, func(controller *mesh.Controller) (string, error) {
				return controller.Join(req.Invite)
			})
		}
	})
	mux.HandleFunc("POST /v1/networks/{id}/invites", k.networkInvite)
	mux.HandleFunc("GET /v1/networks/{id}/invites", k.networkInvites)
	mux.HandleFunc("DELETE /v1/networks/{id}/invites/{inviteId}", k.revokeNetworkInvite)
	mux.HandleFunc("GET /v1/networks/{id}/admissions", k.networkAdmissions)
	mux.HandleFunc("POST /v1/networks/{id}/admissions/{admissionId}", k.resolveNetworkAdmission)
	mux.HandleFunc("PATCH /v1/networks/{id}", k.patchNetwork)
	mux.HandleFunc("DELETE /v1/networks/{id}", func(w http.ResponseWriter, r *http.Request) {
		k.changeNetworkMembership(w, r.PathValue("id"), "leave", "", "")
	})
	remove := func(w http.ResponseWriter, r *http.Request) {
		k.changeNetworkMembership(w, r.PathValue("id"), "remove", r.PathValue("device"), "")
	}
	role := func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Role string `json:"role"`
		}
		if readOverlayJSON(w, r, &req) {
			k.changeNetworkMembership(w, r.PathValue("id"), "role", r.PathValue("device"), req.Role)
		}
	}
	mux.HandleFunc("DELETE /v1/networks/{id}/members/{device}", remove)
	mux.HandleFunc("POST /v1/networks/{id}/members/{device}/remove", remove)
	mux.HandleFunc("PATCH /v1/networks/{id}/members/{device}", role)
	mux.HandleFunc("POST /v1/networks/{id}/members/{device}/role", role)
	mux.HandleFunc("POST /v1/networks/{id}/transfer", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Device string `json:"device"`
		}
		if readOverlayJSON(w, r, &req) {
			k.changeNetworkMembership(w, r.PathValue("id"), "transfer", req.Device, "")
		}
	})
	mux.HandleFunc("GET /v1/networks/{id}/members/{device}/paths", func(w http.ResponseWriter, r *http.Request) {
		k.overlay.mu.Lock()
		defer k.overlay.mu.Unlock()
		view, err := k.overlay.controller.MemberPaths(r.PathValue("id"), mesh.DeviceID(r.PathValue("device")))
		if err != nil {
			writeNetworkErr(w, err)
			return
		}
		view.Paths = nonNil(view.Paths)
		writeJSON(w, view)
	})
	mux.HandleFunc("PUT /v1/networks/{id}/members/{device}/paths", func(w http.ResponseWriter, r *http.Request) {
		var req mesh.MemberPathConfig
		if readOverlayJSON(w, r, &req) {
			k.withOverlayController(w, func(controller *mesh.Controller) error {
				return controller.SetMemberPaths(r.PathValue("id"), mesh.DeviceID(r.PathValue("device")), req)
			})
		}
	})
	// how this device and a member send to each other (direct routes)
	mux.HandleFunc("GET /v1/networks/{id}/members/{device}/congestion", func(w http.ResponseWriter, r *http.Request) {
		k.overlay.mu.Lock()
		defer k.overlay.mu.Unlock()
		if k.overlay.manager == nil {
			writeNetworkErr(w, mesh.ErrUnreachable)
			return
		}
		view, err := k.overlay.manager.MemberCongestion(r.PathValue("id"), mesh.DeviceID(r.PathValue("device")))
		if err != nil {
			writeNetworkErr(w, err)
			return
		}
		view.Active = nonNil(view.Active)
		writeJSON(w, view)
	})
	mux.HandleFunc("PUT /v1/networks/{id}/members/{device}/congestion", func(w http.ResponseWriter, r *http.Request) {
		// Only the sending side is set here: the member sets (and signs)
		// how it sends to this device, shown as Receive.
		var req struct {
			Send mesh.CongestionSetting `json:"send"`
		}
		if readOverlayJSON(w, r, &req) {
			k.withOverlayController(w, func(controller *mesh.Controller) error {
				return controller.SetMemberCongestion(r.PathValue("id"), mesh.DeviceID(r.PathValue("device")), req.Send)
			})
		}
	})
	mux.HandleFunc("GET /v1/networks/{id}/members/{device}/paths/check", func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Query().Get("path")
		if path == "" {
			writeErr(w, http.StatusBadRequest, errors.New("path is required"))
			return
		}
		k.overlay.mu.Lock()
		defer k.overlay.mu.Unlock()
		reason, detail, err := k.overlay.controller.CheckMemberPath(r.PathValue("id"), mesh.DeviceID(r.PathValue("device")), path)
		if err != nil {
			writeNetworkErr(w, err)
			return
		}
		writeJSON(w, map[string]any{"path": path, "usable": reason == "", "reason": reason, "detail": detail})
	})
	mux.HandleFunc("GET /v1/direct", func(w http.ResponseWriter, r *http.Request) {
		k.overlay.mu.Lock()
		defer k.overlay.mu.Unlock()
		writeJSON(w, k.overlay.controller.Direct())
	})
	mux.HandleFunc("PUT /v1/direct", func(w http.ResponseWriter, r *http.Request) {
		var req mesh.DirectSettings
		if readOverlayJSON(w, r, &req) {
			k.withOverlayController(w, func(controller *mesh.Controller) error {
				return controller.SetDirect(req)
			})
		}
	})
	mux.HandleFunc("GET /v1/relay", func(w http.ResponseWriter, r *http.Request) {
		k.overlay.mu.Lock()
		defer k.overlay.mu.Unlock()
		usage := k.overlay.controller.RelayUsage()
		usage.Pairs = nonNil(usage.Pairs)
		writeJSON(w, struct {
			mesh.RelayUsage
			Mode string `json:"mode"`
		}{usage, k.overlay.controller.MemberRelay()})
	})
	mux.HandleFunc("PUT /v1/relay/mode", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Mode string `json:"mode"`
		}
		if readOverlayJSON(w, r, &req) {
			k.withOverlayController(w, func(controller *mesh.Controller) error {
				return controller.SetMemberRelay(req.Mode)
			})
		}
	})
	mux.HandleFunc("PUT /v1/relay/budget", func(w http.ResponseWriter, r *http.Request) {
		var req mesh.RelayBudget
		if readOverlayJSON(w, r, &req) {
			k.withOverlayController(w, func(controller *mesh.Controller) error {
				return controller.SetRelayBudget(req)
			})
		}
	})
	mux.HandleFunc("POST /v1/networks/{id}/members/{device}/forget", func(w http.ResponseWriter, r *http.Request) {
		k.withOverlayController(w, func(controller *mesh.Controller) error {
			return controller.Forget(r.PathValue("id"), r.PathValue("device"))
		})
	})
}

func (k *Control) networkInvite(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req struct {
		Expires          json.RawMessage `json:"expires"`
		RequiresApproval json.RawMessage `json:"requires_approval"`
	}
	if r.ContentLength != 0 && !readOverlayJSON(w, r, &req) {
		return
	}
	var expires string
	if req.Expires != nil {
		if json.Unmarshal(req.Expires, &expires) != nil ||
			(expires != "1h" && expires != "24h" && expires != "7d" && expires != "never") {
			writeErr(w, http.StatusUnprocessableEntity, errNetworkInvalid)
			return
		}
	}
	var requiresApproval *bool
	if req.RequiresApproval != nil && (json.Unmarshal(req.RequiresApproval, &requiresApproval) != nil || requiresApproval == nil) {
		writeErr(w, http.StatusBadRequest, errors.New("invalid network request"))
		return
	}
	k.overlay.mu.Lock()
	defer k.overlay.mu.Unlock()
	invite, err := k.overlay.controller.Invite(r.PathValue("id"), expires, requiresApproval != nil && *requiresApproval)
	if err != nil {
		writeNetworkErr(w, err)
		return
	}
	writeNetworkCreated(w, "invite", invite)
}

func (k *Control) networkAdmissions(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	k.overlay.mu.Lock()
	defer k.overlay.mu.Unlock()
	pending, err := k.overlay.controller.Admissions(r.PathValue("id"))
	if err != nil {
		writeNetworkErr(w, err)
		return
	}
	writeJSON(w, nonNil(pending))
}

func (k *Control) resolveNetworkAdmission(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Approve *bool `json:"approve"`
	}
	if !readOverlayJSON(w, r, &req) {
		return
	}
	if req.Approve == nil {
		writeErr(w, http.StatusBadRequest, errors.New("invalid network request"))
		return
	}
	k.withOverlayController(w, func(controller *mesh.Controller) error {
		return controller.ResolveAdmission(r.PathValue("id"), r.PathValue("admissionId"), *req.Approve)
	})
}

func (k *Control) withOverlayController(w http.ResponseWriter, operation func(*mesh.Controller) error) {
	k.overlay.mu.Lock()
	defer k.overlay.mu.Unlock()
	if err := operation(k.overlay.controller); err != nil {
		writeNetworkErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (k *Control) changeNetworkMembership(w http.ResponseWriter, id, kind, device, value string) {
	k.withOverlayController(w, func(controller *mesh.Controller) error {
		switch kind {
		case "leave":
			return controller.Leave(id)
		case "remove":
			return controller.Remove(id, device)
		case "role":
			return controller.Role(id, device, value)
		case "transfer":
			return controller.Transfer(id, device)
		default:
			return &mesh.ControlError{Kind: mesh.ControlBadRequest, Reason: "invalid network action"}
		}
	})
}

func (k *Control) patchNetwork(w http.ResponseWriter, r *http.Request) {
	var body json.RawMessage
	if !readOverlayJSON(w, r, &body) {
		return
	}
	var req patchNetwork
	if !decodeOverlayJSON(json.NewDecoder(bytes.NewReader(body)), &req) {
		writeErr(w, http.StatusBadRequest, errors.New("invalid network request"))
		return
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		writeErr(w, http.StatusBadRequest, errors.New("invalid network request"))
		return
	}
	for name := range fields {
		if strings.EqualFold(name, "my_ipv4") && len(fields) != 1 {
			writeErr(w, http.StatusBadRequest, errors.New("my_ipv4 requires a separate PATCH request"))
			return
		}
	}
	var derp []string
	if req.DERP != nil && (json.Unmarshal(req.DERP, &derp) != nil || derp == nil) {
		writeErr(w, http.StatusBadRequest, errors.New("invalid network DERP paths"))
		return
	}
	var exit *overlay.ExitConfig
	if req.Exit != nil && !decodeOverlayJSON(json.NewDecoder(bytes.NewReader(req.Exit)), &exit) {
		writeErr(w, http.StatusBadRequest, errors.New("invalid network exit"))
		return
	}
	// public rendezvous is switched for the whole device, not per network
	if req.Public != nil {
		writeErr(w, http.StatusBadRequest, errors.New("public rendezvous is a device setting"))
		return
	}
	patch := mesh.NetworkPatch{Name: req.Name, IPv4Range: req.IPv4Range, MyIPv4: req.MyIPv4, Enabled: req.Enabled, AllowExit: req.AllowExit, AllowExitLAN: req.AllowExitLAN, AllowRelay: req.AllowRelay, DiscoveryOff: req.DiscoveryOff}
	if req.DERP != nil {
		patch.DERP = &derp
	}
	if req.Exit != nil {
		patch.Exit = &exit
	}
	k.withOverlayController(w, func(controller *mesh.Controller) error { return controller.Patch(r.PathValue("id"), patch) })
}

// syncMemberProfile gives the member links the device's outbound BBR
// profile (Settings → Network) after the configuration changed.
func (k *Control) syncMemberProfile() {
	k.mu.Lock()
	want := k.file.Config.BBRProfile
	k.mu.Unlock()
	k.overlay.mu.Lock()
	defer k.overlay.mu.Unlock()
	if k.overlay.controller == nil || k.overlay.controller.BBRProfile() == want {
		return
	}
	if err := k.overlay.controller.SetBBRProfile(want); err != nil {
		log.Printf("[overlay] outbound BBR profile: %v", err)
	}
}

// explainNoRooms: rooms are served by hy2scale 1.5.0 and later only (the
// engine asks no older node); when every connected gateway is older, a
// network without a place to meet says why. While a public service is
// there the members meet over it: no node is missing then.
func (k *Control) explainNoRooms(items []overlay.NetworkView) {
	if k.c == nil {
		return
	}
	connected, old := 0, 0
	for _, g := range k.c.Engine().Gateways() {
		if g.Connected && !g.Native {
			connected++
			if g.NodeOnly {
				old++
			}
		}
	}
	if connected == 0 || old < connected {
		return
	}
	for i := range items {
		if items[i].Enabled && items[i].State == mesh.StateCannotRendezvous && items[i].Reason == "" {
			items[i].Reason = "gateway_too_old"
		}
	}
}

// showSavedSwitches shows the networks' own switches while the main switch
// keeps them offline: core then reports each of them off. An enabled network
// reads "offline", not disabled. One that was left or lost its place stays
// as core tells it.
func (k *Control) showSavedSwitches(items []overlay.NetworkView) {
	if !k.overlay.offline {
		return
	}
	k.mu.Lock()
	saved := k.file.Overlay.Networks
	k.mu.Unlock()
	for i := range items {
		index := slices.IndexFunc(saved, func(network overlay.NetworkConfig) bool { return network.NetworkID == items[i].ID })
		if index < 0 || !saved[index].Enabled || items[i].Departure != nil {
			continue
		}
		items[i].Enabled = true
		if items[i].State == "off" {
			items[i].State = "offline"
		}
	}
}

// setOverlayOnline brings the member networks online or offline with the
// main switch. The caller holds k.overlay.mu, not k.mu.
func (k *Control) setOverlayOnline(on bool) {
	if k.c == nil || k.overlay.offline == !on {
		return
	}
	k.overlay.offline = !on
	if k.overlay.manager == nil {
		return
	}
	k.mu.Lock()
	cfg := k.file.Overlay.Clone()
	cfg.BBRProfile = k.file.Config.BBRProfile
	k.mu.Unlock()
	if err := k.applyOverlay(cfg); err != nil {
		log.Printf("[overlay] main switch %v: %v", on, err)
	}
}
