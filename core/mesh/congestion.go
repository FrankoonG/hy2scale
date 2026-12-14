package mesh

import (
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/FrankoonG/hy2scale/core/congestion"
	quic "github.com/apernet/quic-go"
)

// Congestion control of member links. Every member QUIC connection sends
// with BBR at this device's outbound profile (Config.BBRProfile), except the
// member link to a member while its route is direct: there the pair's
// setting for this device's send direction applies (BBR at a profile, or
// Brutal at a rate). A member relay forwards the link's packets as they are,
// so on a relayed route only the link's own controller - BBR - is involved.
//
// The pair setting is one signed, versioned record both members keep
// (NetworkConfig.MemberCongestion). Either may change it; the record with
// the greater (Version, Time, By) wins. Members exchange their record over
// the member link when a connection between them starts and after a change.

const (
	CongestionBBR    = "bbr"
	CongestionBrutal = "brutal"
	// MaxBrutalMbps bounds a Brutal send rate.
	MaxBrutalMbps = 100_000

	protocolPairCongestion = 7
	pairRecordMax          = 4096
)

// CongestionSetting is how one direction of a member pair sends on a direct
// route: Mode "" is the default (BBR at the sender's outbound profile).
type CongestionSetting struct {
	Mode string `yaml:"mode,omitempty" json:"mode"`
	// Profile (bbr): "" = the sender's outbound profile, or standard,
	// conservative, aggressive.
	Profile string `yaml:"profile,omitempty" json:"profile"`
	// Mbps (brutal): the send rate.
	Mbps uint32 `yaml:"mbps,omitempty" json:"mbps"`
}

func (setting CongestionSetting) validate() error {
	switch setting.Mode {
	case "":
		if setting.Profile != "" || setting.Mbps != 0 {
			return errors.New("default mode takes no profile or rate")
		}
	case CongestionBBR:
		if setting.Mbps != 0 || !congestion.ValidProfile(setting.Profile) {
			return errors.New("bbr takes a profile: standard, conservative or aggressive")
		}
	case CongestionBrutal:
		if setting.Profile != "" || setting.Mbps == 0 || setting.Mbps > MaxBrutalMbps {
			return fmt.Errorf("brutal takes a rate from 1 to %d Mbps", MaxBrutalMbps)
		}
	default:
		return errors.New("mode must be bbr or brutal")
	}
	return nil
}

// PairCongestion is the congestion setting of one member pair, both send
// directions, as its last editor signed it.
type PairCongestion struct {
	Low       DeviceID          `yaml:"low" json:"low"`
	High      DeviceID          `yaml:"high" json:"high"`
	LowToHigh CongestionSetting `yaml:"low_to_high,omitempty" json:"low_to_high"`
	HighToLow CongestionSetting `yaml:"high_to_low,omitempty" json:"high_to_low"`
	Version   uint64            `yaml:"version" json:"version"`
	Time      int64             `yaml:"time" json:"time"` // unix ms
	By        DeviceID          `yaml:"by" json:"by"`
	Sig       []byte            `yaml:"sig" json:"sig"`
}

func (pair PairCongestion) clone() PairCongestion {
	pair.Sig = slices.Clone(pair.Sig)
	return pair
}

func (pair PairCongestion) signedBytes(network string) []byte {
	pair.Sig = nil
	body, _ := json.Marshal(pair)
	return append([]byte(domain+"pair-congestion/"+network+"/"), body...)
}

func (pair *PairCongestion) sign(network string, key ed25519.PrivateKey) {
	pair.Sig = ed25519.Sign(key, pair.signedBytes(network))
}

// valid: a well-formed record of a pair, signed by one of its two members.
func (pair PairCongestion) valid(network string) bool {
	if pair.Version == 0 || pair.Low >= pair.High || (pair.By != pair.Low && pair.By != pair.High) ||
		pair.LowToHigh.validate() != nil || pair.HighToLow.validate() != nil {
		return false
	}
	public, ok := parseDevice(pair.By)
	if _, okLow := parseDevice(pair.Low); !ok || !okLow {
		return false
	}
	if _, okHigh := parseDevice(pair.High); !okHigh {
		return false
	}
	return ed25519.Verify(public, pair.signedBytes(network), pair.Sig)
}

// newer: pair wins over other (greater version, then time, then editor).
func (pair PairCongestion) newer(other PairCongestion) bool {
	switch {
	case pair.Version != other.Version:
		return pair.Version > other.Version
	case pair.Time != other.Time:
		return pair.Time > other.Time
	default:
		return pair.By > other.By
	}
}

// sendOf: the setting of device's send direction.
func (pair PairCongestion) sendOf(device DeviceID) CongestionSetting {
	if device == pair.Low {
		return pair.LowToHigh
	}
	return pair.HighToLow
}

// peerOf: the other member of the pair, "" if device is not one of it.
func (pair PairCongestion) peerOf(device DeviceID) DeviceID {
	switch device {
	case pair.Low:
		return pair.High
	case pair.High:
		return pair.Low
	}
	return ""
}

// acceptPairLocked keeps pair for its peer if valid and newer; reports
// whether it was kept.
func (current *network) acceptPairLocked(pair PairCongestion) bool {
	peer := pair.peerOf(current.device)
	if peer == "" || !pair.valid(current.id.RoomID.String()) {
		return false
	}
	if old, ok := current.pairs[peer]; ok && !pair.newer(old) {
		return false
	}
	if current.pairs == nil {
		current.pairs = make(map[DeviceID]PairCongestion)
	}
	current.pairs[peer] = pair.clone()
	return true
}

// Device profile.

func (manager *Manager) bbrProfile() string {
	if profile := manager.profile.Load(); profile != nil {
		return *profile
	}
	return ""
}

// sendPlan is how this device sends on a member connection whose route has
// kind: the description and the controller to install.
func (manager *Manager) sendPlan(kind string, setting CongestionSetting) (string, func(*quic.Conn)) {
	profile := manager.bbrProfile()
	if kind == RouteDirect {
		switch setting.Mode {
		case CongestionBrutal:
			rate := uint64(setting.Mbps) * 125_000
			return congestion.DescribeBrutal(setting.Mbps), func(conn *quic.Conn) { congestion.UseBrutal(conn, rate) }
		case CongestionBBR:
			if setting.Profile != "" {
				profile = setting.Profile
			}
		}
	}
	return congestion.DescribeBBR(profile), func(conn *quic.Conn) { congestion.UseBBR(conn, profile) }
}

func routeKind(id string) string {
	kind, _, _ := strings.Cut(id, ":")
	return kind
}

// refreshCongestion installs on each of device's link connections the
// controller for its current route, where it changed.
func (link *memberLink) refreshCongestion(device DeviceID) {
	link.current.mu.Lock()
	setting := link.current.pairs[device].sendOf(link.current.device)
	link.current.mu.Unlock()
	link.steer.mu.Lock()
	chosen := ""
	if dest := link.steer.dests[device]; dest != nil {
		chosen = dest.chosen
	}
	link.steer.mu.Unlock()
	link.mu.Lock()
	conns := slices.Clone(link.conns[device])
	link.mu.Unlock()
	for _, conn := range conns {
		if conn.conn.Context().Err() != nil {
			continue
		}
		route := conn.route
		if route == "" {
			route = chosen
		}
		desc, use := link.manager.sendPlan(routeKind(route), setting)
		if old := conn.cc.Load(); old == nil || *old != desc {
			use(conn.conn)
			conn.cc.Store(&desc)
		}
	}
}

// refreshAllCongestion refreshes every member's connections.
func (link *memberLink) refreshAllCongestion() {
	link.mu.Lock()
	devices := make([]DeviceID, 0, len(link.conns))
	for device := range link.conns {
		devices = append(devices, device)
	}
	link.mu.Unlock()
	for _, device := range devices {
		link.refreshCongestion(device)
	}
}

func (manager *Manager) refreshCongestionAll() {
	manager.mu.Lock()
	networks := make([]*network, 0, len(manager.networks))
	for _, current := range manager.networks {
		networks = append(networks, current)
	}
	manager.mu.Unlock()
	for _, current := range networks {
		current.mu.Lock()
		link := current.link
		current.mu.Unlock()
		if link != nil {
			link.refreshAllCongestion()
		}
	}
}

// Sync.

// sendPairOn sends this device's record for device over connection.
func (link *memberLink) sendPairOn(ctx context.Context, connection *quic.Conn, device DeviceID) error {
	link.current.mu.Lock()
	pair, ok := link.current.pairs[device]
	link.current.mu.Unlock()
	if !ok {
		return nil
	}
	body, err := json.Marshal(pair)
	if err != nil || len(body) > pairRecordMax {
		return errors.New("pair record too large")
	}
	ctx, cancel := context.WithTimeout(ctx, flowSetupTimeout)
	defer cancel()
	stream, err := connection.OpenStreamSync(ctx)
	if err != nil {
		return err
	}
	defer stream.CancelRead(0)
	deadline, _ := ctx.Deadline()
	stream.SetDeadline(deadline)
	message := make([]byte, 37, 37+2+len(body))
	message[0] = protocolPairCongestion
	message = binary.BigEndian.AppendUint16(message, uint16(len(body)))
	message = append(message, body...)
	if _, err := stream.Write(message); err != nil {
		stream.CancelWrite(0)
		return err
	}
	stream.Close()
	var reply [1]byte
	if _, err := io.ReadFull(stream, reply[:]); err != nil || reply[0] != 1 {
		return ErrUnreachable
	}
	return nil
}

// pushPair connects to device and sends this device's record.
func (link *memberLink) pushPair(device DeviceID) {
	ctx, cancel := context.WithTimeout(link.ctx, 2*flowSetupTimeout)
	defer cancel()
	conn, err := link.connect(ctx, device)
	if err != nil {
		return
	}
	link.sendPairOn(ctx, conn.conn, device)
}

// servePair receives a member's record on stream (its request read).
func (link *memberLink) servePair(stream *quic.Stream, device DeviceID) {
	var size [2]byte
	if _, err := io.ReadFull(stream, size[:]); err != nil {
		return
	}
	n := int(binary.BigEndian.Uint16(size[:]))
	if n > pairRecordMax {
		stream.Write([]byte{0})
		return
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(stream, body); err != nil {
		return
	}
	var pair PairCongestion
	current := link.current
	if json.Unmarshal(body, &pair) != nil || pair.peerOf(current.device) != device {
		stream.Write([]byte{0})
		return
	}
	current.mu.Lock()
	allowed := link.peerAllowedLocked(device)
	accepted := allowed && current.acceptPairLocked(pair)
	ours, have := current.pairs[device]
	network := current.id.RoomID.String()
	current.mu.Unlock()
	if !allowed {
		stream.Write([]byte{0})
		return
	}
	stream.Write([]byte{1})
	switch {
	case accepted:
		link.manager.persistPair(network, device, pair)
		link.refreshCongestion(device)
	case have && ours.newer(pair):
		go link.pushPair(device) // the member has an older one: ours to it
	}
}

func (manager *Manager) persistPair(network string, device DeviceID, pair PairCongestion) {
	if persist := manager.pairPersist.Load(); persist != nil {
		go (*persist)(network, device, pair.clone())
	}
}

// API.

// MemberSendView is how this device sends to the member on one connection.
type MemberSendView struct {
	// Route: the route id the connection takes ("direct", "room:<node>",
	// "member:<device>", "custom:<path>"; "" = none chosen yet).
	Route string `json:"route"`
	// Mode: "bbr", "bbr (conservative)", "brutal 20 Mbps".
	Mode string `json:"mode"`
	// Relay (member and custom routes): how this device sends its first hop
	// now, "forward" or "terminate"; Hop: how it sends on that hop when
	// terminated (the hop's own connection).
	Relay string `json:"relay,omitempty"`
	Hop   string `json:"hop,omitempty"`
}

// MemberCongestionView is the congestion setting of this device and a member.
type MemberCongestionView struct {
	Network string   `json:"network"`
	Device  DeviceID `json:"device"`
	// Send: this device → the member (applied here while the route is
	// direct); Receive: the member → this device (applied by the member).
	Send    CongestionSetting `json:"send"`
	Receive CongestionSetting `json:"receive"`
	// Version, UpdatedAt, UpdatedBy: the record (zero when never set).
	Version   uint64     `json:"version"`
	UpdatedAt *time.Time `json:"updated_at"`
	UpdatedBy DeviceID   `json:"updated_by"`
	// Active: this device's sending, per live connection to the member.
	Active []MemberSendView `json:"active"`
	// Profile: this device's outbound BBR profile ("" = standard).
	Profile string `json:"profile"`
}

// MemberCongestion is the congestion setting of this device and member device
// in network, with how this device sends to it now.
func (manager *Manager) MemberCongestion(network string, device DeviceID) (MemberCongestionView, error) {
	current := manager.networkByID(network)
	if current == nil {
		return MemberCongestionView{}, ErrMembershipNotFound
	}
	current.mu.Lock()
	if device == current.device || !current.memberLocked(device) {
		current.mu.Unlock()
		return MemberCongestionView{}, ErrMembershipNotFound
	}
	pair := current.pairs[device]
	link := current.link
	self := current.device
	current.mu.Unlock()
	view := MemberCongestionView{Network: network, Device: device, Send: pair.sendOf(self), Receive: pair.sendOf(device),
		Version: pair.Version, UpdatedBy: pair.By, Active: []MemberSendView{}, Profile: manager.bbrProfile()}
	if pair.Version == 0 {
		view.Send, view.Receive = CongestionSetting{}, CongestionSetting{}
	} else {
		at := time.UnixMilli(pair.Time)
		view.UpdatedAt = &at
	}
	if link != nil {
		link.steer.mu.Lock()
		chosen := ""
		if dest := link.steer.dests[device]; dest != nil {
			chosen = dest.chosen
		}
		link.steer.mu.Unlock()
		link.mu.Lock()
		for _, conn := range link.conns[device] {
			mode := conn.cc.Load()
			if conn.conn.Context().Err() != nil || mode == nil {
				continue
			}
			route := conn.route
			if route == "" {
				route = chosen
			}
			view.Active = append(view.Active, MemberSendView{Route: route, Mode: *mode})
		}
		link.mu.Unlock()
		for index := range view.Active {
			view.Active[index].Relay, view.Active[index].Hop = link.relayInfo(device, view.Active[index].Route)
		}
	}
	return view, nil
}

// SetMemberCongestion signs a new record of this device's pair with member
// device in network (send: this device → the member; receive: the member →
// this device), saves and applies it, and sends it to the member.
func (controller *Controller) SetMemberCongestion(id string, device DeviceID, send, receive CongestionSetting) error {
	if err := controller.ready(); err != nil {
		return err
	}
	if err := send.validate(); err != nil {
		return controlError(ControlBadRequest, "send: "+err.Error())
	}
	if err := receive.validate(); err != nil {
		return controlError(ControlBadRequest, "receive: "+err.Error())
	}
	current := controller.manager.networkByID(id)
	if current == nil {
		return controlError(ControlNotFound, "network not found")
	}
	current.mu.Lock()
	self := current.device
	if device == self || !current.memberLocked(device) {
		current.mu.Unlock()
		return controlError(ControlNotFound, "member not found")
	}
	old := current.pairs[device]
	pair := PairCongestion{Low: min(self, device), High: max(self, device), Version: old.Version + 1, Time: time.Now().UnixMilli(), By: self}
	if pair.Time <= old.Time {
		pair.Time = old.Time + 1
	}
	if self == pair.Low {
		pair.LowToHigh, pair.HighToLow = send, receive
	} else {
		pair.LowToHigh, pair.HighToLow = receive, send
	}
	pair.sign(current.id.RoomID.String(), current.key)
	current.mu.Unlock()
	controller.mu.Lock()
	err := controller.edit(func(target *Config) error {
		index := networkIndex(*target, id)
		if index < 0 || target.Networks[index].Membership.Left {
			return controlError(ControlNotFound, "network not found")
		}
		network := &target.Networks[index]
		if network.MemberCongestion == nil {
			network.MemberCongestion = map[string]PairCongestion{}
		}
		network.MemberCongestion[string(device)] = pair
		return nil
	})
	controller.mu.Unlock()
	if err != nil {
		return err
	}
	current.mu.Lock()
	current.acceptPairLocked(pair) // (Apply already did, unless the embedder's apply differs)
	link := current.link
	current.mu.Unlock()
	if link != nil {
		link.refreshCongestion(device)
		go link.pushPair(device)
	}
	return nil
}

// BBRProfile is this device's outbound BBR profile ("" = standard).
func (controller *Controller) BBRProfile() string {
	if controller == nil || controller.manager == nil {
		return ""
	}
	return controller.manager.bbrProfile()
}

// SetBBRProfile saves and applies this device's outbound BBR profile.
func (controller *Controller) SetBBRProfile(profile string) error {
	if err := controller.ready(); err != nil {
		return err
	}
	if !congestion.ValidProfile(profile) {
		return controlError(ControlBadRequest, "unknown BBR profile")
	}
	controller.mu.Lock()
	defer controller.mu.Unlock()
	return controller.edit(func(target *Config) error {
		target.BBRProfile = profile
		return nil
	})
}

// persistPairs installs the controller as the store of records received
// from members.
func (controller *Controller) persistPairs() {
	if controller.manager == nil {
		return
	}
	errUnchanged := errors.New("unchanged")
	persist := func(id string, device DeviceID, pair PairCongestion) {
		controller.mu.Lock()
		defer controller.mu.Unlock()
		controller.commit(false, func(target *Config) error {
			index := networkIndex(*target, id)
			if index < 0 {
				return errUnchanged
			}
			network := &target.Networks[index]
			if old, ok := network.MemberCongestion[string(device)]; ok && !pair.newer(old) {
				return errUnchanged
			}
			if network.MemberCongestion == nil {
				network.MemberCongestion = map[string]PairCongestion{}
			}
			network.MemberCongestion[string(device)] = pair
			return nil
		})
	}
	controller.manager.pairPersist.Store(&persist)
}
