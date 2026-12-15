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
	"sync"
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
// Each send direction of a pair is one signed, versioned record, and only
// its sender signs it: a member can say how it sends, never how the other
// sends (a peer able to set the other's direction could make it send Brutal
// at any rate). A device keeps its own record (applied) and the member's
// (shown only) in NetworkConfig.MemberCongestion. Members send their own
// record over the member link when a connection between them starts and
// after a change; a received record replaces the kept one only with a
// greater version and a time not ahead of the local clock.

const (
	CongestionBBR    = "bbr"
	CongestionBrutal = "brutal"
	// MaxBrutalMbps bounds a Brutal send rate.
	MaxBrutalMbps = 100_000

	protocolPairCongestion = 7
	pairRecordMax          = 4096
	// congestionSkew: how far ahead of the local clock a received record's
	// time may be.
	congestionSkew = 5 * time.Minute
	// ownRecordSkew: how far ahead of the local clock this device's own
	// records (congestion, member fields) may be dated
	ownRecordSkew = 24 * time.Hour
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

// CongestionRecord is one send direction of a member pair, signed by its
// sender From. Version counts From's edits of this direction.
type CongestionRecord struct {
	From    DeviceID          `yaml:"from" json:"from"`
	To      DeviceID          `yaml:"to" json:"to"`
	Setting CongestionSetting `yaml:"setting,omitempty" json:"setting"`
	Version uint64            `yaml:"version" json:"version"`
	Time    int64             `yaml:"time" json:"time"` // unix ms
	Sig     []byte            `yaml:"sig" json:"sig"`
}

func (record CongestionRecord) clone() CongestionRecord {
	record.Sig = slices.Clone(record.Sig)
	return record
}

func (record CongestionRecord) signedBytes(network string) []byte {
	record.Sig = nil
	body, _ := json.Marshal(record)
	return append([]byte(domain+"pair-congestion/2/"+network+"/"), body...)
}

func (record *CongestionRecord) sign(network string, key ed25519.PrivateKey) {
	record.Sig = ed25519.Sign(key, record.signedBytes(network))
}

// valid: a well-formed record signed by its sender.
func (record CongestionRecord) valid(network string) bool {
	if record.Version == 0 || record.From == record.To || record.Setting.validate() != nil {
		return false
	}
	public, ok := parseDevice(record.From)
	if _, okTo := parseDevice(record.To); !ok || !okTo {
		return false
	}
	return ed25519.Verify(public, record.signedBytes(network), record.Sig)
}

// PairCongestion is what this device keeps of its pair with a member: its
// own send record (applied) and the member's (the member → this device,
// applied by the member; kept to show).
type PairCongestion struct {
	Send    *CongestionRecord `yaml:"send,omitempty" json:"send"`
	Receive *CongestionRecord `yaml:"receive,omitempty" json:"receive"`
}

func (pair PairCongestion) clone() PairCongestion {
	if pair.Send != nil {
		send := pair.Send.clone()
		pair.Send = &send
	}
	if pair.Receive != nil {
		receive := pair.Receive.clone()
		pair.Receive = &receive
	}
	return pair
}

// sendSetting: how this device sends to the member on a direct route.
func (pair PairCongestion) sendSetting() CongestionSetting {
	if pair.Send == nil {
		return CongestionSetting{}
	}
	return pair.Send.Setting
}

// acceptRecordLocked keeps record if it is a valid record of this device's
// send direction to a member (own) or of a member's to this device, newer
// than the kept one (greater version) and not dated ahead of the local
// clock; reports whether it was kept.
func (current *network) acceptRecordLocked(record CongestionRecord, now time.Time) bool {
	var peer DeviceID
	own := record.From == current.device
	switch {
	case own:
		peer = record.To
	case record.To == current.device:
		peer = record.From
	default:
		return false
	}
	// a member's records may be at most congestionSkew ahead of the clock;
	// this device's own (signed here) a day: a router without a clock may
	// boot before the time it signed them at, while one dated further ahead
	// (a clock that jumped once) would date every later edit past what the
	// members take
	skew := congestionSkew
	if own {
		skew = ownRecordSkew
	}
	if record.Time > now.Add(skew).UnixMilli() || !record.valid(current.id.RoomID.String()) {
		return false
	}
	pair := current.pairs[peer]
	kept := pair.Receive
	if own {
		kept = pair.Send
	}
	if kept != nil && record.Version <= kept.Version {
		return false
	}
	record = record.clone()
	if own {
		pair.Send = &record
	} else {
		pair.Receive = &record
	}
	if current.pairs == nil {
		current.pairs = make(map[DeviceID]PairCongestion)
	}
	current.pairs[peer] = pair
	return true
}

// acceptPairLocked keeps the records of pair (as stored) that are valid and
// newer; reports whether one was kept.
func (current *network) acceptPairLocked(pair PairCongestion) bool {
	now := time.Now()
	accepted := false
	for _, record := range []*CongestionRecord{pair.Send, pair.Receive} {
		if record != nil && current.acceptRecordLocked(*record, now) {
			accepted = true
		}
	}
	return accepted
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
func (manager *Manager) sendPlan(kind string, setting CongestionSetting) (string, func(*quic.Conn, *congestion.LossCounter)) {
	profile := manager.bbrProfile()
	if kind == RouteDirect {
		switch setting.Mode {
		case CongestionBrutal:
			rate := uint64(setting.Mbps) * 125_000
			return congestion.DescribeBrutal(setting.Mbps), func(conn *quic.Conn, counter *congestion.LossCounter) { congestion.UseBrutal(conn, rate, counter) }
		case CongestionBBR:
			if setting.Profile != "" {
				profile = setting.Profile
			}
		}
	}
	return congestion.DescribeBBR(profile), func(conn *quic.Conn, counter *congestion.LossCounter) { congestion.UseBBR(conn, profile, counter) }
}

func routeKind(id string) string {
	kind, _, _ := strings.Cut(id, ":")
	return kind
}

// refreshCongestion installs on each of device's link connections the
// controller for its current route, where it changed.
func (link *memberLink) refreshCongestion(device DeviceID) {
	link.current.mu.Lock()
	setting := link.current.pairs[device].sendSetting()
	link.current.mu.Unlock()
	link.mu.Lock()
	conns := slices.Clone(link.conns[device])
	link.mu.Unlock()
	link.steer.mu.Lock()
	chosen := ""
	if dest := link.steer.dests[device]; dest != nil {
		chosen = dest.chosen
	}
	// the packets each connection sends from now on are counted under its
	// route (member_stall.go)
	for _, conn := range conns {
		route := conn.route
		if route == "" {
			route = chosen
		}
		conn.loss.Tag.Store(link.steer.routeIDLocked(route))
	}
	link.steer.mu.Unlock()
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
			use(conn.conn, &conn.loss) // counted: member_stall.go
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
	record := link.current.pairs[device].Send
	link.current.mu.Unlock()
	if record == nil {
		return nil
	}
	body, err := json.Marshal(record)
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
	var record CongestionRecord
	current := link.current
	// only the member's own direction to this device: a member cannot send
	// this device's record, nor another member's
	if json.Unmarshal(body, &record) != nil || record.From != device || record.To != current.device {
		stream.Write([]byte{0})
		return
	}
	current.mu.Lock()
	allowed := link.peerAllowedLocked(device)
	kept := current.pairs[device].Receive
	changed := kept == nil || kept.Setting != record.Setting
	accepted := allowed && current.acceptRecordLocked(record, time.Now())
	network := current.id.RoomID.String()
	current.mu.Unlock()
	if !allowed {
		stream.Write([]byte{0})
		return
	}
	stream.Write([]byte{1})
	// stored only when the setting changes (a newer version of the same one
	// is kept in memory; the member sends it again on its next connection)
	if accepted && changed {
		link.manager.persistPair(network, device, record)
	}
}

// A member's records are stored at most pairPersistBurst at once, then one
// per pairPersistEvery (the latest when more come): each is a write of the
// configuration.
const (
	pairPersistEvery = time.Minute
	pairPersistBurst = 3
)

type pairSaves struct {
	mu      sync.Mutex
	members map[string]*pairSave
}

type pairSave struct {
	tokens  float64
	at      time.Time
	pending *CongestionRecord // due when a token is back
}

func (save *pairSave) refill(now time.Time) {
	save.tokens = min(pairPersistBurst, save.tokens+now.Sub(save.at).Seconds()/pairPersistEvery.Seconds())
	save.at = now
}

// persistPair stores a member's record (as pair.Receive) received from it,
// within the member's write budget.
func (manager *Manager) persistPair(network string, device DeviceID, record CongestionRecord) {
	key := network + "/" + string(device)
	saves := &manager.pairSaves
	now := time.Now()
	saves.mu.Lock()
	if saves.members == nil {
		saves.members = make(map[string]*pairSave)
	}
	for other, idle := range saves.members {
		if idle.refill(now); idle.pending == nil && idle.tokens >= pairPersistBurst {
			delete(saves.members, other)
		}
	}
	save := saves.members[key]
	if save == nil {
		save = &pairSave{tokens: pairPersistBurst, at: now}
		saves.members[key] = save
	}
	received := record.clone()
	if save.pending != nil {
		save.pending = &received // the write already due takes this one
		saves.mu.Unlock()
		return
	}
	if save.tokens >= 1 {
		save.tokens--
		saves.mu.Unlock()
		manager.writePair(network, device, received)
		return
	}
	save.pending = &received
	wait := time.Duration((1 - save.tokens) * float64(pairPersistEvery))
	saves.mu.Unlock()
	time.AfterFunc(wait, func() {
		saves.mu.Lock()
		due := save.pending
		save.pending = nil
		save.refill(time.Now())
		save.tokens = max(0, save.tokens-1)
		saves.mu.Unlock()
		if due != nil {
			manager.writePair(network, device, *due)
		}
	})
}
func (manager *Manager) writePair(network string, device DeviceID, record CongestionRecord) {
	if persist := manager.pairPersist.Load(); persist != nil {
		received := record.clone()
		go (*persist)(network, device, PairCongestion{Receive: &received})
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
	// Send: this device → the member (set here, applied here while the
	// route is direct); Receive: the member → this device (set and applied
	// by the member).
	Send    CongestionSetting `json:"send"`
	Receive CongestionSetting `json:"receive"`
	// Version, UpdatedAt: this device's send record; ReceiveVersion,
	// ReceiveUpdatedAt: the member's (zero when never set).
	Version          uint64     `json:"version"`
	UpdatedAt        *time.Time `json:"updated_at"`
	ReceiveVersion   uint64     `json:"receive_version"`
	ReceiveUpdatedAt *time.Time `json:"receive_updated_at"`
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
	pair := current.pairs[device].clone()
	link := current.link
	current.mu.Unlock()
	view := MemberCongestionView{Network: network, Device: device, Active: []MemberSendView{}, Profile: manager.bbrProfile()}
	if record := pair.Send; record != nil {
		at := time.UnixMilli(record.Time)
		view.Send, view.Version, view.UpdatedAt = record.Setting, record.Version, &at
	}
	if record := pair.Receive; record != nil {
		at := time.UnixMilli(record.Time)
		view.Receive, view.ReceiveVersion, view.ReceiveUpdatedAt = record.Setting, record.Version, &at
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

// SetMemberCongestion signs a new record of how this device sends to member
// device in network on a direct route, saves and applies it, and sends it
// to the member. The member → this device direction is the member's own.
func (controller *Controller) SetMemberCongestion(id string, device DeviceID, send CongestionSetting) error {
	if err := controller.ready(); err != nil {
		return err
	}
	if err := send.validate(); err != nil {
		return controlError(ControlBadRequest, "send: "+err.Error())
	}
	current := controller.manager.networkByID(id)
	if current == nil {
		return controlError(ControlNotFound, "network not found")
	}
	current.mu.Lock()
	self, key, network := current.device, current.key, current.id.RoomID.String()
	if device == self || !current.memberLocked(device) {
		current.mu.Unlock()
		return controlError(ControlNotFound, "member not found")
	}
	current.mu.Unlock()
	var record CongestionRecord
	controller.mu.Lock()
	err := controller.edit(func(target *Config) error {
		index := networkIndex(*target, id)
		if index < 0 || target.Networks[index].Membership.Left {
			return controlError(ControlNotFound, "network not found")
		}
		stored := &target.Networks[index]
		pair := stored.MemberCongestion[string(device)].clone()
		record = CongestionRecord{From: self, To: device, Setting: send, Version: 1, Time: time.Now().UnixMilli()}
		current.mu.Lock()
		kept := current.pairs[device].Send
		current.mu.Unlock()
		for _, old := range []*CongestionRecord{pair.Send, kept} {
			if old == nil {
				continue
			}
			if old.Version == ^uint64(0) {
				return controlError(ControlConflict, "congestion record version exhausted")
			}
			record.Version = max(record.Version, old.Version+1)
			record.Time = max(record.Time, old.Time+1)
		}
		record.sign(network, key)
		pair.Send = &record
		if stored.MemberCongestion == nil {
			stored.MemberCongestion = map[string]PairCongestion{}
		}
		stored.MemberCongestion[string(device)] = pair
		return nil
	})
	controller.mu.Unlock()
	if err != nil {
		return err
	}
	current.mu.Lock()
	current.acceptRecordLocked(record, time.Now()) // (Apply already did, unless the embedder's apply differs)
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
	persist := func(id string, device DeviceID, received PairCongestion) {
		if received.Receive == nil {
			return
		}
		record := *received.Receive
		controller.mu.Lock()
		defer controller.mu.Unlock()
		controller.commit(false, func(target *Config) error {
			index := networkIndex(*target, id)
			if index < 0 {
				return errUnchanged
			}
			network := &target.Networks[index]
			pair := network.MemberCongestion[string(device)].clone()
			if pair.Receive != nil && record.Version <= pair.Receive.Version {
				return errUnchanged
			}
			pair.Receive = &record
			if network.MemberCongestion == nil {
				network.MemberCongestion = map[string]PairCongestion{}
			}
			network.MemberCongestion[string(device)] = pair
			return nil
		})
	}
	controller.manager.pairPersist.Store(&persist)
}
