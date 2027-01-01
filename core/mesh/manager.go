package mesh

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/FrankoonG/hy2scale/core/exitdns"
)

type NetworkView struct {
	ID           string            `json:"id"`
	Name         string            `json:"name"`
	Enabled      bool              `json:"enabled"`
	Quarantined  bool              `json:"-"`
	AllowExit    bool              `json:"allow_exit"`
	AllowRelay   bool              `json:"allow_relay"`
	DiscoveryOff bool              `json:"discovery_off"` // NetworkConfig.DiscoveryOff
	Exit         *ExitConfig       `json:"exit"`
	State        string            `json:"state"`
	Reason       string            `json:"reason,omitempty"`
	DERP         []string          `json:"derp"`
	Device       DeviceID          `json:"device"`
	IPv4         netip.Addr        `json:"ipv4"`
	IPv6         netip.Addr        `json:"ipv6"`
	IPv4Prefix   netip.Prefix      `json:"ipv4_prefix"`
	IPv6Prefix   netip.Prefix      `json:"ipv6_prefix"`
	Members      []MemberView      `json:"members"`
	Creator      DeviceID          `json:"creator"`
	Role         MembershipRole    `json:"role,omitempty"`
	MyRights     []string          `json:"my_rights"`
	Events       []MembershipEvent `json:"events"`
	Departure    *MembershipEvent  `json:"departure,omitempty"`
}

type MemberView struct {
	Device     DeviceID       `json:"device"`
	Name       string         `json:"name"`
	IPv4       netip.Addr     `json:"ipv4"`
	IPv6       netip.Addr     `json:"ipv6"`
	AllowExit  bool           `json:"allow_exit"`
	AllowRelay bool           `json:"allow_relay"`
	Online     bool           `json:"online"`
	Path       string         `json:"path"`
	LatencyMS  *int64         `json:"latency_ms"`
	LastSeen   *time.Time     `json:"last_seen"`
	Role       MembershipRole `json:"role"`
	// PathMode: the mode of this device's paths to the member; RelayOnly:
	// online, but only through member relays (Path "member_relay").
	PathMode  MemberPathMode `json:"path_mode,omitempty"`
	RelayOnly bool           `json:"relay_only"`
	// NoRelay: offline here although met on a public service: no direct path
	// came up and no node or member relays between the two.
	NoRelay bool `json:"no_relay,omitempty"`
	// PublicIPv4 / PublicIPv6: the member's public addresses as it last
	// announced them (zero = unknown); this device's own from SetPublicAddrs.
	PublicIPv4 netip.Addr `json:"public_ipv4"`
	PublicIPv6 netip.Addr `json:"public_ipv6"`
	// ExitDNS: the member announced CapExitDNS — as an exit it answers DNS
	// on port 53 of its member addresses with its own resolvers.
	ExitDNS bool `json:"exit_dns,omitempty"`
}

type Manager struct {
	addressGeneration atomic.Uint64 // counts the changes of the device's addresses (NetworkChanged)
	addressMu         sync.Mutex
	addressNext       time.Time // see NetworkChanged
	addressPending    bool      // another is counted later
	guessMu           sync.Mutex
	guessed           map[DeviceID]time.Time // takeGuess
	publicLanes       atomic.Pointer[publicTransport]
	budget            atomic.Pointer[RelayBudget]
	direct            atomic.Pointer[DirectSettings]
	profile           atomic.Pointer[string] // this device's outbound BBR profile (Config.BBRProfile)
	relayMode         atomic.Pointer[string] // Config.MemberRelay
	pairPersist       atomic.Pointer[func(string, DeviceID, PairCongestion)]
	deletedDrop       atomic.Pointer[func(string)]             // drops a deleted network from the configuration (leave.go)
	pairSaves         pairSaves                                // when members' records were stored (congestion.go)
	publicSelf        atomic.Pointer[[2]netip.Addr]            // this device's public IPv4, IPv6 (SetPublicAddrs)
	exitHost          atomic.Pointer[func() (ExitHost, error)] // SetExitHost
	ownPublic         ownPublic                                // every public address learned (public_addrs.go)
	birthday          birthdayGate
	rangeTxnMu        sync.Mutex
	rangeMu           sync.Mutex
	rangeClaims       map[RoomID]rangeClaim
	inboundMu         sync.RWMutex
	inbound           InboundDial
	exitDNS           atomic.Pointer[exitdns.Forwarder] // answers DNS to this exit (exit_dns.go)
	listenUDP         func() (net.PacketConn, error)
	mu                sync.Mutex
	room              Room
	save              func(string, []Record) error
	networks          map[RoomID]*network
	membershipSaverMu sync.RWMutex
	membershipSaver   func(string, MembershipConfig) error
	membershipWrites  sync.WaitGroup
	runtimeWorkers    sync.WaitGroup
	closeDone         chan struct{}
	closed            bool
	discoveryReceiver DiscoveryReceiver
	discoveryFilter   DiscoveryFilter
}

type network struct {
	manager                             *Manager
	link                                *memberLink
	discovery                           *discoveryState
	laneHints                           map[string]laneHint // relays members announced
	lanesInUse                          []string            // public relays this device uses for the network
	laneTurn                            laneTurn            // the relay it takes besides while a member is missed
	helpRoutes                          map[memberHelpRoute]*memberHelpStream
	helpRetry                           map[memberHelpRoute]helpRetry // member help that failed, by helper and peer (member_help.go)
	leaveTaken                          bool                          // a member has this device's leave (leave.go)
	leaveHeld                           map[DeviceID]heldLeave        // offered leaves left to other members (leave.go)
	dropTried                           time.Time                     // deletedLocked last was true (leave.go)
	lobbyLive                           map[DeviceID]time.Time        // last request in a session with the member in the current epoch lobby (public_runtime.go)
	lobbyLiveFrom                       time.Time                     // when this device first looked (public_runtime.go)
	packetLink                          *PacketLink
	rangeConflict                       string
	joinOfferedSettings                 *MembershipSettings
	mu                                  sync.Mutex
	id                                  Identity
	key                                 ed25519.PrivateKey
	device                              DeviceID
	cfg                                 NetworkConfig
	cancel                              context.CancelFunc
	ctx                                 context.Context
	exitCtx                             context.Context
	stopExit                            context.CancelFunc
	relayCtx                            context.Context
	stopRelay                           context.CancelFunc
	rooms                               map[string]*relay
	roomState                           string
	roomReason                          string
	nodeRooms                           bool                   // a node that may host rooms is reachable (network_state.go)
	publicLost                          time.Time              // since when no public service is up
	unreached                           map[DeviceID]time.Time // members met but reached over no path, since when
	clock                               Stamp
	records                             map[DeviceID]Record
	announced                           map[DeviceID]roomAnnouncement
	public                              map[DeviceID]publicAddrs    // members' announced public addresses
	pairs                               map[DeviceID]PairCongestion // congestion records with members (congestion.go)
	caps                                map[DeviceID]memberCaps     // capabilities members announced
	revision                            uint64
	saved                               uint64
	membership                          *Membership
	membershipState                     MembershipConfig
	membershipLobbyEpoch                MembershipEpoch
	membershipLobbyScope                RendezvousScope
	lobby                               lobbyRuntime
	toldRemoved                         *MembershipEntry            // a signed removal of this device it could not merge (lobby_runtime.go)
	toldRemovedPeers                    map[DeviceID]MembershipHash // the same, of other members
	directoryPeers                      map[DeviceID]directoryAdvertisement
	directoryMemberCtx                  context.Context
	stopDirectoryMember                 context.CancelFunc
	membershipIO                        sync.Mutex
	membershipRevision, membershipSaved uint64
	membershipEvents                    []MembershipEvent
	membershipSaving                    bool
	membershipSaveFailed                bool
	membershipStoppingEpoch             bool
	membershipDurableEpoch              MembershipHash
	wantedEnabled                       bool
	offline                             bool // Config.Offline
	deviceName                          string
	roles                               map[DeviceID]MembershipRole
	creator                             DeviceID
	dataRoom                            Identity
	dataEpochCtx                        context.Context
	stopDataEpoch                       context.CancelFunc
}

type presence struct {
	tag  Tag
	time int64
	seen time.Time
}

const onlineTTL = 6 * time.Second

func NewManager(room Room, saveMembers func(string, []Record) error) *Manager {
	return &Manager{room: room, save: saveMembers, networks: make(map[RoomID]*network), closeDone: make(chan struct{})}
}

func (manager *Manager) SetDirectPacketListener(listen func() (net.PacketConn, error)) {
	manager.inboundMu.Lock()
	defer manager.inboundMu.Unlock()
	manager.listenUDP = listen
}

func (manager *Manager) directPacketListener() func() (net.PacketConn, error) {
	manager.inboundMu.RLock()
	defer manager.inboundMu.RUnlock()
	return manager.listenUDP
}

func (manager *Manager) Apply(cfg Config) error {
	manager.rangeTxnMu.Lock()
	defer manager.rangeTxnMu.Unlock()
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if manager.closed {
		return errors.New("overlay manager is closed")
	}
	cfg = cfg.Clone()
	derived, err := validateConfig(cfg)
	if err != nil {
		return err
	}
	budget := cfg.RelayBudget
	manager.budget.Store(&budget)
	direct := cfg.Direct
	manager.direct.Store(&direct)
	profile := cfg.BBRProfile
	manager.profile.Store(&profile)
	relayMode := cfg.MemberRelay
	manager.relayMode.Store(&relayMode)
	defer func() { go manager.refreshCongestionAll() }()
	var key ed25519.PrivateKey
	var device DeviceID
	if len(cfg.Networks) != 0 {
		key, _ = deviceKey(cfg.DeviceSeed)
		device = hex.EncodeToString(key.Public().(ed25519.PublicKey))
	}
	if err := manager.prepareRangeApply(cfg, derived, device); err != nil {
		return err
	}
	sortRangeConfigs(cfg.Networks, derived)
	name := cfg.DeviceName
	if name == "" && device != "" {
		host, _ := os.Hostname()
		name, _, _ = strings.Cut(strings.ToLower(host), ".")
		if !ValidateName(name) {
			name = "device-" + device[:8]
		}
	}
	now := time.Now()
	next := make(map[RoomID]*network, len(cfg.Networks))
	for _, config := range cfg.Networks {
		restored := derived[config.NetworkID]
		id := restored.id
		current := manager.networks[id.RoomID]
		start, replaced := current == nil, false
		if current != nil {
			current.mu.Lock()
			start, replaced = !current.keptLocked(config, device), current.cfg.Deleted && !config.Deleted
			current.mu.Unlock()
		}
		if start {
			ctx, cancel := context.WithCancel(context.Background())
			replacement := &network{manager: manager, discovery: newDiscoveryState(), id: id, key: key, device: device, ctx: ctx, cancel: cancel,
				records: make(map[DeviceID]Record), rooms: make(map[string]*relay), announced: make(map[DeviceID]roomAnnouncement)}
			if current != nil {
				current.mu.Lock()
				current.cancel()
				current.mu.Unlock()
			}
			replacement.membership, replacement.membershipState = restored.ledger, restored.state
			replacement.membershipDurableEpoch = restored.ledger.State().Epoch.Commitment
			replacement.updateRecoveryLobbiesLocked(restored.ledger.State(), time.Now())
			current = replacement
		}
		current.mu.Lock()
		current.wantedEnabled, current.offline = config.Enabled, cfg.Offline
		current.deviceName = name
		if !start {
			config.Name = current.cfg.Name
		}
		current.cfg = config
		current.cfg.Code, current.cfg.Members, current.cfg.Membership = "", nil, MembershipConfig{}
		manager.deriveMembershipLocked(current)
		for _, record := range config.Members {
			// this device's own record is kept up to a day ahead of the clock
			// (members.go verifyRecord); its stamps then lead the clock
			if current.memberLocked(record.Device) && !slices.Contains(current.membershipState.Forgotten, record.Device) &&
				current.id.verifyRecord(record, now, recordSkew(record.Device == device)) {
				current.mergeLocked(record)
			}
		}
		current.refreshMembershipSelfLocked()
		for _, pair := range config.MemberCongestion {
			current.acceptPairLocked(pair)
		}
		current.cfg.MemberCongestion = nil // kept in current.pairs
		if start && config.Membership.Invite != "" &&
			(replaced || config.Membership.PendingJoin == nil || config.Membership.JoinAdmitter != restored.state.JoinAdmitter) {
			manager.refreshMembershipLocked(current)
		}
		current.mu.Unlock()
		next[id.RoomID] = current
		if start {
			manager.runtimeWorkers.Go(func() { manager.runRooms(current) })
		}
	}
	for id, current := range manager.networks {
		if next[id] == nil {
			current.mu.Lock()
			current.cancel()
			current.mu.Unlock()
		}
	}
	manager.networks = next
	return nil
}

func (current *network) mergeLocked(record Record) {
	before := current.records[record.Device]
	limit := MaxMembers
	if current.records[current.device].Device == "" && record.Device != current.device {
		limit--
	}
	if before.Device == "" && len(current.records) >= limit {
		return
	}
	merged := MergeRecord(before, record)
	if merged != before {
		current.records[record.Device] = merged
		current.revision++
	}
	for _, field := range []Field{record.Name, record.IPv4, record.Exit, record.Relay} {
		if current.clock.Compare(field.Stamp) < 0 {
			current.clock = field.Stamp
		}
	}
}

func (current *network) snapshotLocked() []Record {
	records := make([]Record, 0, len(current.records))
	for _, record := range current.records {
		if current.memberLocked(record.Device) {
			records = append(records, record)
		}
	}
	slices.SortFunc(records, func(left, right Record) int { return cmp.Compare(left.Device, right.Device) })
	return records
}

func (manager *Manager) List() []NetworkView {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	views := make([]NetworkView, 0, len(manager.networks))
	now := time.Now()
	for _, current := range manager.networks {
		current.mu.Lock()
		if current.cfg.hidden() || current.membershipState.Left && len(current.membership.Entries()) == 0 {
			current.mu.Unlock()
			continue
		}
		config := current.cfg
		view := NetworkView{ID: current.id.RoomID.String(), Name: config.Name, Enabled: config.Enabled, AllowExit: config.AllowExit, AllowRelay: config.AllowRelay, DiscoveryOff: config.DiscoveryOff,
			Exit: config.Exit, Device: current.device, IPv4Prefix: current.id.IPv4, IPv6Prefix: current.id.IPv6, State: "off", Members: []MemberView{}, DERP: append([]string{}, config.DERP...)}
		if config.Rejoin != "" {
			view.Enabled = current.wantedEnabled
			view.MyRights, view.Events = []string{string(MembershipLeave)}, []MembershipEvent{}
			if view.Enabled {
				view.State, view.Reason = StateWaitingForAdmission, "pending_join"
				if current.cannotRendezvousLocked(now) {
					view.State = StateCannotRendezvous
				}
			}
			current.mu.Unlock()
			views = append(views, view)
			continue
		}
		entry, departed := current.membership.departure(current.device)
		if !departed && !current.membershipState.Left && current.toldRemovedLocked() {
			// told by a signed entry this device cannot merge yet
			entry, departed = *current.toldRemoved, true
		}
		if departed || current.membershipState.Left {
			view.State = "left"
			if departed {
				if entry.Change.Kind == MembershipRemove {
					view.State = "removed"
				}
				view.Departure = &MembershipEvent{Kind: entry.Change.Kind, Author: entry.Author, Target: current.device, At: entry.Clock.Physical, Valid: true}
			}
			view.Enabled, view.AllowExit, view.AllowRelay, view.Exit = false, false, false, nil
			view.MyRights, view.Events = []string{}, []MembershipEvent{}
			current.mu.Unlock()
			views = append(views, view)
			continue
		}
		view.Quarantined = current.quarantinedLocked()
		view.Creator, view.Role = current.creator, current.roles[current.device]
		view.MyRights = MembershipRights(view.Role, len(current.roles))
		view.Events = slices.Clone(current.membershipEvents)
		if view.Events == nil {
			view.Events = []MembershipEvent{}
		}
		if current.membershipState.PendingJoin != nil {
			// waiting: no role yet, but the join can be given up, and its
			// switch is the one the user set
			view.Enabled = current.wantedEnabled
			if !slices.Contains(view.MyRights, string(MembershipLeave)) {
				view.MyRights = append(view.MyRights, string(MembershipLeave))
			}
		}
		if current.wantedEnabled && !config.Enabled && current.membershipState.PendingJoin != nil {
			view.State, view.Reason = StateWaitingForAdmission, "pending_join"
			if current.cannotRendezvousLocked(now) {
				view.State = StateCannotRendezvous
			}
			if current.lobby.failure != "" {
				view.Reason = current.lobby.failure
			}
		}
		if config.Exit != nil {
			exit := *config.Exit
			exit.Prefixes = slices.Clone(exit.Prefixes)
			view.Exit = &exit
		}
		if config.Enabled {
			view.State = StateWaitingForMembers
			if current.roomState != "" {
				view.State, view.Reason = current.roomState, current.roomReason
			}
		}
		if current.membershipSaveFailed {
			view.State, view.Reason = "membership_persistence_failed", "membership_save_failed"
		} else if current.rangeConflict != "" {
			view.State, view.Reason = "range_conflict", current.rangeConflict
		}
		records := current.snapshotLocked()
		addresses := current.id.AllocateIPv4(records)
		if current.memberLocked(current.device) {
			view.IPv4, view.IPv6 = addresses[current.device], current.id.DeviceIPv6(current.device)
		}
		seenDevices := make(map[DeviceID]bool)
		for _, record := range records {
			seenDevices[record.Device] = true
			plane, live := current.peerLocked(record.Device, "")
			member := MemberView{Device: record.Device, Role: current.roles[record.Device], Name: record.Name.Value, IPv4: addresses[record.Device],
				IPv6: current.id.DeviceIPv6(record.Device), AllowExit: record.Exit.Value == "true", AllowRelay: record.Relay.Value == "true", Path: "offline"}
			if latest := max(record.LastSeen, live.seen.UnixMilli()); latest > 0 {
				seen := time.UnixMilli(latest).UTC()
				member.LastSeen = &seen
			}
			if record.Device == current.device {
				member.Online, member.Path = config.Enabled, "local"
				self := manager.publicAddrsSelf()
				member.PublicIPv4, member.PublicIPv6 = self[0], self[1]
				member.ExitDNS = true
			} else {
				if known, ok := current.public[record.Device]; ok {
					member.PublicIPv4, member.PublicIPv6 = known.v4, known.v6
				}
				member.ExitDNS = current.capableLocked(record.Device, CapExitDNS)
				member.PathMode = normalizedConfig(config.MemberPaths[string(record.Device)]).Mode
				// online: seen now (presence, a direct answer within onlineTTL);
				// the label says direct while a direct path is alive
				if latency, direct := current.link.outboundDirect(record.Device); config.Enabled && (plane != nil || current.link.directSeen(record.Device)) {
					member.Online, member.Path = true, "relayed"
					view.State, view.Reason = "online", ""
					if direct {
						ms := latency.Milliseconds()
						member.Path, member.LatencyMS = "direct", &ms
					}
				} else if config.Enabled && current.link != nil && current.link.reachableLocked(record.Device) && current.link.peerOnlineLocked(record.Device) {
					member.Online, member.Path, member.RelayOnly = true, "member_relay", true
					view.State, view.Reason = "online", ""
				} else {
					member.NoRelay = config.Enabled && current.noRelayLocked(record.Device, now)
				}
			}
			view.Members = append(view.Members, member)
		}
		for device, role := range current.roles {
			if !seenDevices[device] && !slices.Contains(current.membershipState.Forgotten, device) {
				view.Members = append(view.Members, MemberView{Device: device, Role: role, Path: "offline"})
			}
		}
		current.mu.Unlock()
		views = append(views, view)
	}
	slices.SortFunc(views, func(left, right NetworkView) int { return cmp.Compare(left.Name, right.Name) })
	return views
}

func (current *network) peerLocked(device DeviceID, nodeID string) (*relay, presence) {
	return current.routePeerLocked([]DeviceID{device}, nodeID)
}

func (current *network) nodePeerLocked(device DeviceID) bool {
	for _, plane := range current.rooms {
		if !plane.public && plane.validPeerLocked(device, plane.presence[device].tag) {
			return true
		}
	}
	return false
}

func (current *network) routePeerLocked(devices []DeviceID, nodeID string) (*relay, presence) {
	if !current.cfg.Enabled || current.ctx.Err() != nil {
		return nil, presence{}
	}
	var best *relay
	var live presence
	var bestDirect bool
	for id, plane := range current.rooms {
		if nodeID != "" && id != nodeID {
			continue
		}
		if slices.ContainsFunc(devices, func(device DeviceID) bool { return !plane.validPeerLocked(device, plane.presence[device].tag) }) {
			continue
		}
		presence := plane.presence[devices[0]]
		direct, _ := current.link.roomDirect(plane, presence.tag)
		if plane.public && direct == nil {
			continue
		}
		if best == nil || (best.public && !plane.public) || (best.public == plane.public && ((direct != nil && !bestDirect) || ((direct != nil) == bestDirect && id < best.roomID))) {
			best, live, bestDirect = plane, presence, direct != nil
		}
	}
	return best, live
}

func (manager *Manager) Close() {
	manager.mu.Lock()
	if manager.closed {
		manager.mu.Unlock()
		<-manager.closeDone
		return
	}
	manager.closed = true
	if public := manager.publicLanes.Swap(nil); public != nil {
		public.stop()
	}
	manager.discoveryReceiver, manager.discoveryFilter = nil, nil
	networks := manager.networks
	for _, current := range networks {
		current.mu.Lock()
		current.cancel()
		current.mu.Unlock()
	}
	manager.networks = nil
	manager.mu.Unlock()
	manager.runtimeWorkers.Wait()
	manager.membershipWrites.Wait()
	for _, current := range networks {
		current.membershipIO.Lock()
		current.membershipIO.Unlock()
		current.mu.Lock()
		link := current.link
		current.mu.Unlock()
		if link != nil { // its direct paths say that this device leaves (directGone)
			link.mu.Lock() // a path being added is counted
			link.mu.Unlock()
			link.pathWorkers.Wait()
		}
	}
	close(manager.closeDone)
}
