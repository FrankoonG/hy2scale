package mesh

import (
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"time"
)

type directoryAdvertisement struct {
	Epoch    uint64        `json:"epoch"`
	Period   int64         `json:"period"`
	Locators [2]DHTLocator `json:"locators"`
}

func (current *network) refreshDirectoryPolicyLocked() {
	if !current.publicEnabledLocked() && current.stopDirectoryMember != nil {
		current.stopDirectoryMember()
		current.directoryMemberCtx, current.stopDirectoryMember = nil, nil
	}
}

func (current *network) directoryScopeLocked(now time.Time) (DHTScope, bool) {
	if !current.publicEnabledLocked() || !current.lobbyEnabledLocked() {
		return DHTScope{}, false
	}
	state := current.membership.State()
	if !state.HasMember(current.device) || state.NeedsRotation {
		return DHTScope{}, false
	}
	key, err := current.membership.EpochKey(current.key)
	if err != nil {
		return DHTScope{}, false
	}
	return DHTScope{Network: state.NetworkID, Epoch: state.Epoch.Number, Period: DHTPeriod(now), Key: key}, true
}

func (manager *Manager) directoryAdvertisement(current *network, peer DeviceID, lobby RendezvousScope, incoming *directoryAdvertisement) *directoryAdvertisement {
	if public := manager.publicLanes.Load(); public == nil || public.dhtEndpoint() == "" {
		return nil
	}
	current.mu.Lock()
	defer current.mu.Unlock()
	scope, ok := current.directoryScopeLocked(time.Now())
	if !ok || lobby.Historical || lobby.Invite != (MembershipHash{}) ||
		!current.membership.State().HasMember(peer) || !current.authorizeLobbyLocked(peer, lobby) {
		return nil
	}
	if incoming != nil {
		if incoming.Epoch != scope.Epoch || incoming.Period < scope.Period-1 || incoming.Period > scope.Period+1 ||
			incoming.Locators[0] == (DHTLocator{}) || incoming.Locators[1] == (DHTLocator{}) || incoming.Locators[0] == incoming.Locators[1] {
			return nil
		}
		state := current.membership.State()
		for device, previous := range current.directoryPeers {
			if previous.Epoch != scope.Epoch || !state.HasMember(device) {
				delete(current.directoryPeers, device)
			}
		}
		if current.directoryPeers == nil {
			current.directoryPeers = make(map[DeviceID]directoryAdvertisement)
		}
		if previous := current.directoryPeers[peer]; previous.Epoch != incoming.Epoch || previous.Period <= incoming.Period {
			current.directoryPeers[peer] = *incoming
		}
		return nil
	}
	advertisement := directoryAdvertisement{Epoch: scope.Epoch, Period: scope.Period}
	for index := range advertisement.Locators {
		locator, err := DHTLocatorFor(scope, current.key)
		if err != nil {
			return nil
		}
		advertisement.Locators[index] = locator
		scope.Period++
	}
	return &advertisement
}

// sameDirectoryContacts: one list of DHT contacts serves as well as another;
// its record is never put again before its hour is up.
func sameDirectoryContacts(_, _ []byte) bool { return true }

func directoryContactRecord(scope DHTScope, key ed25519.PrivateKey, addresses []netip.AddrPort) []byte {
	value := make([]byte, 2+6*dhtInviteLimit)
	value[0], value[1] = 1, byte(len(addresses))
	for index, address := range addresses {
		ip := address.Addr().As4()
		copy(value[2+6*index:], ip[:])
		binary.BigEndian.PutUint16(value[6+6*index:], address.Port())
	}
	return append(value, ed25519.Sign(key, directoryContactSignature(scope, value))...)
}

func directoryContactSignature(scope DHTScope, value []byte) []byte {
	binding := scope.derive("contacts", scope.Key[:])
	return append(binding[:], value...)
}

func directoryContacts(directory *DHTDirectory, scope DHTScope, peer DeviceID, record []byte) []netip.AddrPort {
	const size = 2 + 6*dhtInviteLimit
	key, ok := ParseDevice(peer)
	if !ok || len(record) != size+ed25519.SignatureSize || record[0] != 1 || record[1] > dhtInviteLimit ||
		!ed25519.Verify(key, directoryContactSignature(scope, record[:size]), record[size:]) {
		return nil
	}
	value := record[:size]
	var addresses []netip.AddrPort
	for index := range int(value[1]) {
		address := dhtCompactAddr(value[2+6*index : 8+6*index])
		if directory.usable(address) {
			addresses = append(addresses, address)
		}
	}
	return addresses
}

func (current *network) directoryPairLocked(scope DHTScope, peer DeviceID) (DHTPairScope, bool) {
	secret := current.membershipState.MailboxPairs[peer]
	if secret == ([32]byte{}) || current.membershipRevision != current.membershipSaved {
		return DHTPairScope{}, false
	}
	var material [64]byte
	copy(material[:32], secret[:])
	copy(material[32:], scope.Key[:])
	defer clear(material[:])
	keyScope := scope
	keyScope.Period = 0
	return DHTPairScope{Network: scope.Network, Epoch: scope.Epoch, Period: scope.Period,
		Sender: current.device, Receiver: peer, Secret: keyScope.derive("contacts/pair", material[:])}, true
}

func (manager *Manager) pollDirectoryPair(ctx context.Context, current *network, public *publicTransport, directory *DHTDirectory, scope DHTScope, pair DHTPairScope, now time.Time) {
	inbound := pair
	inbound.Sender, inbound.Receiver = pair.Receiver, pair.Sender
	readScope := scope
	record, err := directory.GetPair(ctx, inbound)
	if errors.Is(err, ErrDHTNotFound) && ctx.Err() == nil && scope.Period > 0 && now.Sub(now.UTC().Truncate(DHTRotationPeriod)) < DHTRecordLifetime {
		readScope.Period--
		inbound.Period--
		record, err = directory.GetPair(ctx, inbound)
	}
	current.mu.Lock()
	active, valid := current.directoryScopeLocked(directory.now())
	latest, paired := current.directoryPairLocked(active, pair.Receiver)
	ready := valid && scope == active && paired && latest == pair && current.membership.State().HasMember(pair.Receiver) &&
		!current.nodePeerLocked(pair.Receiver) && public.dhtEndpoint() != "" && ctx.Err() == nil
	if ready && err == nil {
		directory.AddBootstrap(directoryContacts(directory, readScope, pair.Receiver, record.Value)...)
	}
	current.mu.Unlock()
	if ready {
		var contacts []netip.AddrPort
		for _, node := range directory.RoutingTable() {
			if directory.usable(node.Addr) {
				contacts = append(contacts, node.Addr)
				if len(contacts) == dhtInviteLimit {
					break
				}
			}
		}
		_, _ = directory.publishPair(ctx, pair, current.key, directoryContactRecord(scope, current.key, contacts), sameDirectoryContacts)
	}
}

func (manager *Manager) directoryMemberNetworks() []*network {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	networks := make([]*network, 0, len(manager.networks))
	for _, current := range manager.networks {
		networks = append(networks, current)
	}
	slices.SortFunc(networks, func(left, right *network) int { return slices.Compare(left.id.RoomID[:], right.id.RoomID[:]) })
	return networks
}

func (manager *Manager) pollDirectoryMember(ctx context.Context, public *publicTransport, directory *DHTDirectory, cursor uint64) {
	if public.dhtEndpoint() == "" {
		return
	}
	networks := manager.directoryMemberNetworks()
	for offset := range uint64(len(networks)) {
		current := networks[(cursor+offset)%uint64(len(networks))]
		current.mu.Lock()
		now := directory.now()
		scope, ok := current.directoryScopeLocked(now)
		if !ok || len(current.publicScopesLocked(current.rendezvousScopesLocked(now))) == 0 {
			current.mu.Unlock()
			continue
		}
		state := current.membership.State()
		var peers []DeviceID
		for peer := range state.Members {
			if peer == current.device || current.nodePeerLocked(peer) {
				continue
			}
			if _, paired := current.directoryPairLocked(scope, peer); paired {
				peers = append(peers, peer)
				continue
			}
			advertisement := current.directoryPeers[peer]
			period := scope.Period - advertisement.Period
			if advertisement.Epoch == scope.Epoch && period >= 0 && period < int64(len(advertisement.Locators)) {
				peers = append(peers, peer)
			}
		}
		var peer DeviceID
		var locator DHTLocator
		var pair DHTPairScope
		var paired bool
		if len(peers) != 0 {
			slices.Sort(peers)
			peer = peers[(cursor/uint64(len(networks)))%uint64(len(peers))]
			pair, paired = current.directoryPairLocked(scope, peer)
			if !paired {
				advertisement := current.directoryPeers[peer]
				locator = advertisement.Locators[scope.Period-advertisement.Period]
			}
		}
		if current.directoryMemberCtx == nil {
			current.directoryMemberCtx, current.stopDirectoryMember = context.WithCancel(current.ctx)
		}
		opCtx, stop := context.WithCancel(current.directoryMemberCtx)
		stopBatch := context.AfterFunc(ctx, stop)
		if ctx.Err() != nil {
			stop()
		}
		stopEpoch := context.AfterFunc(current.dataEpochCtx, stop)
		current.mu.Unlock()
		if paired && public.dhtEndpoint() != "" && opCtx.Err() == nil {
			manager.pollDirectoryPair(opCtx, current, public, directory, scope, pair, now)
		} else if public.dhtEndpoint() != "" && opCtx.Err() == nil {
			contacts := dhtBootstrapHints(directory.RoutingTable(), directory.usable)
			_, _ = directory.publishRecord(opCtx, scope, current.key, directoryContactRecord(scope, current.key, contacts), sameDirectoryContacts)
		}
		if locator != (DHTLocator{}) && opCtx.Err() == nil {
			if record, err := directory.Get(opCtx, scope, locator); err == nil {
				current.mu.Lock()
				active, valid := current.directoryScopeLocked(directory.now())
				if valid && active == scope && current.membership.State().HasMember(peer) && public.dhtEndpoint() != "" && opCtx.Err() == nil {
					directory.AddBootstrap(directoryContacts(directory, scope, peer, record.Value)...)
				}
				current.mu.Unlock()
			}
		}
		stopEpoch()
		stopBatch()
		stop()
		return
	}
}
