package mesh

import (
	"crypto/ed25519"
	"encoding/binary"
	"maps"
	"net/netip"
	"slices"
	"sync"
)

// Public addresses: the embedder tells the mesh this device's public IPv4
// and IPv6 (as it detects them); each online announcement carries them to
// the other members, signed by the device key over the announcement's room
// tag and time, so no member can claim addresses for another. They are not
// part of the signed member record and never go to a public service's
// directory. An announcement without the proof (an older device, or one an
// older device forwarded) leaves the known addresses as they are; one with
// the proof and no address clears them.

type publicAddrs struct {
	v4, v6 netip.Addr
	time   int64 // the announcement they came with
}

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

// usablePublic: a public unicast address of the right family, else zero.
func usablePublic(addr netip.Addr, v4 bool) netip.Addr {
	addr = addr.Unmap()
	if !addr.IsValid() || addr.Is4() != v4 || !addr.IsGlobalUnicast() || addr.IsPrivate() || cgnatPrefix.Contains(addr) {
		return netip.Addr{}
	}
	return addr
}

// SetPublicAddrs sets this device's public addresses (zero = unknown); on a
// change every network announces them at once.
func (manager *Manager) SetPublicAddrs(v4, v6 netip.Addr) {
	next := [2]netip.Addr{usablePublic(v4, true), usablePublic(v6, false)}
	for _, addr := range next {
		manager.noteOwnPublic(addr)
	}
	if previous := manager.publicSelf.Swap(&next); previous != nil && *previous == next || previous == nil && next == [2]netip.Addr{} {
		return
	}
	manager.mu.Lock()
	networks := make([]*network, 0, len(manager.networks))
	for _, current := range manager.networks {
		networks = append(networks, current)
	}
	manager.mu.Unlock()
	for _, current := range networks {
		current.mu.Lock()
		for _, plane := range current.rooms {
			select {
			case plane.announce <- struct{}{}:
			default:
			}
		}
		current.mu.Unlock()
	}
}

// OwnInterface reports, as of now, whether an interface with the addresses
// given is one of this device's member networks' (an embedder may put several
// on one): it has this device's IPv6 address in a network. Its addresses are
// never punch candidates: few are offered and the LAN's must be among them, a
// path must not run inside another network, and one network's members are not
// told of the others. Told by the IPv6 address, which follows from the network
// id and the device key: the IPv4 range is its administrators' choice, who
// could have it give this device the address it has on its LAN.
func (manager *Manager) OwnInterface() func(addrs []netip.Addr) bool {
	manager.mu.Lock()
	networks := slices.Collect(maps.Values(manager.networks))
	manager.mu.Unlock()
	own := make(map[netip.Addr]bool, len(networks))
	for _, current := range networks {
		current.mu.Lock()
		own[current.id.DeviceIPv6(current.device)] = true
		current.mu.Unlock()
	}
	return func(addrs []netip.Addr) bool {
		return slices.ContainsFunc(addrs, func(addr netip.Addr) bool { return own[addr.WithZone("")] })
	}
}

// SetPublicAddrs is the controller form of Manager.SetPublicAddrs.
func (controller *Controller) SetPublicAddrs(v4, v6 netip.Addr) {
	if controller != nil && controller.manager != nil {
		controller.manager.SetPublicAddrs(v4, v6)
	}
}

func (manager *Manager) publicAddrsSelf() [2]netip.Addr {
	if addrs := manager.publicSelf.Load(); addrs != nil {
		return *addrs
	}
	return [2]netip.Addr{}
}

// publicList: the known ones of addrs, as announced.
func publicList(addrs [2]netip.Addr) []string {
	list := []string{}
	for _, addr := range addrs {
		if addr.IsValid() {
			list = append(list, addr.String())
		}
	}
	return list
}

func publicProof(id Identity, tag Tag, millis int64, list []string) []byte {
	proof := append([]byte(domain+"public-addrs/"), id.RoomID[:]...)
	proof = binary.BigEndian.AppendUint64(append(proof, tag[:]...), uint64(millis))
	for _, addr := range list {
		proof = append(append(proof, byte(len(addr))), addr...)
	}
	return proof
}

// parsePublic: the addresses of an announcement (at most one per family,
// public unicast), ok false when malformed.
func parsePublic(list []string) (addrs [2]netip.Addr, ok bool) {
	if len(list) > 2 {
		return addrs, false
	}
	for _, text := range list {
		addr, err := netip.ParseAddr(text)
		if err != nil || addr.Zone() != "" {
			return addrs, false
		}
		slot := 1
		if addr.Unmap().Is4() {
			slot = 0
		}
		if addrs[slot].IsValid() || !usablePublic(addr, slot == 0).IsValid() {
			return addrs, false
		}
		addrs[slot] = addr.Unmap()
	}
	return addrs, true
}

// notePublicLocked records the addresses device announced at millis (a
// newer announcement only; current.mu held).
func (current *network) notePublicLocked(device DeviceID, addrs [2]netip.Addr, millis int64) {
	if previous, ok := current.public[device]; ok && previous.time >= millis {
		return
	}
	if current.public == nil {
		current.public = make(map[DeviceID]publicAddrs)
	}
	if len(current.public) >= MaxMembers {
		for known := range current.public {
			if !current.memberLocked(known) {
				delete(current.public, known)
			}
		}
		if _, ok := current.public[device]; !ok && len(current.public) >= MaxMembers {
			return
		}
	}
	current.public[device] = publicAddrs{v4: addrs[0], v6: addrs[1], time: millis}
}

// verifiedPublic: an announcement's addresses when its proof holds.
func verifiedPublic(public ed25519.PublicKey, id Identity, tag Tag, message memberMessage) ([2]netip.Addr, bool) {
	if message.PublicProof == nil || message.Time == 0 {
		return [2]netip.Addr{}, false
	}
	addrs, ok := parsePublic(message.Public)
	if !ok || !ed25519.Verify(public, publicProof(id, tag, message.Time, slices.Clone(message.Public)), message.PublicProof) {
		return [2]netip.Addr{}, false
	}
	return addrs, true
}

// Every public address this device learned it has (SetPublicAddrs, or the
// mappings two observers agreed on) is remembered, the last
// ownPublicRemembered: as an exit it refuses them all, also while its
// current address is unknown (a member reaching the router's WAN side by
// its address).
const ownPublicRemembered = 16

type ownPublic struct {
	mu    sync.Mutex
	addrs []netip.Addr
}

func (manager *Manager) noteOwnPublic(addr netip.Addr) {
	addr = addr.Unmap().WithZone("")
	if !addr.IsValid() || !addr.IsGlobalUnicast() {
		return
	}
	seen := &manager.ownPublic
	seen.mu.Lock()
	defer seen.mu.Unlock()
	seen.addrs = slices.DeleteFunc(seen.addrs, func(known netip.Addr) bool { return known == addr })
	seen.addrs = append(seen.addrs, addr)
	if len(seen.addrs) > ownPublicRemembered {
		seen.addrs = slices.Delete(seen.addrs, 0, len(seen.addrs)-ownPublicRemembered)
	}
}

func (manager *Manager) ownPublicAddrs() []netip.Addr {
	seen := &manager.ownPublic
	seen.mu.Lock()
	defer seen.mu.Unlock()
	return slices.Clone(seen.addrs)
}
