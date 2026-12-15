package mesh

import (
	"cmp"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"slices"
	"strconv"
	"time"
)

const maxSkew = 2 * time.Minute

type Stamp struct {
	Millis int64  `json:"ms" yaml:"ms"`
	Seq    uint32 `json:"seq" yaml:"seq"`
}

func (s Stamp) Compare(other Stamp) int {
	if order := cmp.Compare(s.Millis, other.Millis); order != 0 {
		return order
	}
	return cmp.Compare(s.Seq, other.Seq)
}

func (s Stamp) Tick(now time.Time, observed Stamp) Stamp {
	if s.Compare(observed) < 0 {
		s = observed
	}
	if wall := now.UnixMilli(); wall > s.Millis {
		return Stamp{Millis: wall}
	}
	s.Seq++
	if s.Seq == 0 {
		s.Millis++
	}
	return s
}

type Field struct {
	Value string `json:"value" yaml:"value"`
	Stamp Stamp  `json:"stamp" yaml:"stamp"`
	Sig   string `json:"sig" yaml:"sig"`
}

type Record struct {
	Device   DeviceID `json:"device" yaml:"device"`
	Name     Field    `json:"name,omitzero" yaml:"name"`
	IPv4     Field    `json:"ipv4,omitzero" yaml:"ipv4"`
	Exit     Field    `json:"exit,omitzero" yaml:"exit"`
	Relay    Field    `json:"relay,omitzero" yaml:"relay,omitempty"`
	LastSeen int64    `json:"-" yaml:"last_seen_ms,omitempty"`
}

func fieldBytes(id RoomID, label string, field Field) []byte {
	data, _ := json.Marshal(struct {
		Label string
		Value string
		Stamp Stamp
	}{label, field.Value, field.Stamp})
	return append(append([]byte(domain+"field/"), id[:]...), data...)
}

func signField(id RoomID, key ed25519.PrivateKey, label, value string, stamp Stamp) Field {
	field := Field{Value: value, Stamp: stamp}
	field.Sig = hex.EncodeToString(ed25519.Sign(key, fieldBytes(id, label, field)))
	return field
}

func (id Identity) VerifyRecord(record Record, now time.Time) bool {
	return id.verifyRecord(record, now, maxSkew)
}

// verifyRecord: stamps at most skew ahead of now (ownRecordSkew for this
// device's own record as stored: a router without a clock may boot before
// the time it signed it at).
func (id Identity) verifyRecord(record Record, now time.Time, skew time.Duration) bool {
	public, ok := parseDevice(record.Device)
	if !ok || !ValidateName(record.Name.Value) || (record.Exit.Value != "true" && record.Exit.Value != "false") || !id.IPv4.IsValid() {
		return false
	}
	addr, err := netip.ParseAddr(record.IPv4.Value)
	if err != nil || !addr.Is4() {
		return false
	}
	fields := map[string]Field{"name": record.Name, "ipv4": record.IPv4, "exit": record.Exit}
	if record.Relay != (Field{}) {
		if record.Relay.Value != "true" && record.Relay.Value != "false" {
			return false
		}
		fields["relay"] = record.Relay
	}
	for label, field := range fields {
		if field.Stamp.Millis <= 0 || field.Stamp.Millis > now.Add(skew).UnixMilli() || len(field.Sig) != 128 {
			return false
		}
		sig, err := hex.DecodeString(field.Sig)
		if err != nil || !ed25519.Verify(public, fieldBytes(id.RoomID, label, field), sig) {
			return false
		}
	}
	return true
}

func newest(left, right Field) Field {
	order := left.Stamp.Compare(right.Stamp)
	if order < 0 || (order == 0 && left.Value < right.Value) {
		return right
	}
	return left
}

// MergeRecord merges already-verified fields belonging to the same author.
func MergeRecord(left, right Record) Record {
	if left.Device == "" {
		return right
	}
	if left.Device != right.Device {
		return left
	}
	return Record{Device: left.Device, Name: newest(left.Name, right.Name), IPv4: newest(left.IPv4, right.IPv4),
		Exit: newest(left.Exit, right.Exit), Relay: newest(left.Relay, right.Relay), LastSeen: max(left.LastSeen, right.LastSeen)}
}

func (id Identity) selfRecord(key ed25519.PrivateKey, local Record, name string, allowExit, allowRelay bool, stamp Stamp) Record {
	if local.Device == "" {
		local.Device = hex.EncodeToString(key.Public().(ed25519.PublicKey))
		local.IPv4 = signField(id.RoomID, key, "ipv4", id.preferredIPv4(local.Device).String(), stamp)
	}
	if local.Name.Value != name {
		local.Name = signField(id.RoomID, key, "name", name, stamp)
	}
	if value := strconv.FormatBool(allowExit); local.Exit.Value != value {
		local.Exit = signField(id.RoomID, key, "exit", value, stamp)
	}
	if value := strconv.FormatBool(allowRelay); local.Relay.Value != value {
		local.Relay = signField(id.RoomID, key, "relay", value, stamp)
	}
	return local
}

func (current *network) refreshSelfIPv4Locked(wanted netip.Addr) {
	record := current.records[current.device]
	if record.Device == "" || !current.id.IPv4.IsValid() {
		return
	}
	if !current.id.usableMemberIPv4(wanted) {
		wanted = current.id.preferredIPv4(current.device)
	}
	if record.IPv4.Value != wanted.String() {
		current.clock = current.clock.Tick(time.Now(), record.IPv4.Stamp)
		record.IPv4 = signField(current.id.RoomID, current.key, "ipv4", wanted.String(), current.clock)
		current.mergeLocked(record)
	}
}

func (id Identity) usableMemberIPv4(addr netip.Addr) bool {
	return id.IPv4.Contains(addr) && addr != id.IPv4.Addr() && addr != discoveryBroadcast(id.IPv4)
}

// AllocateIPv4 separates preferred claims from effective addresses. Winners
// reserve their preferred address before any loser probes for a free slot.
func (id Identity) AllocateIPv4(records []Record) map[DeviceID]netip.Addr {
	result := make(map[DeviceID]netip.Addr)
	if !id.IPv4.IsValid() {
		return result
	}
	ordered := slices.Clone(records)
	// The earlier member wins a contested address: a device cannot take
	// another's address by choosing a smaller device ID.
	var order map[DeviceID]int
	if id.ipv4Order != nil {
		order = *id.ipv4Order
	}
	rank := func(device DeviceID) int {
		if position, ok := order[device]; ok {
			return position
		}
		return int(^uint(0) >> 1)
	}
	slices.SortFunc(ordered, func(left, right Record) int {
		if byOrder := cmp.Compare(rank(left.Device), rank(right.Device)); byOrder != 0 {
			return byOrder
		}
		return cmp.Compare(left.Device, right.Device)
	})
	occupied := make(map[netip.Addr]bool)
	var collisions []Record
	seen := make(map[DeviceID]bool)
	for _, record := range ordered {
		addr, err := netip.ParseAddr(record.IPv4.Value)
		if err != nil || seen[record.Device] {
			continue
		}
		if !id.usableMemberIPv4(addr) {
			addr = id.preferredIPv4(record.Device)
			record.IPv4.Value = addr.String()
		}
		seen[record.Device] = true
		if occupied[addr] {
			collisions = append(collisions, record)
			continue
		}
		occupied[addr], result[record.Device] = true, addr
	}
	for _, record := range collisions {
		addr := netip.MustParseAddr(record.IPv4.Value)
		for offset := uint64(1); offset <= uint64(len(occupied)) && offset < id.memberIPv4Capacity(); offset++ {
			slot := 1 + (id.ipv4Host(addr)-1+offset)%id.memberIPv4Capacity()
			candidate := id.hostIPv4(slot)
			if !occupied[candidate] {
				occupied[candidate], result[record.Device] = true, candidate
				break
			}
		}
	}
	return result
}

// recordSkew: how far ahead of the clock a stored record may be dated.
func recordSkew(own bool) time.Duration {
	if own {
		return ownRecordSkew
	}
	return maxSkew
}
