package mesh

import (
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// Choosing public rendezvous services. Members of a network must meet on the
// same relay, while different networks should not all crowd the first relays
// of the list. A network ranks the active relays by a keyed hash of its id,
// so its members rank them alike and other networks differently, and takes
// the first ones of each kind that are not down; a relay unreachable for a
// minute is skipped, so members facing the same outage move on to the same
// next relay; a relay whose topics are flooded is left the same way. Every
// scope of the network is carried on those relays (one connection each, see
// public_hub.go). Members also announce the relays they use (signed, in
// presence) and invites carry the issuer's: a hinted relay is joined too when
// this device knows its host (lists of different versions, a relay disabled on
// one side). The relays of the invite this device joined with are joined
// whatever their host (the user chose that invite), and stay so while members
// keep announcing them; a member cannot add a host this device does not know.
const (
	publicNostrSlots = 2
	publicMQTTSlots  = 1
	publicHintSlots  = 2                // relays joined because members use them
	publicDownAfter  = time.Minute      // failing this long without a success: skipped
	publicHintTTL    = 30 * time.Minute // a member's announced relay is kept this long
	maxPublicHints   = 8                // per network
	maxLaneAnnounce  = 4                // relays announced in presence and invites
)

type laneHint struct {
	kind    PublicKind
	address string
	seen    time.Time
	from    DeviceID // the member that announced it; "" for the invite joined with (trusted)
}

// laneToken writes a relay as "kind address" for presence and invites.
func laneToken(endpoint PublicEndpoint) string {
	return string(endpoint.Kind) + " " + endpoint.Address
}

func parseLaneToken(token string) (PublicKind, string, bool) {
	kind, address, ok := strings.Cut(token, " ")
	if !ok || (PublicKind(kind) != PublicNostr && PublicKind(kind) != PublicMQTT) || len(address) > 512 {
		return "", "", false
	}
	normalized, err := normalizePublicAddress(PublicKind(kind), address)
	if err != nil {
		return "", "", false
	}
	return PublicKind(kind), normalized, true
}

// ValidLaneToken reports whether token ("kind address", as carried in presence
// and in invites) may name a relay at all: Nostr or MQTT, a valid address
// whose host is a public DNS name (no IP literal, no single-label, local or
// reserved name). Whether a device then uses the relay is its own catalog's
// decision (PublicCatalog.HintEndpoint). Invite parsing should drop tokens
// failing this check (and keep at most a few).
func ValidLaneToken(token string) bool {
	kind, address, ok := parseLaneToken(token)
	return ok && publicHintHostOK(publicEndpointHost(PublicEndpoint{Kind: kind, Address: address}))
}

var reservedHintSuffixes = []string{".localhost", ".local", ".internal", ".lan", ".home", ".home.arpa", ".corp", ".intranet", ".onion", ".arpa"}

func publicHintHostOK(host string) bool {
	if host == "" || !strings.Contains(host, ".") {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return false
	}
	for _, suffix := range reservedHintSuffixes {
		if strings.HasSuffix(host, suffix) {
			return false
		}
	}
	return true
}

// noteLaneHintsLocked records the relays announced by from ("" for the
// invite being joined) (current.mu held).
func (current *network) noteLaneHintsLocked(tokens []string, from DeviceID, now time.Time) {
	if current.laneHints == nil {
		current.laneHints = make(map[string]laneHint)
	}
	for _, token := range tokens[:min(len(tokens), maxLaneAnnounce)] {
		kind, address, ok := parseLaneToken(token)
		if !ok {
			continue
		}
		key := string(kind) + " " + address
		if previous, known := current.laneHints[key]; known && previous.from == "" {
			// a relay of the invite this device joined with stays trusted
			// while members keep announcing it
			previous.seen = now
			current.laneHints[key] = previous
			continue
		}
		if _, known := current.laneHints[key]; !known && len(current.laneHints) >= maxPublicHints {
			oldest := ""
			for candidate, hint := range current.laneHints {
				if oldest == "" || hint.seen.Before(current.laneHints[oldest].seen) {
					oldest = candidate
				}
			}
			delete(current.laneHints, oldest)
		}
		current.laneHints[key] = laneHint{kind: kind, address: address, seen: now, from: from}
	}
}

// laneHintsLocked: the relays members announced recently (members still in
// the network), and those of the invite this device is joining with.
func (current *network) laneHintsLocked(now time.Time) []laneHint {
	joining := current.membershipState.PendingJoin != nil
	// the invite's relays are kept like a member's announcement while joining
	if current.membershipState.Invite != "" && joining {
		if invite, err := ParseInvite(current.membershipState.Invite); err == nil && len(invite.Lanes) != 0 {
			current.noteLaneHintsLocked(invite.Lanes, "", now)
		}
	}
	var state MembershipState
	if current.membership != nil {
		state = current.membership.State()
	}
	var hints []laneHint
	for key, hint := range current.laneHints {
		if now.Sub(hint.seen) > publicHintTTL || hint.from != "" && !state.HasMember(hint.from) {
			delete(current.laneHints, key)
			continue
		}
		hints = append(hints, hint)
	}
	slices.SortFunc(hints, func(a, b laneHint) int { return b.seen.Compare(a.seen) })
	return hints
}

// HintEndpoint is the endpoint for a relay a member announced, under this
// device's policy: a listed or custom endpoint as configured, else one on a
// host this device already uses for that kind. Never one of a kind switched
// off or locked here, on a denied host, or on an IP literal or local name.
func (catalog *PublicCatalog) HintEndpoint(kind PublicKind, address string) (PublicEndpoint, bool) {
	return catalog.hintEndpoint(kind, address, false)
}

// hintEndpoint: anyHost also admits a public host this device does not list
// (the relays of an invite being joined).
func (catalog *PublicCatalog) hintEndpoint(kind PublicKind, address string, anyHost bool) (PublicEndpoint, bool) {
	catalog.mu.RLock()
	defer catalog.mu.RUnlock()
	if catalog.config.NeverPublic || catalog.config.KindsOff[kind] || (kind != PublicNostr && kind != PublicMQTT) {
		return PublicEndpoint{}, false
	}
	endpoints := catalog.endpoints()
	for _, endpoint := range endpoints {
		if endpoint.Kind == kind && endpoint.Address == address {
			return endpoint, endpoint.Enabled && !endpoint.Denied
		}
	}
	digest := sha256.Sum256([]byte(publicKey(kind, address)))
	endpoint := catalog.describe(PublicEndpoint{ID: fmt.Sprintf("hint-%x", digest[:12]), Kind: kind, Address: address, Status: "allowed", Enabled: true})
	host := publicEndpointHost(endpoint)
	if !publicHintHostOK(host) || !endpoint.Enabled || endpoint.Denied {
		return PublicEndpoint{}, false
	}
	usable, known := false, false
	for _, listed := range endpoints {
		if listed.Kind != kind {
			continue
		}
		if publicEndpointHost(listed) == host && (catalog.locked(listed) || listed.Status == "needs_permission") {
			return PublicEndpoint{}, false
		}
		if catalog.locked(listed) {
			continue
		}
		usable = true
		known = known || listed.Enabled && publicEndpointHost(listed) == host
	}
	// a kind none of whose endpoints may be used here (all locked) is never
	// reached through a hint
	if !usable || !known && !anyHost {
		return PublicEndpoint{}, false
	}
	return endpoint, true
}

// noteLaneResult records a connection attempt to a relay: failures since the
// last success mark it down after publicDownAfter.
func (public *publicTransport) noteLaneResult(id string, ok bool, now time.Time) {
	public.mu.Lock()
	defer public.mu.Unlock()
	if public.failing == nil {
		public.failing = make(map[string]time.Time)
	}
	if ok {
		delete(public.failing, id)
	} else if _, already := public.failing[id]; !already {
		public.failing[id] = now
	}
}

func (public *publicTransport) down(id string, now time.Time) bool {
	public.mu.Lock()
	defer public.mu.Unlock()
	since, failing := public.failing[id]
	return failing && now.Sub(since) >= publicDownAfter
}

// rankLanes orders relays for scope: by HMAC(scope secret, kind, address).
func rankLanes(endpoints []PublicEndpoint, scope RendezvousScope) []PublicEndpoint {
	type ranked struct {
		endpoint PublicEndpoint
		key      []byte
	}
	list := make([]ranked, 0, len(endpoints))
	for _, endpoint := range endpoints {
		mac := hmac.New(sha256.New, scope.Secret[:])
		mac.Write([]byte(domain + "public-rank/" + string(endpoint.Kind) + "\x00" + endpoint.Address))
		list = append(list, ranked{endpoint, mac.Sum(nil)})
	}
	slices.SortFunc(list, func(a, b ranked) int { return strings.Compare(string(a.key), string(b.key)) })
	out := make([]PublicEndpoint, len(list))
	for index := range list {
		out[index] = list[index].endpoint
	}
	return out
}

// chooseLanes picks the relays scope uses now: the first ranked ones of each
// kind that are neither down nor jammed (a jammed one only when nothing else
// is left), then those members announced.
func (public *publicTransport) chooseLanes(active []PublicEndpoint, hints []laneHint, scope RendezvousScope, now time.Time) []PublicEndpoint {
	var chosen []PublicEndpoint
	taken := map[string]bool{}
	slots := map[PublicKind]int{PublicNostr: publicNostrSlots, PublicMQTT: publicMQTTSlots}
	ranked := rankLanes(active, scope)
	for pass := range 2 {
		for _, endpoint := range ranked {
			if slots[endpoint.Kind] == 0 || taken[endpoint.ID] || public.down(endpoint.ID, now) || public.isJammed(endpoint.ID, now) != (pass == 1) {
				continue
			}
			slots[endpoint.Kind]--
			chosen = append(chosen, endpoint)
			taken[endpoint.ID] = true
		}
	}
	return public.withHints(chosen, hints, now)
}

// withHints adds to chosen the announced relays this device may use.
func (public *publicTransport) withHints(chosen []PublicEndpoint, hints []laneHint, now time.Time) []PublicEndpoint {
	chosen = slices.Clone(chosen)
	taken := map[string]bool{}
	for _, endpoint := range chosen {
		taken[string(endpoint.Kind)+" "+endpoint.Address] = true
	}
	extra := 0
	for _, hint := range hints {
		key := string(hint.kind) + " " + hint.address
		if extra >= publicHintSlots || taken[key] {
			continue
		}
		endpoint, ok := public.catalog.hintEndpoint(hint.kind, hint.address, hint.from == "")
		if !ok || public.down(endpoint.ID, now) || public.isJammed(endpoint.ID, now) {
			continue
		}
		taken[key] = true
		chosen = append(chosen, endpoint)
		extra++
	}
	return chosen
}
