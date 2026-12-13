package mesh

import (
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Choosing public rendezvous services. Members of a network must meet on the
// same relay, while different networks should not all crowd the first relays
// of the list. Each scope ranks the active relays by a keyed hash of the
// scope's secret, so its members rank them alike and other scopes differently,
// and takes the first ones of each kind that are not down; a relay unreachable
// for a minute is skipped, so members facing the same outage move on to the
// same next relay. Members also announce the relays they use (in presence and
// in invites): a relay a member uses is joined too, so lists of different
// versions, a relay disabled on one side or custom relays still meet.
const (
	publicNostrSlots = 2
	publicMQTTSlots  = 1
	publicHintSlots  = 4               // relays joined because members use them
	publicDownAfter  = time.Minute     // failing this long without a success: skipped
	publicHintTTL    = 2 * time.Hour   // a member's announced relay is kept this long
	maxPublicHints   = 8               // per network
	maxLaneAnnounce  = 4               // relays announced in presence and invites
)

type laneHint struct {
	kind    PublicKind
	address string
	seen    time.Time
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

// noteLaneHintsLocked records the relays a member announced (current.mu held).
func (current *network) noteLaneHintsLocked(tokens []string, now time.Time) {
	if current.laneHints == nil {
		current.laneHints = make(map[string]laneHint)
	}
	for _, token := range tokens[:min(len(tokens), maxLaneAnnounce)] {
		kind, address, ok := parseLaneToken(token)
		if !ok {
			continue
		}
		key := string(kind) + " " + address
		if _, known := current.laneHints[key]; !known && len(current.laneHints) >= maxPublicHints {
			oldest := ""
			for candidate, hint := range current.laneHints {
				if oldest == "" || hint.seen.Before(current.laneHints[oldest].seen) {
					oldest = candidate
				}
			}
			delete(current.laneHints, oldest)
		}
		current.laneHints[key] = laneHint{kind: kind, address: address, seen: now}
	}
}

// laneHintsLocked: the relays members announced recently, and those of the
// invite this device is joining with.
func (current *network) laneHintsLocked(now time.Time) []laneHint {
	// the invite's relays are kept like a member's announcement: the invite
	// is gone once the join completes, the issuer is still met there
	if current.membershipState.Invite != "" {
		if invite, err := ParseInvite(current.membershipState.Invite); err == nil && len(invite.Lanes) != 0 {
			current.noteLaneHintsLocked(invite.Lanes, now)
		}
	}
	var hints []laneHint
	for key, hint := range current.laneHints {
		if now.Sub(hint.seen) > publicHintTTL {
			delete(current.laneHints, key)
			continue
		}
		hints = append(hints, hint)
	}
	slices.SortFunc(hints, func(a, b laneHint) int { return b.seen.Compare(a.seen) })
	return hints
}

// HintEndpoint is the endpoint for a relay a member announced, under this
// device's policy: a listed or custom endpoint as configured, else a new one
// when its kind is on, the device uses public rendezvous and its host is
// neither denied nor awaiting permission.
func (catalog *PublicCatalog) HintEndpoint(kind PublicKind, address string) (PublicEndpoint, bool) {
	catalog.mu.RLock()
	defer catalog.mu.RUnlock()
	if catalog.config.NeverPublic || catalog.config.KindsOff[kind] {
		return PublicEndpoint{}, false
	}
	for _, endpoint := range catalog.endpoints() {
		if endpoint.Kind == kind && endpoint.Address == address {
			return endpoint, endpoint.Enabled && !endpoint.Denied
		}
	}
	digest := sha256.Sum256([]byte(publicKey(kind, address)))
	endpoint := catalog.describe(PublicEndpoint{ID: fmt.Sprintf("hint-%x", digest[:12]), Kind: kind, Address: address, Status: "allowed", Enabled: true})
	host := publicEndpointHost(endpoint)
	for _, listed := range catalog.listed {
		if listed.Status == "needs_permission" && publicEndpointHost(listed) == host {
			return PublicEndpoint{}, false
		}
	}
	return endpoint, endpoint.Enabled && !endpoint.Denied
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
// kind that are not down, then those members announced.
func (public *publicTransport) chooseLanes(active []PublicEndpoint, hints []laneHint, scope RendezvousScope, now time.Time) []PublicEndpoint {
	var chosen []PublicEndpoint
	taken := map[string]bool{}
	slots := map[PublicKind]int{PublicNostr: publicNostrSlots, PublicMQTT: publicMQTTSlots}
	for _, endpoint := range rankLanes(active, scope) {
		if slots[endpoint.Kind] == 0 || public.down(endpoint.ID, now) {
			continue
		}
		slots[endpoint.Kind]--
		chosen = append(chosen, endpoint)
		taken[string(endpoint.Kind)+" "+endpoint.Address] = true
	}
	extra := 0
	for _, hint := range hints {
		key := string(hint.kind) + " " + hint.address
		if extra >= publicHintSlots || taken[key] {
			continue
		}
		endpoint, ok := public.catalog.HintEndpoint(hint.kind, hint.address)
		if !ok || public.down(endpoint.ID, now) {
			continue
		}
		taken[key] = true
		chosen = append(chosen, endpoint)
		extra++
	}
	return chosen
}
