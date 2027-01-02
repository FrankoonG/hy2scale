package mesh

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	mathrand "math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// Choosing public rendezvous services. Members of a network must meet on the
// same relay, a device should keep few connections, and no one relay should
// see every network: a network ranks the active relays by a keyed hash of its
// id (list order does not matter; members rank alike, other networks and
// outsiders differently) and takes two among the first three Nostr relays
// that are not down (any two such choices share one), preferring those the
// device already uses for another network, and the first broker. A relay
// failing for a minute (for 10 seconds while a network has none of its relays
// connected) is down: it is skipped (members facing the same
// outage move on to the same next relay) and, while a network would choose
// it or take it in turn, probed again every 5-7 minutes for an hour and then
// after up to 30-45, and soon when some relay connects
// again after failures (the network came back); a relay that requires
// authentication is left for hours; one given up after 10 seconds is probed
// every 10-15 seconds at first while others connect, as members that never
// lost it are still there; when every relay of a kind is down, the
// best ranked are used anyway, and while no relay connects the others are
// probed every 10 seconds to a minute (the best ranked may be the very ones
// this device's network cannot reach). Every scope is carried on the chosen
// relays (one connection each, see public_hub.go). Members also announce the
// relays they use (signed, in presence) and invites carry the issuer's: an
// announced relay is joined too when it is exactly one this device lists (a
// list of another version, a relay disabled on one side). The relays of the
// invite this device joined with are joined whatever their host (the user
// chose that invite), and stay so while members keep announcing them.
//
// Two choices share a relay only while the same relays are down for both
// sides. One that refuses a single device, or is silent in one network, sets
// them apart, and what members announce is heard only where they meet. So
// whoever finds nobody where it should takes one relay more, each of the
// others in turn (laneTurn: a network that misses a member, a node waiting
// for calls); a caller, who is there for seconds, takes them one after the
// other and keeps them (SignalGroup.Widen). One of two sides with a relay in
// common stays on it or has it next, so they meet within a round.
const (
	publicNostrSlots = 2
	publicMQTTSlots  = 1
	publicHintSlots  = 2                // relays joined because members use them
	publicDownAfter  = time.Minute      // failing this long without a success: down
	publicAloneAfter = 10 * time.Second // ...this long when the network has no relay connected
	publicHintTTL    = 30 * time.Minute // a member's announced relay is kept this long
	maxPublicHints   = 8                // per network
	maxLaneAnnounce  = 4                // relays announced in presence and invites

	publicProbeFirst = 5 * time.Minute // a down relay is probed after this (plus jitter)
	publicProbeMax   = 30 * time.Minute
	publicProbeQuick = time.Hour        // ...and that often until it has been failing this long, then at a doubling interval
	publicWantedFor  = 2 * time.Minute  // a relay a network chose (were it up) this recently is probed
	publicUnusable   = 6 * time.Hour    // a relay requiring authentication is left this long
	publicRefusing   = 30 * time.Minute // one that refused this device's events: it may have been its own trouble
	publicProbeSoon  = 20 * time.Second // after the network came back
	publicDialSoon   = 2 * time.Second  // ...those rooms wait for
	publicDialAgain  = 30 * time.Second // ...at most this often

	publicEarlyProbe = 10 * time.Second // one given up early is probed this often (plus jitter)...
	publicEarlyFor   = 3 * time.Minute  // ...until it has been failing this long

	publicAloneProbe    = 10 * time.Second // while no relay is connected one is probed after this (plus jitter)...
	publicAloneProbeMax = time.Minute      // ...doubling up to this
	// while someone waits for one (AwaitPublic) it does not double for
	// publicEarlyFor after a relay failed, and only to this for publicAwaitedFor
	publicAwaitedProbe = 20 * time.Second
	publicAwaitedFor   = 10 * time.Minute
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
	if !anyHost {
		// a member may only point at a relay this device lists, exactly
		// (not another port or path on a listed host)
		return PublicEndpoint{}, false
	}
	digest := sha256.Sum256([]byte(publicKey(kind, address)))
	endpoint := catalog.describe(PublicEndpoint{ID: fmt.Sprintf("hint-%x", digest[:12]), Kind: kind, Address: address, Status: "allowed", Enabled: true})
	host := publicEndpointHost(endpoint)
	if !publicHintHostOK(host) || !endpoint.Enabled || endpoint.Denied {
		return PublicEndpoint{}, false
	}
	usable := false
	for _, listed := range endpoints {
		if listed.Kind != kind {
			continue
		}
		if publicEndpointHost(listed) == host && (catalog.locked(listed) || listed.Status == "needs_permission") {
			return PublicEndpoint{}, false
		}
		usable = usable || !catalog.locked(listed)
	}
	// a kind none of whose endpoints may be used here (all locked) is never
	// reached through a hint
	if !usable {
		return PublicEndpoint{}, false
	}
	return endpoint, true
}

// laneFailure: a relay failing since since; once down (failing for
// publicDownAfter, or early) it is probed at retryAt.
type laneFailure struct {
	endpoint PublicEndpoint
	since    time.Time
	retryAt  time.Time
	backoff  time.Duration
	probing  bool
	aloneAt  time.Time     // probed at while no relay is connected...
	alone    time.Duration // ...after this long
	early    bool          // down before publicDownAfter: a network had no relay connected
	unusable bool          // it connects, but is no use to this device: until retryAt a connection clears nothing
}

func (failure *laneFailure) down(now time.Time) bool {
	return failure.early || now.Sub(failure.since) >= publicDownAfter
}

func probeDelay(backoff time.Duration) time.Duration {
	return backoff + mathrand.N(backoff/2)
}

// recent: given up early, and failing for less than publicEarlyFor. The other
// members may still be on it, so it is probed often.
func (failure *laneFailure) recent(now time.Time) bool {
	return failure.early && now.Sub(failure.since) < publicEarlyFor
}

// probeAgain sets when a down relay is probed next, after an attempt that
// began at began failed.
func (failure *laneFailure) probeAgain(began, now time.Time) {
	if failure.recent(now) {
		failure.retryAt = began.Add(probeDelay(publicEarlyProbe))
		return
	}
	failure.backoff = min(max(2*failure.backoff, publicProbeFirst), publicProbeMax)
	if now.Sub(failure.since) < publicProbeQuick {
		failure.backoff = publicProbeFirst
	}
	failure.retryAt = now.Add(probeDelay(failure.backoff))
}

// noteLaneResult records a connection to a relay attempted at began. A success
// clears the relay and, when others are down, has them probed soon: the
// network came back. Those given up early are probed at once: another member
// may never have left them.
func (public *publicTransport) noteLaneResult(endpoint PublicEndpoint, ok bool, began, now time.Time) {
	public.mu.Lock()
	defer public.mu.Unlock()
	if public.failing == nil {
		public.failing = make(map[string]*laneFailure)
	}
	failure := public.failing[endpoint.ID]
	if ok {
		if failure == nil || !failure.unusable || !now.Before(failure.retryAt) {
			delete(public.failing, endpoint.ID)
		}
		for _, other := range public.failing {
			other.aloneAt, other.alone = time.Time{}, 0
			if other.probing || other.unusable || !other.down(now) {
				continue
			}
			other.retryAt = now
			if now.Sub(other.since) >= publicDownAfter {
				other.retryAt = now.Add(mathrand.N(publicProbeSoon))
			}
		}
		return
	}
	if failure == nil {
		public.failing[endpoint.ID] = &laneFailure{endpoint: endpoint, since: began}
		return
	}
	failure.endpoint = endpoint
	if failure.down(now) && failure.retryAt.IsZero() {
		failure.probeAgain(began, now)
	}
}

// noteReached: a relay took a subscription. Those who wait for one are told
// (Manager.PublicReached); when it had failed before, the network may have
// come back: those that rooms wait for are dialled soon as well, but not
// again for publicDialAgain, as a relay may come and go.
func (public *publicTransport) noteReached(id string) {
	now := time.Now()
	public.mu.Lock()
	public.reached = now
	if public.reachedNext != nil {
		close(public.reachedNext)
		public.reachedNext = nil
	}
	var hubs []*laneHub
	if public.failing[id] != nil && now.Sub(public.dialled) >= publicDialAgain {
		public.dialled = now
		hubs = slices.Collect(maps.Values(public.hubs))
	}
	public.mu.Unlock()
	for _, hub := range hubs {
		if hub.ctx.Err() == nil && hub.missed() {
			time.AfterFunc(mathrand.N(publicDialSoon), hub.dialSoon)
		}
	}
}

// PublicReached tells when a public relay last took a subscription.
func (manager *Manager) PublicReached() time.Time {
	public := manager.publicLanes.Load()
	if public == nil {
		return time.Time{}
	}
	public.mu.Lock()
	defer public.mu.Unlock()
	return public.reached
}

// AwaitPublic gives a channel closed the next time a public relay takes a
// subscription (nil: public services are off). While someone waits, relays
// that failed lately are probed more often.
func (manager *Manager) AwaitPublic() <-chan struct{} {
	public := manager.publicLanes.Load()
	if public == nil {
		return nil
	}
	public.mu.Lock()
	defer public.mu.Unlock()
	if public.reachedNext == nil {
		public.reachedNext = make(chan struct{})
	}
	return public.reachedNext
}

// awaitedLocked: someone waits for a relay, and this one has not been failing
// for long (public.mu held).
func (public *publicTransport) awaitedLocked(failure *laneFailure, now time.Time) bool {
	return public.reachedNext != nil && now.Sub(failure.since) < publicAwaitedFor
}

// noteUnreached: a network carried on chosen, own among them ranked by this
// device. With none of them connected and taking events its members cannot be
// met: those of own
// failing for publicAloneAfter are down now, and the next ranked are taken.
func (public *publicTransport) noteUnreached(own, chosen []PublicEndpoint, now time.Time) {
	for _, endpoint := range chosen {
		public.mu.Lock()
		hub := public.hubs[endpoint.ID]
		public.mu.Unlock()
		if hub != nil && hub.useful() {
			return
		}
	}
	public.mu.Lock()
	defer public.mu.Unlock()
	for _, endpoint := range own {
		if failure := public.failing[endpoint.ID]; failure != nil && now.Sub(failure.since) >= publicAloneAfter {
			failure.early = true
		}
	}
}

// down: failing for publicDownAfter (or early), not probed back yet.
func (public *publicTransport) down(id string, now time.Time) bool {
	public.mu.Lock()
	defer public.mu.Unlock()
	failure := public.failing[id]
	return failure != nil && failure.down(now)
}

// probeDown probes the down relays due for it (run every few seconds): a
// connection and a subscription on a throwaway topic. Only a relay some
// network would choose if it were up is probed (no periodic connections to
// relays nothing needs). Rooms stay where they are meanwhile; a relay that
// answers is chosen again. While no relay is connected, the device is offline
// or reaches only some of them: those no hub dials already are probed at a
// growing interval, and the first connection has them all probed (see
// noteLaneResult).
func (public *publicTransport) probeDown(now time.Time) {
	connected := public.connected()
	public.mu.Lock()
	var due []*laneFailure
	for id, failure := range public.failing {
		if failure.unusable && strings.HasPrefix(id, "hint-") && public.hubs[id] == nil && !now.Before(failure.retryAt) {
			delete(public.failing, id) // kept past its hub (see laneHub.forget)
			continue
		}
		if !failure.down(now) || failure.probing || now.Sub(public.wanted[id]) > publicWantedFor {
			continue
		}
		if !connected {
			// a hub idle for a while has ended, and stays listed
			hub := public.hubs[id]
			free := hub == nil || hub.ctx.Err() != nil || public.awaitedLocked(failure, now) && hub.resting()
			if free && !failure.unusable && !now.Before(failure.aloneAt) {
				failure.probing = true
				due = append(due, failure)
			}
			continue
		}
		if failure.retryAt.IsZero() {
			failure.probeAgain(now, now)
		}
		if !now.Before(failure.retryAt) {
			failure.probing = true
			due = append(due, failure)
		}
	}
	public.mu.Unlock()
	for _, failure := range due {
		go public.probe(failure)
	}
}

// connected: some relay is connected and takes this device's events.
func (public *publicTransport) connected() bool {
	public.mu.Lock()
	hubs := slices.Collect(maps.Values(public.hubs))
	public.mu.Unlock()
	return slices.ContainsFunc(hubs, (*laneHub).useful)
}

func (public *publicTransport) probe(failure *laneFailure) {
	endpoint, began := failure.endpoint, time.Now()
	err := func() error {
		lane, err := public.laneFor(endpoint)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(public.ctx, hubOpenTimeout)
		defer cancel()
		conn, err := ConnectLane(ctx, lane)
		if err != nil {
			return err
		}
		defer conn.Close()
		var topic [32]byte
		rand.Read(topic[:])
		return conn.Watch(ctx, []string{publicTopicName(topic)})
	}()
	now := time.Now()
	if err == nil {
		public.noteReached(endpoint.ID)
		public.noteLaneResult(endpoint, true, now, now)
		return
	}
	if errors.Is(err, ErrNostrAuthRequired) {
		public.noteUnusable(endpoint, publicUnusable, now)
		return
	}
	public.mu.Lock()
	defer public.mu.Unlock()
	failure.probing = false
	failure.probeAgain(began, now)
	most := publicAloneProbeMax
	if public.awaitedLocked(failure, now) {
		most = publicAwaitedProbe
		if now.Sub(failure.since) < publicEarlyFor {
			most = publicAloneProbe
		}
	}
	failure.alone = min(max(2*failure.alone, publicAloneProbe), most)
	failure.aloneAt = now.Add(probeDelay(failure.alone))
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

// chooseLanes picks the relays scope uses now. Of each kind it takes its
// slots (two Nostr relays, one broker) among the first slots+1 ranked ones
// that are not down, those this device already uses for another network
// first: any two members' choices of two among the same three share a relay,
// and a device in several networks keeps fewer connections. When all of a
// kind are down, the first ranked are taken anyway. Then the relays members
// announced.
func (public *publicTransport) chooseLanes(active []PublicEndpoint, hints []laneHint, scope RendezvousScope, now time.Time) []PublicEndpoint {
	var chosen []PublicEndpoint
	ranked := rankLanes(active, scope)
	for _, kind := range []PublicKind{PublicNostr, PublicMQTT} {
		slots := publicNostrSlots
		if kind == PublicMQTT {
			slots = publicMQTTSlots
		}
		var candidates, fallback []PublicEndpoint
		for _, endpoint := range ranked {
			if endpoint.Kind != kind {
				continue
			}
			public.noteWanted(endpoint.ID, now) // may be chosen or have its turn (laneTurn) were it up: worth probing
			if !public.down(endpoint.ID, now) && len(candidates) < slots+1 {
				candidates = append(candidates, endpoint)
			}
			if len(fallback) < slots {
				fallback = append(fallback, endpoint)
			}
		}
		if len(candidates) == 0 {
			chosen = append(chosen, fallback...)
			continue
		}
		if slots > 1 {
			// a broker is a single slot: the first ranked, as every member
			slices.SortStableFunc(candidates, func(a, b PublicEndpoint) int {
				return boolOrder(public.inUse(b.ID)) - boolOrder(public.inUse(a.ID))
			})
		}
		chosen = append(chosen, candidates[:min(slots, len(candidates))]...)
	}
	return public.withHints(chosen, hints, now)
}

func (public *publicTransport) noteWanted(id string, now time.Time) {
	public.mu.Lock()
	defer public.mu.Unlock()
	if public.wanted == nil {
		public.wanted = make(map[string]time.Time)
	}
	public.wanted[id] = now
}

// noteUnusable: the relay refuses what this device needs (it requires
// authentication, takes none of its events): down, not probed for away.
func (public *publicTransport) noteUnusable(endpoint PublicEndpoint, away time.Duration, now time.Time) {
	public.mu.Lock()
	defer public.mu.Unlock()
	if public.failing == nil {
		public.failing = make(map[string]*laneFailure)
	}
	public.failing[endpoint.ID] = &laneFailure{endpoint: endpoint, since: now.Add(-publicDownAfter),
		backoff: publicProbeMax, retryAt: now.Add(away), unusable: true}
}

// inUse: this device has a live connection carrying rooms to the relay.
func (public *publicTransport) inUse(id string) bool {
	public.mu.Lock()
	hub := public.hubs[id]
	public.mu.Unlock()
	if hub == nil || hub.ctx.Err() != nil {
		return false
	}
	hub.mu.Lock()
	defer hub.mu.Unlock()
	return len(hub.rooms) != 0
}

// spareLanes: the relays that are not down and not among chosen, those this
// device is on already first, then as scope ranks them.
func (public *publicTransport) spareLanes(active, chosen []PublicEndpoint, scope RendezvousScope, now time.Time) []PublicEndpoint {
	spare := slices.DeleteFunc(rankLanes(active, scope), func(endpoint PublicEndpoint) bool {
		return public.down(endpoint.ID, now) ||
			slices.ContainsFunc(chosen, func(other PublicEndpoint) bool { return other.ID == endpoint.ID })
	})
	slices.SortStableFunc(spare, func(a, b PublicEndpoint) int {
		return boolOrder(public.inUse(b.ID)) - boolOrder(public.inUse(a.ID))
	})
	return spare
}

// downLanes: the relays that are down, as scope ranks them; not those of no
// use to this device.
func (public *publicTransport) downLanes(active, chosen []PublicEndpoint, scope RendezvousScope, now time.Time) []PublicEndpoint {
	return slices.DeleteFunc(rankLanes(active, scope), func(endpoint PublicEndpoint) bool {
		if slices.ContainsFunc(chosen, func(other PublicEndpoint) bool { return other.ID == endpoint.ID }) {
			return true
		}
		public.mu.Lock()
		defer public.mu.Unlock()
		failure := public.failing[endpoint.ID]
		return failure == nil || !failure.down(now) || failure.unusable
	})
}

// laneTurn takes one of the spare relays after the other while someone is
// missed: quickly the first time round, a few an hour later on, as whoever is
// missed is mostly just off and comes back at any time. Once two sides meet,
// each hears which relays the other uses and joins those (withHints).
type laneTurn struct {
	began time.Time // someone was missed first
	from  time.Time // turns begin (zero: nobody is missed)
	met   time.Time // nobody is missed since (zero: someone is)
	id    string    // the relay whose turn it is
	until time.Time
	had   []string // those that had theirs this time round
	again bool     // the first round is over
}

const (
	laneTurnAfter = 45 * time.Second // someone on the same relays is met long before
	laneTurnQuick = 50 * time.Second // up to half as long again, by chance, as the next two; the relay left closes before the next is
	laneTurnSoon  = 3 * time.Minute  // ...for laneTurnFor
	laneTurnLater = 10 * time.Minute
	laneTurnFor   = time.Hour
	laneTurnMet   = 90 * time.Second // those just met are still to tell their relays
	laneTurnReset = time.Hour        // all there for this long: quickly again the next time
)

// take: the spare relay to use now, if any.
func (turn *laneTurn) take(spare []PublicEndpoint, missed bool, now time.Time) []PublicEndpoint {
	if missed {
		turn.met = time.Time{}
		if turn.from.IsZero() {
			turn.from = now.Add(probeDelay(laneTurnAfter))
		}
		if turn.began.IsZero() {
			turn.began = now
		}
	} else {
		turn.from = time.Time{}
		if turn.met.IsZero() {
			turn.met = now
		}
		if now.Sub(turn.met) >= laneTurnReset {
			turn.had, turn.again, turn.began = nil, false, time.Time{}
		}
	}
	index := slices.IndexFunc(spare, func(endpoint PublicEndpoint) bool { return endpoint.ID == turn.id })
	if index >= 0 && (now.Before(turn.until) || !missed && now.Sub(turn.met) < laneTurnMet) {
		return spare[index : index+1]
	}
	if !missed || now.Before(turn.from) || len(spare) == 0 {
		return nil
	}
	index = slices.IndexFunc(spare, func(endpoint PublicEndpoint) bool { return !slices.Contains(turn.had, endpoint.ID) })
	if index < 0 {
		turn.had, turn.again = nil, true
		// (not the same one twice, when there is another)
		index = max(0, slices.IndexFunc(spare, func(endpoint PublicEndpoint) bool { return endpoint.ID != turn.id }))
	}
	turn.id = spare[index].ID
	turn.had = append(turn.had, turn.id)
	wait := laneTurnQuick
	if now.Sub(turn.began) >= laneTurnFor {
		wait = laneTurnLater
	} else if turn.again {
		wait = laneTurnSoon
	}
	turn.until = now.Add(probeDelay(wait))
	return spare[index : index+1]
}

// missesLocked: this device waits to be let in, or some member is reached
// over no path and met in no lobby.
func (current *network) missesLocked(now time.Time) bool {
	if current.membership == nil {
		return false
	}
	state := current.membership.State()
	if !state.HasMember(current.device) {
		return true
	}
	link := current.linkLocked()
	for device := range state.Members {
		if device == current.device || current.nodePeerLocked(device) || link != nil && link.reachableLocked(device) {
			continue
		}
		if at, met := current.lobbyLive[device]; !met || now.Sub(at) >= lobbyMet {
			return true
		}
	}
	return false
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
		if !ok || public.down(endpoint.ID, now) {
			continue
		}
		taken[key] = true
		chosen = append(chosen, endpoint)
		extra++
	}
	return chosen
}
