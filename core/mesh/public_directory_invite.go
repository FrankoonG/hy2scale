package mesh

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	quic "github.com/apernet/quic-go"
)

type directoryInvite struct {
	invite Invite
	scope  DHTScope
	writer bool
}

func (current *network) directoryInvitesLocked(now time.Time) []directoryInvite {
	if !current.publicEnabledLocked() || !current.lobbyEnabledLocked() || current.ctx.Err() != nil {
		return nil
	}
	var result []directoryInvite
	add := func(token string, writer bool) {
		invite, secret, err := InviteAdmission(token)
		if err != nil || !invite.ValidAt(now.UnixMilli()) || writer && (invite.Issuer != current.device || current.membership.InviteSpent(invite)) {
			return
		}
		result = append(result, directoryInvite{invite: invite, writer: writer,
			scope: DHTScope{Network: invite.NetworkID, Epoch: 1, Period: DHTPeriod(now), Key: GroupKey(secret)}})
	}
	if current.membershipState.PendingJoin != nil {
		add(current.membershipState.Invite, false)
	} else if !current.membershipState.Left && current.membershipRevision == current.membershipSaved && LobbyCanAdmit(current.membership.State(), current.device) {
		for _, token := range current.membershipState.IssuedInvites {
			add(token, true)
		}
	}
	return result
}

func (item directoryInvite) slotKey(issuer bool) ed25519.PrivateKey {
	label := "admission/joiner/candidates"
	if issuer {
		label = "admission/issuer/candidates"
	}
	seed := item.scope.derive(label, item.scope.Key[:])
	defer clear(seed[:])
	return ed25519.NewKeyFromSeed(seed[:])
}

type directoryInviteRoute struct {
	current *network
	id      MembershipHash
	period  int64
	writer  bool
}

type directoryInviteWorker struct {
	stop    context.CancelFunc
	done    <-chan struct{}
	retired time.Time
}

func (manager *Manager) runDirectoryInvites(ctx context.Context, public *publicTransport, directory *DHTDirectory) {
	var workers sync.WaitGroup
	defer workers.Wait()
	active := make(map[directoryInviteRoute]directoryInviteWorker)
	defer func() {
		for _, worker := range active {
			worker.stop()
		}
	}()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	generation := manager.addressGeneration.Load()
	for ctx.Err() == nil {
		changed := public.catalog.Changed()
		now := directory.now()
		enabled := public.dhtEndpoint() != ""
		wanted := make(map[directoryInviteRoute]directoryInvite)
		if enabled {
			directory.AddBootstrap(manager.inviteDHTBootstrap()...)
			for _, current := range manager.directoryMemberNetworks() {
				current.mu.Lock()
				for _, item := range current.directoryInvitesLocked(now) {
					wanted[directoryInviteRoute{current, item.invite.ID(), item.scope.Period, item.writer}] = item
				}
				current.mu.Unlock()
			}
		}
		// the device's addresses changed: every exchange starts anew, on a new
		// socket and with the new addresses
		if now := manager.addressGeneration.Load(); now != generation {
			generation = now
			for route, worker := range active {
				worker.stop()
				delete(active, route)
			}
		}
		for route, worker := range active {
			select {
			case <-worker.done:
				delete(active, route)
				continue
			default:
			}
			if _, ok := wanted[route]; ok {
				continue
			}
			route.current.mu.Lock()
			grace := enabled && route.writer && route.period == DHTPeriod(now) && route.current.ctx.Err() == nil &&
				route.current.publicEnabledLocked() && route.current.lobbyEnabledLocked() && LobbyCanAdmit(route.current.membership.State(), route.current.device)
			route.current.mu.Unlock()
			if grace && worker.retired.IsZero() {
				worker.retired = now.Add(45 * time.Second)
				active[route] = worker
			}
			if !grace || !now.Before(worker.retired) {
				worker.stop()
				delete(active, route)
			}
		}
		for route, item := range wanted {
			if len(active) >= 8 {
				break
			}
			if _, exists := active[route]; exists {
				continue
			}
			route.current.mu.Lock()
			if !route.current.publicEnabledLocked() || !route.current.lobbyEnabledLocked() || route.current.ctx.Err() != nil {
				route.current.mu.Unlock()
				continue
			}
			if route.current.directoryMemberCtx == nil {
				route.current.directoryMemberCtx, route.current.stopDirectoryMember = context.WithCancel(route.current.ctx)
			}
			networkCtx := route.current.directoryMemberCtx
			route.current.mu.Unlock()
			workerCtx, stop := context.WithDeadline(ctx, time.UnixMilli(item.invite.ExpiresAt))
			stopNetwork := context.AfterFunc(networkCtx, stop)
			if networkCtx.Err() != nil {
				stop()
			}
			done := make(chan struct{})
			active[route] = directoryInviteWorker{stop: stop, done: done}
			workers.Go(func() {
				defer close(done)
				defer stop()
				defer stopNetwork()
				manager.exchangeDirectoryInvite(workerCtx, route.current, public, directory, item)
			})
		}
		select {
		case <-ctx.Done():
		case <-changed:
		case <-ticker.C:
		}
	}
}

// directoryInviteTimeout bounds each DHT operation of an invite exchange.
const directoryInviteTimeout = 12 * time.Second

const directoryInviteAddresses = 2 + 6*(dhtInviteLimit+directoryDirectLimit)

func packDirectoryInvite(contacts, candidates []netip.AddrPort) []byte {
	value := make([]byte, directoryInviteAddresses)
	value[0], value[1] = byte(len(contacts)), byte(len(candidates))
	for index, address := range append(append([]netip.AddrPort{}, contacts...), candidates...) {
		offset := 2 + index*6
		ip := address.Addr().As4()
		copy(value[offset:], ip[:])
		binary.BigEndian.PutUint16(value[offset+4:], address.Port())
	}
	return value
}

// sameDirectoryCandidates: two packDirectoryInvite records name the same
// candidates; the DHT contacts beside them change all the time.
func sameDirectoryCandidates(left, right []byte) bool {
	candidates := func(value []byte) []byte {
		if len(value) != directoryInviteAddresses || value[0] > dhtInviteLimit || value[1] > directoryDirectLimit {
			return nil
		}
		from := 2 + 6*int(value[0])
		return value[from : from+6*int(value[1])]
	}
	return bytes.Equal(candidates(left), candidates(right))
}

func unpackDirectoryInvite(directory *DHTDirectory, value []byte) (contacts, candidates []netip.AddrPort) {
	if len(value) != directoryInviteAddresses || value[0] > dhtInviteLimit || value[1] > directoryDirectLimit {
		return nil, nil
	}
	for index := range int(value[0]) + int(value[1]) {
		addr := dhtCompactAddr(value[2+index*6 : 8+index*6])
		if index < int(value[0]) {
			if directory.usable(addr) {
				contacts = append(contacts, addr)
			}
		} else if usablePunchAddr(addr, directory.permitPrivate) {
			candidates = append(candidates, addr)
		}
	}
	return contacts, candidates
}

// directoryPause is the time from one DHT exchange to the next: interval and
// up to spread more, up to four times that while no node answers at all.
func directoryPause(interval, spread time.Duration, failures int) time.Duration {
	return (interval + rand.N(spread)) * time.Duration(1+min(failures, 3))
}

// directoryFailures counts the reads in a row that did not get through to the
// DHT; one that did, whatever it found, ends the row. A busy directory (this
// device's own limit) tells nothing either way.
func directoryFailures(failures int, err error) int {
	switch {
	case err == nil || errors.Is(err, ErrDHTNotFound) || errors.Is(err, ErrDHTStale):
		return 0
	case errors.Is(err, ErrDHTBusy):
		return failures
	}
	return failures + 1
}

func (manager *Manager) exchangeDirectoryInvite(ctx context.Context, current *network, public *publicTransport, directory *DHTDirectory, item directoryInvite) {
	direct, err := manager.openDirectoryDirect(ctx, public, item.scope, directory.permitPrivate, item.writer)
	if err != nil {
		return
	}
	defer direct.close()
	stopDirect := context.AfterFunc(ctx, direct.close)
	defer stopDirect()
	writeKey, readKey := item.slotKey(item.writer), item.slotKey(!item.writer)
	defer clear(writeKey)
	defer clear(readKey)
	var peer DeviceID
	var writer = writeKey
	reader := ed25519.PublicKey(readKey[ed25519.SeedSize:])
	if item.writer {
		writer = current.key
	} else {
		peer = item.invite.Issuer
		reader, _ = ParseDevice(peer)
	}
	scope := AdmissionRendezvous(item.invite, [32]byte(item.scope.Key), peer)
	if item.writer {
		go manager.serveDirectoryInvite(ctx, current, direct, scope)
	}
	var remote []netip.AddrPort
	var nextRead, nextDial time.Time
	contactRead := false
	failures := 0 // reads in a row that reached no node
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for ctx.Err() == nil {
		now := time.Now()
		if !now.Before(nextRead) && public.dhtEndpoint() != "" {
			nextRead = now.Add(directoryPause(18*time.Second, 6*time.Second, failures))
			direct.remap(ctx, public, directory.permitPrivate)
			// each operation has its own time: a slow publication must not
			// leave the read none
			opCtx, stop := context.WithTimeout(ctx, directoryInviteTimeout)
			var contacts []netip.AddrPort
			if item.writer {
				for _, node := range directory.RoutingTable() {
					if len(contacts) == dhtInviteLimit {
						break
					}
					contacts = append(contacts, node.Addr)
				}
			}
			_, _ = directory.publishSignedSlot(opCtx, item.scope, writeKey, writer, packDirectoryInvite(contacts, direct.addresses), sameDirectoryCandidates)
			stop()
			opCtx, stop = context.WithTimeout(ctx, directoryInviteTimeout)
			record, err := directory.getSignedSlot(opCtx, item.scope, reader, readKey)
			stop()
			failures = directoryFailures(failures, err)
			if err == nil && ctx.Err() == nil {
				before := remote
				contacts, remote = unpackDirectoryInvite(directory, record.Value)
				if !slices.Equal(before, remote) && direct.recheck(ctx, public, directory.permitPrivate) {
					nextRead = time.Now().Add(dhtChangeInterval) // the mapping has changed: the peer needs the new one now
				}
				if !contactRead && len(contacts) != 0 {
					contactRead = true
					directory.AddBootstrap(contacts...)
					opCtx, stop = context.WithTimeout(ctx, directoryInviteTimeout)
					_ = directory.Refresh(opCtx)
					stop()
					_ = directory.SaveRoutingTable()
				}
			}
		}
		if ctx.Err() == nil && !now.Before(nextDial) {
			nextDial = now.Add(5 * time.Second)
			for _, addr := range remote {
				if err := ctx.Err(); err != nil {
					break
				}
				udp := net.UDPAddrFromAddrPort(addr)
				if item.writer {
					direct.nudge(udp)
					continue
				}
				dialCtx, stopDial := context.WithTimeout(ctx, 2*time.Second)
				connection, err := direct.dial(dialCtx, udp)
				stopDial()
				if err == nil {
					manager.useDirectoryInvite(ctx, current, direct, connection, scope, false)
					direct.mappedAt = time.Time{} // unused meanwhile: it may be gone
					break
				}
			}
		}
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}
}

func (manager *Manager) serveDirectoryInvite(ctx context.Context, current *network, direct *directoryDirect, scope RendezvousScope) {
	direct.serve(ctx, func(room *directoryLobbyStream) {
		defer room.Close()
		manager.syncLobby(ctx, current, room, scope)
	})
}

func (manager *Manager) useDirectoryInvite(ctx context.Context, current *network, direct *directoryDirect, connection *quic.Conn, scope RendezvousScope, accept bool) {
	defer connection.CloseWithError(0, "")
	if ctx.Err() != nil {
		return
	}
	handshakeCtx, stopHandshake := context.WithTimeout(ctx, 5*time.Second)
	stream, err := direct.openLobbyStream(handshakeCtx, connection, accept)
	stopHandshake()
	if err != nil {
		return
	}
	manager.syncLobby(ctx, current, stream, scope)
}
