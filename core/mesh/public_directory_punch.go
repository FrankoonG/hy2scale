package mesh

import (
	"context"
	"crypto/ecdh"
	"crypto/sha512"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"
)

type directoryPunchRoute struct {
	network *network
	peer    DeviceID
	scope   DHTScope
}

func (manager *Manager) directoryPunchRoutes(public *publicTransport, now time.Time) []directoryPunchRoute {
	if public.dhtEndpoint() == "" {
		return nil
	}
	var routes []directoryPunchRoute
	for _, current := range manager.directoryMemberNetworks() {
		current.mu.Lock()
		if scope, ok := current.directoryScopeLocked(now); ok && current.cfg.Enabled {
			var peers []DeviceID
			for peer := range current.membership.State().Members {
				if peer != current.device && !current.nodePeerLocked(peer) {
					peers = append(peers, peer)
				}
			}
			slices.Sort(peers)
			for _, peer := range peers {
				routes = append(routes, directoryPunchRoute{current, peer, scope})
			}
		}
		current.mu.Unlock()
	}
	return routes
}

func (manager *Manager) runDirectoryPunches(ctx context.Context, public *publicTransport, directory *DHTDirectory) {
	var workers sync.WaitGroup
	defer workers.Wait()
	active := make(map[directoryPunchRoute]context.CancelFunc)
	defer func() {
		for _, stop := range active {
			stop()
		}
	}()
	finished := make(chan directoryPunchRoute, 8)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	generation := manager.addressGeneration.Load()
	for ctx.Err() == nil {
		changed := public.catalog.Changed()
		routes := manager.directoryPunchRoutes(public, directory.now())
		// the device's addresses changed: as in runDirectoryInvites
		now := manager.addressGeneration.Load()
		renew := now != generation
		generation = now
		for route, stop := range active {
			if renew || !slices.Contains(routes, route) {
				stop()
			}
		}
		for _, route := range routes {
			if len(active) >= cap(finished) {
				break
			}
			if _, exists := active[route]; exists {
				continue
			}
			current := route.network
			current.mu.Lock()
			activeScope, ok := current.directoryScopeLocked(directory.now())
			if !ok || activeScope != route.scope || !current.cfg.Enabled || current.nodePeerLocked(route.peer) {
				current.mu.Unlock()
				continue
			}
			if current.directoryMemberCtx == nil {
				current.directoryMemberCtx, current.stopDirectoryMember = context.WithCancel(current.ctx)
			}
			workerCtx, stop := context.WithCancel(current.directoryMemberCtx)
			stopRuntime := context.AfterFunc(ctx, stop)
			stopEpoch := context.AfterFunc(current.dataEpochCtx, stop)
			wire := current.dataRoomLocked()
			current.mu.Unlock()
			active[route] = stop
			workers.Go(func() {
				defer func() { finished <- route }()
				defer stop()
				defer stopRuntime()
				defer stopEpoch()
				manager.exchangeDirectoryPunch(workerCtx, public, directory, route, wire)
			})
		}
		select {
		case <-ctx.Done():
		case <-changed:
		case route := <-finished:
			delete(active, route)
		case <-ticker.C:
		}
	}
}

// directoryRoomID names the plane of the directory stream to peer.
func directoryRoomID(peer DeviceID) string { return "directory/" + string(peer) }

func (manager *Manager) exchangeDirectoryPunch(ctx context.Context, public *publicTransport, directory *DHTDirectory, route directoryPunchRoute, wire Identity) {
	current, scope := route.network, route.scope
	if wire.RoomID == (RoomID{}) {
		return
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	peerKey, ok := ParseDevice(route.peer)
	if !ok {
		return
	}
	remoteKey, err := Ed25519ToX25519Public(peerKey)
	if err != nil {
		return
	}
	scalar := sha512.Sum512(current.key.Seed())
	localKey, err := ecdh.X25519().NewPrivateKey(scalar[:32])
	clear(scalar[:])
	if err != nil {
		return
	}
	shared, err := localKey.ECDH(remoteKey)
	if err != nil {
		return
	}
	epochBinding := scope.derive("member/punch-epoch", scope.Key[:])
	secret := scope.derive("member/punch-slot/"+string(epochBinding[:]), shared)
	clear(shared)
	pair := DHTPairScope{Network: scope.Network, Epoch: scope.Epoch, Period: scope.Period, Sender: current.device, Receiver: route.peer,
		Secret: secret}
	inbound := pair
	inbound.Sender, inbound.Receiver = pair.Receiver, pair.Sender
	listener := pair.Sender < pair.Receiver
	left, right := min(pair.Sender, pair.Receiver), max(pair.Sender, pair.Receiver)
	scope.Key = GroupKey(scope.derive("member/punch-transport/"+string(left)+"/"+string(right), secret[:]))
	direct, err := manager.openDirectoryDirect(ctx, public, scope, directory.permitPrivate, listener)
	if err != nil {
		return
	}
	defer direct.close()
	stopDirect := context.AfterFunc(ctx, direct.close)
	defer stopDirect()
	roomID := directoryRoomID(route.peer)
	var server sync.WaitGroup
	if listener {
		server.Go(func() {
			direct.serve(ctx, func(room *directoryLobbyStream) {
				defer room.Close()
				manager.syncMemberPlane(ctx, current, wire, wire.RoomID, room, roomID, true)
			})
		})
		defer func() {
			cancel()
			server.Wait()
		}()
	}
	var remote []netip.AddrPort
	var nextPoll time.Time
	failures := 0
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for ctx.Err() == nil && public.dhtEndpoint() != "" {
		if now := time.Now(); !now.Before(nextPoll) {
			nextPoll = now.Add(directoryPause(12*time.Second, 4*time.Second, failures))
			direct.remap(ctx, public, directory.permitPrivate)
			operation, stop := context.WithTimeout(ctx, 10*time.Second)
			_, _ = directory.publishPair(operation, pair, current.key, packDirectoryInvite(nil, direct.addresses), sameDirectoryCandidates)
			stop()
			operation, stop = context.WithTimeout(ctx, 10*time.Second)
			record, err := directory.GetPair(operation, inbound)
			if err == nil {
				before := remote
				_, remote = unpackDirectoryInvite(directory, record.Value)
				if !slices.Equal(before, remote) && direct.recheck(ctx, public, directory.permitPrivate) {
					nextPoll = time.Now().Add(dhtChangeInterval) // as in exchangeDirectoryInvite
				}
			}
			failures = directoryFailures(failures, err)
			stop()
		}
		for _, address := range remote {
			if ctx.Err() != nil {
				break
			}
			udp := net.UDPAddrFromAddrPort(address)
			if listener {
				direct.nudge(udp)
				continue
			}
			handshake, cancel := context.WithTimeout(ctx, 3*time.Second)
			connection, err := direct.dial(handshake, udp)
			if err != nil {
				cancel()
				continue
			}
			stream, err := direct.openLobbyStream(handshake, connection, false)
			cancel()
			if err == nil {
				manager.syncMemberPlane(ctx, current, wire, wire.RoomID, stream, roomID, true)
			}
			_ = connection.CloseWithError(0, "")
			direct.mappedAt = time.Time{} // unused meanwhile: it may be gone
			break
		}
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}
}
