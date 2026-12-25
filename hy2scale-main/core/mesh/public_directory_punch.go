package mesh

import (
	"context"
	"crypto/ecdh"
	"crypto/sha512"
	"math/rand/v2"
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
	for ctx.Err() == nil {
		changed := public.catalog.Changed()
		routes := manager.directoryPunchRoutes(public, directory.now())
		for route, stop := range active {
			if !slices.Contains(routes, route) {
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
	roomID := "directory/" + string(route.peer)
	var server sync.WaitGroup
	if listener {
		server.Go(func() {
			for ctx.Err() == nil {
				connection, err := direct.listener.Accept(ctx)
				if err != nil {
					return
				}
				handshake, cancel := context.WithTimeout(ctx, 5*time.Second)
				stream, err := openDirectoryLobbyStream(handshake, connection, true)
				cancel()
				if err == nil {
					manager.syncMemberPlane(ctx, current, wire, wire.RoomID, stream, roomID, true)
				}
				_ = connection.CloseWithError(0, "")
			}
		})
		defer func() {
			cancel()
			server.Wait()
		}()
	}
	var remote []netip.AddrPort
	var nextPoll time.Time
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for ctx.Err() == nil && public.dhtEndpoint() != "" {
		if now := time.Now(); !now.Before(nextPoll) {
			nextPoll = now.Add(12*time.Second + rand.N(4*time.Second))
			operation, stop := context.WithTimeout(ctx, 10*time.Second)
			_, _ = directory.PublishPair(operation, pair, current.key, packDirectoryInvite(nil, direct.addresses))
			stop()
			operation, stop = context.WithTimeout(ctx, 10*time.Second)
			if record, err := directory.GetPair(operation, inbound); err == nil {
				_, remote = unpackDirectoryInvite(directory, record.Value)
			}
			stop()
		}
		for _, address := range remote {
			if ctx.Err() != nil {
				break
			}
			udp := net.UDPAddrFromAddrPort(address)
			if listener {
				_, _ = direct.transport.WriteTo([]byte{0}, udp)
				continue
			}
			handshake, cancel := context.WithTimeout(ctx, 3*time.Second)
			connection, err := direct.transport.Dial(handshake, udp, direct.tls, direct.quic)
			if err != nil {
				cancel()
				continue
			}
			stream, err := openDirectoryLobbyStream(handshake, connection, false)
			cancel()
			if err == nil {
				manager.syncMemberPlane(ctx, current, wire, wire.RoomID, stream, roomID, true)
			}
			_ = connection.CloseWithError(0, "")
			break
		}
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}
}
