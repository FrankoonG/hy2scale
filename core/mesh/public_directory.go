package mesh

import (
	"context"
	"crypto/ed25519"
	"errors"
	"math/rand/v2"
	"net/netip"
	"slices"
	"time"
)

// Directory stores small authenticated records without carrying real-time frames.
type Directory interface {
	Get(context.Context, DHTScope, DHTLocator) (DHTRecord, error)
	Publish(context.Context, DHTScope, ed25519.PrivateKey, []byte) (int, error)
}

var _ Directory = (*DHTDirectory)(nil)

func (manager *Manager) needsPublicDirectory() bool {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	for _, current := range manager.networks {
		current.mu.Lock()
		needed := len(current.publicScopesLocked(current.rendezvousScopesLocked(time.Now()))) != 0
		current.mu.Unlock()
		if needed {
			return true
		}
	}
	return false
}

func (public *publicTransport) dhtEndpoint() string {
	for _, endpoint := range public.catalog.ActiveEndpoints() {
		if endpoint.Kind == PublicDHT {
			return endpoint.ID
		}
	}
	return ""
}

func (manager *Manager) runPublicDirectory(ctx context.Context, public *publicTransport, options DHTOptions) {
	var directory *DHTDirectory
	var invitesDone chan struct{}
	var punchesDone chan struct{}
	defer func() {
		if invitesDone != nil {
			<-invitesDone
		}
		if punchesDone != nil {
			<-punchesDone
		}
		if directory != nil {
			public.directory.Store(nil)
			_ = directory.Close()
		}
	}()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var nextProbe time.Time
	var retry time.Duration // after refreshes without an answer
	var memberCursor uint64
	for ctx.Err() == nil {
		changed := public.catalog.Changed()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-changed:
			continue
		}
		if time.Now().Before(nextProbe) && !public.walkAgain.Load() || !manager.needsPublicDirectory() {
			continue
		}
		id := public.dhtEndpoint()
		if id == "" {
			continue
		}
		if public.walkAgain.Swap(false) {
			retry = 0
		}
		nextProbe = time.Now().Add(directoryRefresh + rand.N(time.Minute))
		probeCtx, stop := context.WithTimeout(ctx, 15*time.Second)
		loaded := make(chan struct{})
		go manager.watchPublicDirectory(probeCtx, stop, changed, loaded)
		start := time.Now()
		var err error
		if directory == nil && probeCtx.Err() == nil {
			directory, err = NewDHTDirectory(options)
			public.directory.Store(directory)
		}
		if directory != nil && probeCtx.Err() == nil {
			directory.AddBootstrap(public.catalog.DHTRouters()...)
			directory.AddBootstrap(manager.inviteDHTBootstrap()...)
			err = directory.Refresh(probeCtx)
		}
		close(loaded)
		active := !errors.Is(probeCtx.Err(), context.Canceled) && manager.publicLanes.Load() == public && manager.needsPublicDirectory()
		select {
		case <-changed:
			active = false
		default:
		}
		stop()
		if active && ctx.Err() == nil {
			if err == nil {
				stamp, latency := time.Now(), time.Since(start).Milliseconds()
				public.catalog.SetHealth(id, &PublicHealth{LastOK: &stamp, LatencyMS: &latency})
				public.noteReason(PublicEndpoint{ID: id, Kind: PublicDHT}, "", stamp)
				retry = 0
			} else {
				public.catalog.SetHealth(id, &PublicHealth{Error: "directory unavailable"})
				public.noteReason(PublicEndpoint{ID: id, Kind: PublicDHT}, err.Error(), time.Now())
				retry = min(max(2*retry, directoryRetry), directoryRefresh)
				nextProbe = time.Now().Add(retry + rand.N(retry/4))
			}
		}
		if active && directory != nil && public.dhtEndpoint() != "" {
			if invitesDone == nil {
				invitesDone = make(chan struct{})
				go func() {
					defer close(invitesDone)
					manager.runDirectoryInvites(ctx, public, directory)
				}()
			}
			if punchesDone == nil {
				punchesDone = make(chan struct{})
				go func() {
					defer close(punchesDone)
					manager.runDirectoryPunches(ctx, public, directory)
				}()
			}
			memberCtx, stopMember := context.WithTimeout(ctx, 25*time.Second)
			finished := make(chan struct{})
			go manager.watchPublicDirectory(memberCtx, stopMember, public.catalog.Changed(), finished)
			manager.pollDirectoryMember(memberCtx, public, directory, memberCursor)
			memberCursor++
			close(finished)
			stopMember()
		}
		if directory != nil && ctx.Err() == nil {
			_ = directory.SaveRoutingTable()
		}
	}
}

// NetworkChanged tells the manager that the device's addresses changed: what it
// published of them on the DHT is replaced, from new sockets. It notices a
// change by itself within some seconds. Each starts every exchange anew, so
// two are taken at once (a network that goes and one that comes) and further
// ones in a row together, addressSpacing apart.
func (manager *Manager) NetworkChanged() {
	manager.addressMu.Lock()
	defer manager.addressMu.Unlock()
	if manager.addressPending {
		return
	}
	count := func() {
		now := time.Now()
		if manager.addressNext.Before(now) {
			manager.addressNext = now
		}
		manager.addressNext = manager.addressNext.Add(addressSpacing)
		manager.addressPending = false
		if public := manager.publicLanes.Load(); public != nil {
			if directory := public.directory.Load(); directory != nil {
				_ = directory.Rebind()
			}
			public.networkChanged()
		}
		manager.addressGeneration.Add(1)
	}
	wait := time.Until(manager.addressNext.Add(-addressSpacing))
	if wait <= 0 {
		count()
		return
	}
	manager.addressPending = true
	time.AfterFunc(wait, func() {
		manager.addressMu.Lock()
		defer manager.addressMu.Unlock()
		count()
	})
}

const (
	addressSpacing   = 30 * time.Second
	directoryRefresh = 5 * time.Minute  // between refreshes of the DHT's contacts (plus jitter)
	directoryRetry   = 30 * time.Second // after one without an answer, doubling up to directoryRefresh
)

// watchAddresses calls NetworkChanged when the interface addresses a
// directory exchange publishes are others than before, once they have
// settled. Addresses that were all gone count as changed even when the same
// come back: the network behind them may be another. It looks only while some
// public service is in use.
func (manager *Manager) watchAddresses(ctx context.Context, public *publicTransport) {
	addresses := func() []netip.Addr {
		return directoryHostAddresses(manager, false)
	}
	settled, last := addresses(), []netip.Addr(nil)
	gone := false
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if !public.inUseAtAll() {
			continue
		}
		now := addresses()
		if len(now) == 0 {
			gone, last = true, nil
			continue
		}
		if slices.Equal(now, last) && (gone || !slices.Equal(now, settled)) {
			settled, gone = now, false
			manager.NetworkChanged()
		}
		last = now
	}
}

func (manager *Manager) inviteDHTBootstrap() []netip.AddrPort {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	var bootstrap []netip.AddrPort
	for _, current := range manager.networks {
		current.mu.Lock()
		if pending := current.membershipState.PendingJoin; pending != nil && current.publicEnabledLocked() &&
			current.lobbyEnabledLocked() && pending.Invite.ValidAt(time.Now().UnixMilli()) {
			bootstrap = append(bootstrap, pending.Invite.DHTBootstrap...)
		}
		current.mu.Unlock()
		if len(bootstrap) >= dhtSeedLimit {
			return bootstrap[:dhtSeedLimit]
		}
	}
	return bootstrap
}

const dhtInviteLimit = 4

func validDHTBootstrap(addresses []netip.AddrPort) bool {
	if len(addresses) > dhtInviteLimit {
		return false
	}
	for index, addr := range addresses {
		if !validDHTContact(addr) || index > 0 && addresses[index-1].Compare(addr) >= 0 {
			return false
		}
	}
	return true
}

func dhtBootstrapHints(nodes []DHTNode, usable func(netip.AddrPort) bool) []netip.AddrPort {
	var addresses []netip.AddrPort
	for _, node := range nodes {
		if usable(node.Addr) {
			addresses = append(addresses, node.Addr)
			if len(addresses) == dhtInviteLimit {
				break
			}
		}
	}
	return addresses
}

func (manager *Manager) watchPublicDirectory(ctx context.Context, stop context.CancelFunc, changed, loaded <-chan struct{}) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-loaded:
			return
		case <-changed:
			stop()
			return
		case <-ticker.C:
			if !manager.needsPublicDirectory() {
				stop()
				return
			}
		}
	}
}
