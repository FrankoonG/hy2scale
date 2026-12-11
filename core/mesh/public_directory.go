package mesh

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"net/netip"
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
		if time.Now().Before(nextProbe) || !manager.needsPublicDirectory() {
			continue
		}
		id := public.dhtEndpoint()
		if id == "" {
			continue
		}
		nextProbe = time.Now().Add(5*time.Minute + rand.N(time.Minute))
		probeCtx, stop := context.WithTimeout(ctx, 15*time.Second)
		loaded := make(chan struct{})
		go manager.watchPublicDirectory(probeCtx, stop, changed, loaded)
		start := time.Now()
		var err error
		var list SignedPublicDenyList
		readDenyList := len(public.catalog.options.DenyListKey) == ed25519.PublicKeySize
		if directory == nil && probeCtx.Err() == nil {
			directory, err = NewDHTDirectory(options)
			public.directory.Store(directory)
		}
		if directory != nil && probeCtx.Err() == nil {
			directory.AddBootstrap(manager.inviteDHTBootstrap()...)
			if readDenyList {
				list, err = public.fetchDenyList(probeCtx, directory)
				if errors.Is(err, ErrDHTNotFound) {
					readDenyList = false
					err = nil
				}
			} else {
				err = directory.Refresh(probeCtx)
			}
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
			if err == nil && readDenyList {
				err = public.catalog.ApplyDenyList(list)
			}
			if err == nil || errors.Is(err, ErrPublicDenyStale) {
				stamp, latency := time.Now(), time.Since(start).Milliseconds()
				public.catalog.SetHealth(id, &PublicHealth{LastOK: &stamp, LatencyMS: &latency})
			} else {
				public.catalog.SetHealth(id, &PublicHealth{Error: "directory unavailable or invalid signed list"})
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

func (public *publicTransport) fetchDenyList(ctx context.Context, directory *DHTDirectory) (SignedPublicDenyList, error) {
	var list SignedPublicDenyList
	record, err := directory.GetMutable(ctx, DHTLocator(public.catalog.options.DenyListKey), nil)
	if err != nil {
		return list, err
	}
	err = json.Unmarshal(record.Value, &list)
	return list, err
}
