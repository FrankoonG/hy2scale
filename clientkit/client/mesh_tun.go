package client

import (
	"context"
	"net/netip"
	"sync"
	"time"

	"github.com/FrankoonG/hy2scale/clientkit/overlay"
	"github.com/FrankoonG/hy2scale/core/mesh"
)

type meshTunRoute struct {
	v4, v6 netip.Prefix
	link   *mesh.PacketLink
}

type meshTunRoutes struct {
	manager *overlay.Manager
	routes  []meshTunRoute
}

func (tun *packetTun) offerMesh(packet []byte) bool {
	manager := tun.client.overlay.Load()
	if manager == nil {
		return false
	}
	dst := packetDestination(packet)
	if active := tun.meshLinks.Load(); active != nil && active.manager == manager {
		for _, route := range active.routes {
			if route.v4.Contains(dst) || route.v6.Contains(dst) {
				_ = route.link.WritePacket(packet)
				return true
			}
		}
	}
	return false
}

func (tun *packetTun) runMesh(ctx context.Context) {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	var readers sync.WaitGroup
	defer readers.Wait()
	running := make(map[*mesh.PacketLink]context.CancelFunc)
	defer func() {
		for _, cancel := range running {
			cancel()
		}
	}()
	for {
		manager := tun.client.overlay.Load()
		active := &meshTunRoutes{manager: manager}
		seen := make(map[*mesh.PacketLink]bool)
		if manager != nil {
			for _, network := range manager.List() {
				if !joined(network) {
					continue
				}
				link, err := manager.PacketLink(network.ID)
				if err != nil {
					continue
				}
				seen[link] = true
				active.routes = append(active.routes, meshTunRoute{network.IPv4Prefix, network.IPv6Prefix, link})
				if _, exists := running[link]; exists {
					continue
				}
				link.SetHostSources(TunAddr4, TunAddr6)
				readCtx, cancel := context.WithCancel(ctx)
				running[link] = cancel
				readers.Go(func() {
					packet := make([]byte, 65575)
					for {
						size, err := link.ReadPacket(readCtx, packet)
						if err != nil {
							return
						}
						if readCtx.Err() == nil && tun.client.overlay.Load() == manager {
							_ = tun.Write(packet[:size])
						}
					}
				})
			}
		}
		tun.meshLinks.Store(active)
		for link, cancel := range running {
			if !seen[link] {
				cancel()
				delete(running, link)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
