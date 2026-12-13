package mesh

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"time"

	"github.com/FrankoonG/hy2scale/core/punch"
)

func (plane *relay) publicPunchGatherer(gatherer punch.Gatherer) punch.Gatherer {
	public := plane.manager.publicLanes.Load()
	if public == nil {
		return gatherer
	}
	// The socket's mapping as up to publicMappingServers STUN servers see it
	// (each a new destination: a NAT giving a port per destination shows,
	// and the birthday method can be offered), else as a member reflects it.
	gatherer.Mappings = func(ctx context.Context, socket net.PacketConn) []string {
		ctx, stop := context.WithCancel(ctx)
		defer stop()
		stopPlane := context.AfterFunc(plane.packets.ctx, stop)
		defer stopPlane()
		changed := public.catalog.Changed()
		go func() {
			select {
			case <-changed:
				stop()
			case <-ctx.Done():
			}
		}()
		local, ok := socket.LocalAddr().(*net.UDPAddr)
		if !ok {
			return nil
		}
		ipv4 := local.IP.To4() != nil
		var mapped []string
		for _, endpoint := range public.catalog.ActiveEndpoints() {
			if endpoint.Kind != PublicSTUN || ctx.Err() != nil || len(mapped) == publicMappingServers {
				continue
			}
			started := time.Now()
			address, err := discoverPublicMapping(ctx, socket, endpoint.Address, ipv4)
			if ctx.Err() != nil {
				break
			}
			if err == nil {
				stamp, latency := time.Now(), time.Since(started).Milliseconds()
				public.catalog.SetHealth(endpoint.ID, &PublicHealth{LastOK: &stamp, LatencyMS: &latency})
				mapped = append(mapped, address.String())
				continue
			}
			public.catalog.SetHealth(endpoint.ID, &PublicHealth{Error: "binding unavailable"})
		}
		if len(mapped) == 0 && public == plane.manager.publicLanes.Load() && !public.catalog.Snapshot().NeverPublic {
			if address := plane.gatherMemberReflection(ctx, socket, ipv4); address.IsValid() && ctx.Err() == nil {
				mapped = append(mapped, address.String())
			}
		}
		return mapped
	}
	return gatherer
}

// publicMappingServers: STUN servers asked per punch socket (two tell a
// port per destination apart; three tell sequential from random).
const publicMappingServers = 3

func discoverPublicMapping(ctx context.Context, socket net.PacketConn, address string, ipv4 bool) (netip.AddrPort, error) {
	ctx, stop := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer stop()
	server, err := resolvePublicSTUN(ctx, address, ipv4)
	if err != nil {
		return netip.AddrPort{}, err
	}
	return ProbeSTUN(ctx, socket, server)
}

func resolvePublicSTUN(ctx context.Context, address string, ipv4 bool) (netip.AddrPort, error) {
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return netip.AddrPort{}, err
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		return netip.AddrPort{}, err
	}
	family := "ip6"
	if ipv4 {
		family = "ip4"
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, family, host)
	if err != nil || len(ips) == 0 {
		return netip.AddrPort{}, errors.New("reflector address unavailable")
	}
	return netip.AddrPortFrom(ips[0], uint16(port)), nil
}
