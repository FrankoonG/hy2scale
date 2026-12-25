package mesh

import (
	"context"
	"net"
	"net/netip"
	"time"

	"github.com/FrankoonG/hy2scale/core/punch"
)

func (plane *relay) memberReflectionService(ctx context.Context, public *publicTransport, ipv4 bool) *MemberReflector {
	state := &plane.reflection
	index := 0
	if !ipv4 {
		index = 1
	}
	slot := &state.services[index]
	for ctx.Err() == nil && public == plane.manager.publicLanes.Load() {
		state.mu.Lock()
		if wait := slot.opening; wait != nil {
			state.mu.Unlock()
			select {
			case <-wait:
			case <-ctx.Done():
			}
			continue
		}
		if slot.owner != public {
			if slot.reflector != nil {
				_ = slot.reflector.Close()
			}
			*slot = memberReflectService{owner: public}
		}
		if reflector := slot.reflector; reflector != nil {
			if _, ok := reflector.Endpoint(); ok {
				state.mu.Unlock()
				return reflector
			}
			slot.reflector = nil
		}
		if time.Now().Before(slot.retryAt) {
			state.mu.Unlock()
			return nil
		}
		slot.opening = make(chan struct{})
		state.mu.Unlock()

		reflector := plane.openReflectionService(ctx, public, ipv4)
		state.mu.Lock()
		slot.reflector = reflector
		if reflector == nil {
			slot.retryAt = time.Now().Add(3 * time.Second)
		}
		close(slot.opening)
		slot.opening = nil
		state.mu.Unlock()
		return reflector
	}
	return nil
}

func (plane *relay) openReflectionService(request context.Context, public *publicTransport, ipv4 bool) *MemberReflector {
	changed := public.catalog.Changed()
	// two listed STUN servers run by different operators, in list order
	var addresses [2]string
	var first string
	for _, endpoint := range public.catalog.ActiveEndpoints() {
		if endpoint.Kind != PublicSTUN || endpoint.Custom {
			continue
		}
		operator := publicOperator(publicEndpointHost(endpoint))
		if addresses[0] == "" {
			addresses[0], first = endpoint.Address, operator
		} else if operator != first {
			addresses[1] = endpoint.Address
			break
		}
	}
	if addresses[0] == "" || addresses[1] == "" {
		return nil
	}
	life, stop := context.WithTimeout(plane.packets.ctx, memberReflectBudget+memberReflectionLifetime)
	go func() {
		defer stop()
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-changed:
				return
			case <-life.Done():
				return
			case <-ticker.C:
				if public != plane.manager.publicLanes.Load() {
					return
				}
			}
		}
	}()
	stopRequest := context.AfterFunc(request, stop)
	defer stopRequest()
	opened := false
	defer func() {
		if !opened {
			stop()
		}
	}()
	var witnesses [2]netip.AddrPort
	for index, address := range addresses {
		server, err := resolvePublicSTUN(life, address, ipv4)
		if err != nil {
			return nil
		}
		witnesses[index] = server
	}
	var socket net.PacketConn
	var err error
	if listen := plane.punchListener(); listen != nil {
		if !ipv4 {
			return nil
		}
		socket, err = listen()
	} else if ipv4 {
		socket, err = punch.DefaultListen("udp4", net.IPv4zero, 0)
	} else {
		socket, err = punch.DefaultListen("udp6", net.IPv6zero, 0)
	}
	if err != nil {
		return nil
	}
	reflector, err := OpenMemberReflector(life, socket, witnesses, func(peer DeviceID, tag Tag) bool {
		select {
		case <-changed:
			return false
		default:
			return public == plane.manager.publicLanes.Load() && plane.reflectionPeer(peer, tag)
		}
	})
	if err != nil {
		return nil
	}
	if !stopRequest() || request.Err() != nil || public != plane.manager.publicLanes.Load() {
		_ = reflector.Close()
		return nil
	}
	opened = true
	return reflector
}
