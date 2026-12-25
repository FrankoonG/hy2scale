package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"slices"
	"strings"

	"github.com/FrankoonG/hy2scale/core/audit"
	"github.com/FrankoonG/hy2scale/core/pnat"
	"github.com/FrankoonG/hy2scale/core/proto"
	"github.com/FrankoonG/hy2scale/core/server"
	hyserver "github.com/apernet/hysteria/core/v2/server"
)

// Packet sessions (core/proto/packet.go): a node reaching this one by node
// access by user sends whole IP packets (IPv4, IPv6) that leave through one
// of the built-in child interfaces offered as exit interfaces, with
// user-space NAT (core/pnat). One session per access instance at a time; its connection
// entries survive a reconnection. The user's restrictions apply to every new
// flow, its traffic is metered on the session, and each connection entry is
// one audit record.

// packetExits: the offered interfaces that take packet sessions (built-in
// children), with the families they have an address of.
func (a *App) packetExits() []proto.PacketExit {
	out := []proto.PacketExit{}
	if runtime.GOOS != "linux" {
		return out
	}
	offered := a.store.Get().PeerEgress
	for _, f := range a.BindableInterfaces() {
		if f.Kind != "child" || !slices.Contains(offered, f.Name) {
			continue
		}
		e := proto.PacketExit{Name: f.Name}
		for _, s := range f.Addrs {
			ip, err := netip.ParseAddr(s)
			switch {
			case err != nil:
			case ip.Unmap().Is4():
				e.IPv4 = true
			case ip.IsGlobalUnicast():
				e.IPv6 = true
			}
		}
		out = append(out, e)
	}
	return out
}

func (a *App) applyPacketExitAttr() {
	b, _ := json.Marshal(a.packetExits())
	a.node.SetAttr(proto.AttrPacketExit, b)
}

var errPacketTarget = errors.New("packet session: needs an exit interface")

// packetSession serves a packet session of a node-access user (t: its
// parsed target).
func (o *nodeOutbound) packetSession(authID, peerAddr, reqAddr string, t accessTags) (hyserver.UDPConn, error) {
	a := o.app
	user := strings.TrimPrefix(authID, "user:")
	name, _ := hy2Ident(authID)
	fail := func(err error) (hyserver.UDPConn, error) {
		af := beginUserFlowStr(audit.InAccess, "ip", user, peerAddr, "")
		af.SetEgress(t.iface, "")
		af.Fail(audit.ResultRefused, err)
		af.End(err)
		return nil, err
	}
	if err := errors.Join(a.hy2UserUsable(authID), a.hy2DeviceOK(authID, peerAddr)); err != nil {
		return fail(err)
	}
	ifname, src := proto.SplitEgress(t.iface)
	switch {
	case ifname == "" || t.addr != proto.PacketTarget:
		return fail(errPacketTarget)
	case src != "":
		return fail(errors.New("packet session: the interface's own address is used"))
	case !slices.ContainsFunc(a.packetExits(), func(e proto.PacketExit) bool { return e.Name == ifname }):
		return fail(fmt.Errorf("exit interface %s: %w for packet sessions", ifname, ErrExitIfaceNotOffered))
	}
	nat, err := a.ifaces.PacketNAT(ifname)
	if err != nil {
		return fail(err)
	}
	key := authID + "|" + peerAddr
	if c := a.accessClient(peerAddr); c != nil && c.Hello.Instance != "" {
		key = authID + "|" + c.Hello.Instance
	}
	restrict := a.userRestrict(name) | t.restrict
	opts := pnat.Options{
		Allow: func() error { return a.hy2UserUsable(authID) },
		OnFlow: func(f pnat.Flow) func(up, down int64) {
			nw := map[uint8]string{1: "icmp", 6: "tcp", 17: "udp", 58: "icmp"}[f.Proto]
			af := beginUserFlowStr(audit.InAccess, nw, user, f.Src.String(), f.Dst.String())
			if af == nil {
				return nil
			}
			af.SetEgress(ifname, f.Mapped.Addr().String())
			return func(up, down int64) {
				af.Add(up, down)
				af.End(nil)
			}
		},
	}
	denyInternal := restrict&proto.DenyInternal != 0
	if denyInternal || a.ifaces.BlockLocalIPv6() {
		opts.Deny = func(ip netip.Addr) bool { return a.ifaces.IsDeniedTarget(ip, denyInternal) }
	}
	s, err := nat.Open(key, opts)
	if err != nil {
		return fail(err)
	}
	return &server.UDPAdapter{Conn: a.meterHy2As(authID, peerAddr, "hy2-node", s, nil), Addr: reqAddr}, nil
}
