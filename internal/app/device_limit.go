package app

import (
	"context"
	"errors"
	"log"
	"net"
	"net/netip"
	"sort"
	"sync"
	"time"
)

// Device limits (UserConfig.MaxDevices, DeviceMode). A user's devices are
// its client addresses (mode "ip", the default: one per IP, whatever the
// protocol) or its connections (mode "conn": an hy2 QUIC connection, a VPN
// tunnel, a proxy TCP connection). Each device has the time it joined; with
// more devices than the limit, the latest to join are refused when they
// sign in, or cut when the holders of a shared user learn of each other's
// devices only after both joined (each holder pushes its own at once). A
// device by IP stays counted for DeviceLinger after its last connection
// ends, keeping its place: proxy clients go quiet between requests.

// Device counting modes.
const (
	DeviceModeIP   = "ip"
	DeviceModeConn = "conn"
)

// DeviceLinger: how long a device by IP stays counted after its last
// connection ended.
var DeviceLinger = 3 * time.Minute

// remoteDevicesTTL: another holder's device list is dropped when it is not
// restated for this long (the holder is gone or unreachable).
const remoteDevicesTTL = 60 * time.Second

// DeviceRef is one device as holders exchange it.
type DeviceRef struct {
	K  string `json:"k"`  // an IP, or "<installation>/<connection>"
	At int64  `json:"at"` // joined (hybrid logical clock: ms*1000+n)
}

type devSlot struct {
	at      int64
	refs    int       // sign-ins holding it (connections, tunnels)
	idle    time.Time // the last one ended (mode ip: lingers)
	cancels map[uint64]func()
}

type remoteDevices struct {
	devs []DeviceRef
	at   time.Time
}

type userDevices struct {
	mode   string
	local  map[string]*devSlot
	remote map[string]remoteDevices // installation → its devices
}

type deviceGate struct {
	a     *App
	mu    sync.Mutex
	users map[string]*userDevices // userKey → devices
	seq   uint64
	// onChange: a shared user's own devices changed (the API pushes them to
	// the other holders); set by the API.
	onChange func(gid string)
}

func newDeviceGate(a *App) *deviceGate {
	return &deviceGate{a: a, users: map[string]*userDevices{}}
}

// deviceMode: how u's devices are counted.
func deviceMode(u *UserConfig) string {
	if u.DeviceMode == DeviceModeConn {
		return DeviceModeConn
	}
	return DeviceModeIP
}

// userKey: one entry per user, the same on every holder of a shared user.
func userKey(u *UserConfig) string {
	if u.Shared != nil && u.Shared.GID != "" {
		return "g:" + u.Shared.GID
	}
	return "u:" + u.ID
}

// devKey: the device of a sign-in from ip, its connection conn (unique on
// this node).
func (g *deviceGate) devKey(u *UserConfig, ip, conn string) string {
	if deviceMode(u) == DeviceModeConn {
		return g.a.SelfIID() + "/" + conn
	}
	if a, err := netip.ParseAddr(ip); err == nil {
		return a.Unmap().String()
	}
	return ip
}

func (g *deviceGate) userLocked(u *UserConfig) *userDevices {
	k := userKey(u)
	ud := g.users[k]
	mode := deviceMode(u)
	if ud == nil || ud.mode != mode {
		// a new counting mode starts afresh: the keys differ
		ud = &userDevices{mode: mode, local: map[string]*devSlot{}, remote: map[string]remoteDevices{}}
		g.users[k] = ud
	}
	return ud
}

// rankedLocked: every device of ud, this node's and the other holders',
// in the order they joined (a key held on several holders counts once,
// from its first join).
func (ud *userDevices) rankedLocked() []DeviceRef {
	at := map[string]int64{}
	add := func(k string, t int64) {
		if cur, ok := at[k]; !ok || t < cur {
			at[k] = t
		}
	}
	for k, s := range ud.local {
		add(k, s.at)
	}
	for _, r := range ud.remote {
		for _, d := range r.devs {
			add(d.K, d.At)
		}
	}
	out := make([]DeviceRef, 0, len(at))
	for k, t := range at {
		out = append(out, DeviceRef{K: k, At: t})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].At != out[j].At {
			return out[i].At < out[j].At
		}
		return out[i].K < out[j].K
	})
	return out
}

// withinLocked: key is among the first max devices of ud.
func (ud *userDevices) withinLocked(key string, max int) bool {
	for i, d := range ud.rankedLocked() {
		if d.K == key {
			return i < max
		}
	}
	return false
}

// pruneLocked drops lingering devices past DeviceLinger and other holders'
// lists not restated; reports whether this node's own list changed.
func (ud *userDevices) pruneLocked(now time.Time) bool {
	changed := false
	for k, s := range ud.local {
		if s.refs == 0 && (ud.mode == DeviceModeConn || now.Sub(s.idle) >= DeviceLinger) {
			delete(ud.local, k)
			changed = true
		}
	}
	for iid, r := range ud.remote {
		if now.Sub(r.at) >= remoteDevicesTTL {
			delete(ud.remote, iid)
		}
	}
	return changed
}

// Admit signs a device in: ip is the client's address, conn identifies the
// sign-in (an hy2 connection's address, a tunnel); kill (may be nil) ends
// it. ok=false: the user is at its limit (the device is refused).
// release ends the sign-in.
func (g *deviceGate) Admit(u *UserConfig, ip, conn string, kill func()) (release func(), ok bool) {
	if u == nil {
		return func() {}, true
	}
	key := g.devKey(u, ip, conn)
	g.mu.Lock()
	ud := g.userLocked(u)
	changed := ud.pruneLocked(time.Now())
	s := ud.local[key]
	fresh := s == nil
	if fresh {
		s = &devSlot{at: g.a.hlcNow().T, cancels: map[uint64]func(){}}
		ud.local[key] = s
	}
	if u.MaxDevices > 0 && !ud.withinLocked(key, u.MaxDevices) {
		if fresh {
			delete(ud.local, key)
		}
		g.mu.Unlock()
		if changed {
			g.changed(u)
		}
		log.Printf("[devices] %s: device %s refused (limit %d)", u.Username, key, u.MaxDevices)
		return nil, false
	}
	s.refs++
	s.idle = time.Time{}
	g.seq++
	id := g.seq
	if kill != nil {
		s.cancels[id] = kill
	}
	g.mu.Unlock()
	if fresh || changed {
		g.changed(u)
	}
	var once sync.Once
	return func() { once.Do(func() { g.release(u, key, id) }) }, true
}

func (g *deviceGate) release(u *UserConfig, key string, id uint64) {
	g.mu.Lock()
	ud := g.users[userKey(u)]
	s := ud.lookup(key)
	gone := false
	if s != nil {
		delete(s.cancels, id)
		if s.refs--; s.refs <= 0 {
			s.refs = 0
			s.idle = time.Now()
			if ud.mode == DeviceModeConn {
				delete(ud.local, key)
				gone = true
			}
		}
	}
	g.mu.Unlock()
	if gone {
		g.changed(u)
	}
}

func (ud *userDevices) lookup(key string) *devSlot {
	if ud == nil {
		return nil
	}
	return ud.local[key]
}

// Allowed: the device of a sign-in (ip, conn as for Admit) may carry
// traffic — known here and within the user's limit.
func (g *deviceGate) Allowed(u *UserConfig, ip, conn string) bool {
	if u == nil || u.MaxDevices <= 0 {
		return true
	}
	key := g.devKey(u, ip, conn)
	g.mu.Lock()
	defer g.mu.Unlock()
	ud := g.users[userKey(u)]
	if ud == nil || ud.mode != deviceMode(u) || ud.local[key] == nil {
		return false
	}
	return ud.withinLocked(key, u.MaxDevices)
}

// Hold registers cancel (ending one flow of the device) to run when the
// device is cut; the result unregisters it.
func (g *deviceGate) Hold(u *UserConfig, ip, conn string, cancel func()) func() {
	if u == nil || u.MaxDevices <= 0 {
		return func() {}
	}
	key := g.devKey(u, ip, conn)
	g.mu.Lock()
	defer g.mu.Unlock()
	s := g.users[userKey(u)].lookup(key)
	if s == nil {
		return func() {}
	}
	g.seq++
	id := g.seq
	s.cancels[id] = cancel
	return func() {
		g.mu.Lock()
		delete(s.cancels, id)
		g.mu.Unlock()
	}
}

// enforceLocked cuts this node's devices beyond the limit (the latest to
// join): their flows end and they leave the list (a reconnect joins anew,
// after the others).
func (g *deviceGate) enforceLocked(u *UserConfig, ud *userDevices) (cut []func(), changed bool) {
	if u.MaxDevices <= 0 {
		return nil, false
	}
	for i, d := range ud.rankedLocked() {
		if i < u.MaxDevices {
			continue
		}
		if s := ud.local[d.K]; s != nil {
			for _, c := range s.cancels {
				cut = append(cut, c)
			}
			delete(ud.local, d.K)
			changed = true
			log.Printf("[devices] %s: device %s cut (over the limit %d, joined last)", u.Username, d.K, u.MaxDevices)
		}
	}
	return cut, changed
}

// SharedDevices: this node's own devices of shared user u.
func (g *deviceGate) SharedDevices(u *UserConfig) []DeviceRef {
	g.mu.Lock()
	defer g.mu.Unlock()
	ud := g.users[userKey(u)]
	if ud == nil || ud.mode != deviceMode(u) {
		return []DeviceRef{}
	}
	out := make([]DeviceRef, 0, len(ud.local))
	for k, s := range ud.local {
		out = append(out, DeviceRef{K: k, At: s.at})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].At < out[j].At })
	return out
}

// MergeRemote records the devices holder iid has of shared user u, then
// cuts what is over the limit here.
func (g *deviceGate) MergeRemote(u *UserConfig, iid string, devs []DeviceRef) {
	if iid == g.a.SelfIID() {
		return
	}
	for _, d := range devs {
		g.a.hlcSeen(d.At)
	}
	g.mu.Lock()
	ud := g.userLocked(u)
	ud.remote[iid] = remoteDevices{devs: devs, at: time.Now()}
	cut, changed := g.enforceLocked(u, ud)
	g.mu.Unlock()
	for _, c := range cut {
		c()
	}
	if changed {
		g.changed(u)
	}
}

// Count: the devices of u now (with the other holders' of a shared user).
func (g *deviceGate) Count(u *UserConfig) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	ud := g.users[userKey(u)]
	if ud == nil || ud.mode != deviceMode(u) {
		return 0
	}
	ud.pruneLocked(time.Now())
	return len(ud.rankedLocked())
}

func (g *deviceGate) changed(u *UserConfig) {
	g.mu.Lock()
	fn := g.onChange
	g.mu.Unlock()
	if u.Shared != nil && u.Shared.GID != "" && u.MaxDevices > 0 && fn != nil {
		fn(u.Shared.GID)
	}
}

// run prunes and applies the limits (a lowered limit cuts devices) every
// few seconds.
func (g *deviceGate) run(ctx context.Context) {
	tk := time.NewTicker(5 * time.Second)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
		}
		cfg := g.a.store.Get()
		byKey := map[string]*UserConfig{}
		for i := range cfg.Users {
			byKey[userKey(&cfg.Users[i])] = &cfg.Users[i]
		}
		var cut []func()
		var changed []*UserConfig
		now := time.Now()
		g.mu.Lock()
		for k, ud := range g.users {
			u := byKey[k]
			if u == nil {
				delete(g.users, k)
				continue
			}
			ch := ud.pruneLocked(now)
			c, ch2 := g.enforceLocked(u, ud)
			cut = append(cut, c...)
			if ch || ch2 {
				changed = append(changed, u)
			}
			if len(ud.local) == 0 && len(ud.remote) == 0 {
				delete(g.users, k)
			}
		}
		g.mu.Unlock()
		for _, c := range cut {
			c()
		}
		for _, u := range changed {
			g.changed(u)
		}
	}
}

// errDeviceLimit: a sign-in refused for the user's device limit.
var errDeviceLimit = errors.New("over the user's device limit")

// admitConn signs in the device of proxy connection conn (the connection
// itself in mode "conn"); the device's cut closes it. ok=false: over u's
// device limit.
func (a *App) admitConn(u *UserConfig, proto string, conn net.Conn) (release func(), ok bool) {
	if u == nil {
		return func() {}, true
	}
	addr := conn.RemoteAddr()
	return a.DevLimits.Admit(u, hostOf(addr), proto+":"+addr.String(), func() { conn.Close() })
}

// vpnDeviceGated: resolve, refusing the tunnel addresses whose device is
// over its user's limit.
func (a *App) vpnDeviceGated(resolve func(n *vpnNet, ip string) (vpnRoute, bool)) func(n *vpnNet, ip string) (vpnRoute, bool) {
	return func(n *vpnNet, ip string) (vpnRoute, bool) {
		if id, ok := n.clientUser(ip); ok {
			if u := a.vpnUser(id, n.proto); u != nil {
				peer := n.clientPeer(ip)
				if !a.DevLimits.Allowed(u, hostPart(peer), n.proto+":"+peer) {
					return vpnRoute{}, false
				}
			}
		}
		return resolve(n, ip)
	}
}

// vpnDevices: n's session callback signing tunnels in as devices (each
// address of a tunnel: a dual-stack client holds its device twice). A
// refused tunnel stays up but carries nothing (vpnDeviceGated); a cut one
// loses its flows.
func (a *App) vpnDevices(n *vpnNet) func(up bool, user string, addr netip.Addr, peer netip.AddrPort) {
	var mu sync.Mutex
	held := map[netip.Addr]func(){}
	return func(up bool, user string, addr netip.Addr, peer netip.AddrPort) {
		mu.Lock()
		rel := held[addr]
		delete(held, addr)
		mu.Unlock()
		if rel != nil {
			rel() // a new session on the address replaces the old one
		}
		if !up {
			return
		}
		u := a.vpnUser(user, n.proto)
		if u == nil {
			return
		}
		ps, ip := "", ""
		if peer.IsValid() {
			ps, ip = peer.String(), peer.Addr().String()
		}
		name, _ := SplitIdent(user)
		tunnel := addr.String()
		rel, ok := a.DevLimits.Admit(u, ip, n.proto+":"+ps, func() { a.Sessions.CancelDevice(name, tunnel, n.proto) })
		if !ok {
			return
		}
		mu.Lock()
		held[addr] = rel
		mu.Unlock()
	}
}

// OnSharedDevices sets what runs when a shared user's own devices here
// change (the API pushes them to the other holders).
func (g *deviceGate) OnSharedDevices(fn func(gid string)) {
	g.mu.Lock()
	g.onChange = fn
	g.mu.Unlock()
}
