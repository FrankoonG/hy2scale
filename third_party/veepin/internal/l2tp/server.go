package l2tp

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xen0bit/veepin/dataplane"
	"github.com/xen0bit/veepin/internal/ikev1"
	"github.com/xen0bit/veepin/internal/ikev2/esp"
	"github.com/xen0bit/veepin/internal/mschap"
	"github.com/xen0bit/veepin/internal/ppp"
	"github.com/xen0bit/veepin/internal/vlog"
)

// ServerConfig configures the L2TP/IPsec server engine.
type ServerConfig struct {
	PSK   []byte
	Users map[string]string // username -> password for MS-CHAPv2
	// UserLookup, if set, replaces Users. (hy2scale P3) It returns every
	// password the user may sign in with. (hy2scale P17)
	UserLookup func(username string) ([]dataplane.Credential, bool)
	// OnSession reports a client's address coming up after PPP authentication
	// and going away. (hy2scale P3)
	OnSession func(up bool, user string, addr netip.Addr, peer netip.AddrPort) // peer: the client's own address (hy2scale P16)
	// PublicIP is the server's outer address as clients reach it. It becomes the
	// IKE identity and the phase-2 traffic selector, so a server listening on the
	// wildcard — where the socket cannot name it — must be told.
	PublicIP net.IP
	Pool     *dataplane.AddrPool // inner address pool
	Gateway  net.IP              // server's inner address (pool's first host)
	DNS      []net.IP
	// Shape is the per-flow downstream shaping budget in bytes; 0 disables it.
	// See dataplane/shape.go. MTU is the inner size shaping pads towards, and
	// defaults to the PPP MRU this package negotiates.
	Shape  int
	MTU    int
	Logger *vlog.Logger
}

// defaultShapeMTU is the inner size shaping pads towards when ServerConfig.MTU
// is unset. RFC 1661 5.1 caps PPP padding at the MRU, and the MRU this package
// negotiates is ppp.DefaultMRU, so that is both the correct ceiling and the size
// a genuine full packet would have been.
const defaultShapeMTU = ppp.DefaultMRU

// Server is a running L2TP/IPsec responder. It binds two sockets — the IKE port
// for Main Mode and the NAT-T port for everything after the float — and gives
// each client a per-peer IKEv1 responder, ESP transport SA, L2TP LNS tunnel and
// PPP session. A single TUN is shared, with inbound IP routed to the owning peer
// by inner destination address.
//
// Peers are keyed by initiator cookie for IKE and by inbound SPI for ESP, not by
// remote address: NAT-T moves a session to a different port mid-exchange, and a
// NAT rebinding can move it again afterwards, so the address is tracked as
// mutable state rather than used as identity.
type Server struct {
	cfg      ServerConfig
	ikeConn  *dataplane.PacketConn // port 500: Main Mode
	nattConn *dataplane.PacketConn // port 4500: floated IKE + UDP-encapsulated ESP
	tun      tunIO
	pool     *dataplane.AddrPool
	gateway  net.IP
	logger   *vlog.Logger
	gate     *dataplane.Gate
	// shaper pads outbound PPP frames so the ESP packet carrying them says less
	// about the inner packet (dataplane/shape.go); nil disables shaping.
	//
	// One Shaper is safe to share across peers because tunLoop is the single
	// goroutine that consults it — the same single-owner rule the pump relies on.
	shaper *dataplane.Shaper

	mu       sync.Mutex
	byCookie map[[8]byte]*serverPeer // initiator cookie -> peer, for IKE
	bySPI    map[uint32]*serverPeer  // our inbound ESP SPI -> peer
	byIP     map[uint32]*serverPeer  // inner IP -> peer, for TUN egress

	done      chan struct{}
	closeOnce sync.Once
}

// NewServer builds a server over the two bound UDP sockets and a TUN.
func NewServer(ikeConn, nattConn *dataplane.PacketConn, tun tunIO, cfg ServerConfig) *Server {
	logger := cfg.Logger
	var shaper *dataplane.Shaper
	if cfg.Shape > 0 {
		shaper = dataplane.NewShaper(dataplane.ShapeConfig{Bytes: cfg.Shape})
		logger.Printf("l2tp: downstream shaping on, %d bytes per flow", cfg.Shape)
	}
	return &Server{
		cfg:      cfg,
		shaper:   shaper,
		ikeConn:  ikeConn,
		nattConn: nattConn,
		tun:      tun,
		pool:     cfg.Pool,
		gateway:  cfg.Gateway,
		logger:   logger,
		gate:     dataplane.NewGate(dataplane.AdmissionConfig{}),
		byCookie: map[[8]byte]*serverPeer{},
		bySPI:    map[uint32]*serverPeer{},
		byIP:     map[uint32]*serverPeer{},
		done:     make(chan struct{}),
	}
}

// mtu is the inner size shaping pads towards.
func (s *Server) mtu() int {
	if s.cfg.MTU <= 0 {
		return defaultShapeMTU
	}
	return s.cfg.MTU
}

// Serve runs the data path until Close. It blocks.
func (s *Server) Serve() error {
	go s.tunLoop()
	go s.janitor() // hy2scale P18
	go s.recvIKE()
	s.recvNATT()
	return nil
}

// Close stops the server.
func (s *Server) Close() error {
	s.closeOnce.Do(func() {
		close(s.done)
		s.ikeConn.Close()
		s.nattConn.Close()
	})
	return nil
}

// recvIKE reads the plain IKE port. Every datagram here is a bare Main Mode
// message — the float moves a session off this socket for good.
func (s *Server) recvIKE() {
	buf := make([]byte, 65535)
	for {
		n, addr, err := s.ikeConn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		s.dispatchIKE(append([]byte(nil), buf[:n]...), addr, false)
	}
}

// recvNATT reads the NAT-T port, where IKE and ESP share a socket and the
// non-ESP marker tells them apart. Reads are batched
// (dataplane.PacketConn.ReadBatch): one recvmmsg drains up to readBatch
// datagrams under load and blocks like a plain read when idle. Unlike the flat
// ESP protocols, every datagram is still copied out: the L2TP engine behind
// handleESP parses control AVPs whose handling may alias the packet beyond
// this loop, so only the syscalls are batched, not the buffer ownership.
func (s *Server) recvNATT() {
	const readBatch = 16
	bufs := make([][]byte, readBatch)
	for i := range bufs {
		bufs[i] = make([]byte, 65535)
	}
	sizes := make([]int, readBatch)
	froms := make([]*net.UDPAddr, readBatch)
	for {
		n, err := s.nattConn.ReadBatch(bufs, sizes, froms)
		for i := range n {
			pkt, addr := append([]byte(nil), bufs[i][:sizes[i]]...), froms[i]
			if msg, ok := isIKE(pkt); ok {
				s.dispatchIKE(msg, addr, true)
				continue
			}
			if p := s.peerBySPI(pkt); p != nil && p.handleESP(pkt) {
				// After, never before: the SPI that found this peer is
				// cleartext, so only a packet that opened under its SA says
				// where the peer really is. Noting the source first let one
				// forged datagram point the client's ESP at the forger.
				p.noteAddr(addr)
			}
		}
		if err != nil {
			return
		}
	}
}

// dispatchIKE routes an IKE message to the peer owning its initiator cookie,
// creating a responder for a cookie not seen before.
func (s *Server) dispatchIKE(msg []byte, addr *net.UDPAddr, natt bool) {
	cookie, ok := ikev1.InitiatorCookie(msg)
	if !ok {
		return
	}
	p := s.peerFor(cookie, addr, natt)
	if p == nil {
		// Refused by admission control; already logged.
		return
	}
	if !p.established() {
		// Mid-handshake, replies go where the last message came from, as
		// they always have: there is no settled peer to redirect yet.
		p.noteIKEAddr(addr, natt)
		p.ike.HandleInbound(msg)
		return
	}
	// Established, the NAT-T address is where ESP goes, and the initiator
	// cookie that routed this message here is cleartext. So the address moves
	// only for a message that verified under the IKE SA. A DPD acknowledgement
	// for a peer that has just rebound goes to its old address and is lost;
	// its next one arrives from the new address and is answered there, which
	// is a cheaper failure than letting any datagram with a known cookie
	// redirect the tunnel.
	if p.ike.HandleInbound(msg) {
		p.noteIKEAddr(addr, natt)
		p.touch()
	}
}

// peerFor returns the peer owning an initiator cookie, creating an IKE responder
// for a newly seen one. It returns nil when admission control refuses.
//
// This is where an unauthenticated peer makes the server allocate: the cookie is
// chosen by the initiator, so without a bound, traffic with a varying cookie
// creates one IKE responder -- with its Diffie-Hellman state -- per message.
func (s *Server) peerFor(cookie [8]byte, addr *net.UDPAddr, natt bool) *serverPeer {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p, ok := s.byCookie[cookie]; ok {
		return p
	}

	if r := s.gate.Admit(addr); r != dataplane.Admitted {
		s.logger.Warnf("l2tp: refusing new peer %s: %v", addr, r)
		return nil
	}

	p := &serverPeer{
		srv:    s,
		cookie: cookie,
		addr:   addr,
		// Until the client's floated source port is observed, assume it binds the
		// NAT-T port itself, which an un-NATed peer does.
		nattAddr: &net.UDPAddr{IP: addr.IP, Port: nattPort},
	}
	p.touch()
	localPort := uint16(defaultIKEPort)
	if natt {
		// hy2scale P18: a client re-authenticating ahead of expiry starts Main
		// Mode on the NAT-T port it already uses. Answer it there: a reply
		// from 500 is dropped by the client.
		p.nattAddr = addr
		localPort = nattPort
	}
	p.ike = ikev1.NewSession(ikev1.Config{
		Role:         ikev1.Responder,
		PSK:          s.cfg.PSK,
		LocalIP:      s.localIPFor(addr),
		PeerIP:       addr.IP,
		LocalPort:    localPort,
		PeerPort:     uint16(addr.Port),
		Send:         p.sendIKE,
		Handler:      p,
		Logger:       s.logger,
		StartFloated: natt,
	})
	s.byCookie[cookie] = p
	s.logger.Printf("l2tp: new peer %s (cookie %x)", addr, cookie)
	return p
}

// publicIP is the address the server presents as its IKE identity and phase-2
// traffic selector: the configured one, else the IKE socket's bound address when
// it is concrete. Listening on the wildcard without configuring one leaves it
// nil, which yields an empty ID — workable only with a peer matching on %any.
// localIPFor is publicIP, falling back to the local address this peer's first
// datagram arrived on, so a wildcard listener still has an identity. (hy2scale P2)
func (s *Server) localIPFor(peer *net.UDPAddr) net.IP {
	if ip := s.publicIP(); ip != nil {
		return ip
	}
	return s.ikeConn.LocalFor(peer)
}

func (s *Server) publicIP() net.IP {
	if s.cfg.PublicIP != nil {
		return s.cfg.PublicIP
	}
	if la, ok := s.ikeConn.LocalAddr().(*net.UDPAddr); ok && !la.IP.IsUnspecified() {
		return la.IP
	}
	return nil
}

// peerBySPI finds the peer an inbound ESP packet belongs to by its SPI.
func (s *Server) peerBySPI(pkt []byte) *serverPeer {
	if len(pkt) < 4 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.bySPI[binary.BigEndian.Uint32(pkt[:4])]
}

func (s *Server) mapSPI(spi uint32, p *serverPeer) {
	s.mu.Lock()
	s.bySPI[spi] = p
	s.mu.Unlock()
}

func (s *Server) peerByIP(ip net.IP) *serverPeer {
	v4 := ip.To4()
	if v4 == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.byIP[binary.BigEndian.Uint32(v4)]
}

func (s *Server) mapIP(ip net.IP, p *serverPeer) {
	if v4 := ip.To4(); v4 != nil {
		s.mu.Lock()
		s.byIP[binary.BigEndian.Uint32(v4)] = p
		s.mu.Unlock()
	}
}

// removePeer drops a peer from every index and releases its resources. It is
// idempotent: the tunnel's Closed callback re-enters it during teardown, and the
// map-presence check makes the second call a no-op.
func (s *Server) removePeer(p *serverPeer, err error) {
	s.mu.Lock()
	if _, ok := s.byCookie[p.cookie]; !ok {
		s.mu.Unlock()
		return
	}
	delete(s.byCookie, p.cookie)
	p.mu.Lock()
	spis := []uint32{p.inSPI, p.prevSPI}
	d := p.delegate
	p.mu.Unlock()
	for _, spi := range spis {
		if spi != 0 && s.bySPI[spi] == p {
			delete(s.bySPI, spi)
			defer s.nattConn.ClaimESP(spi, false) // hy2scale P12, after the unlock
		}
	}
	if v4 := p.innerIP.To4(); v4 != nil {
		delete(s.byIP, binary.BigEndian.Uint32(v4))
	}
	// hy2scale P18: peers a re-authentication tied to this one go with it.
	var linked []*serverPeer
	for _, q := range s.byCookie {
		q.mu.Lock()
		if q.delegate == p {
			linked = append(linked, q)
		}
		q.mu.Unlock()
	}
	s.mu.Unlock()
	if d != nil {
		d.mu.Lock()
		carried := d.via == p
		d.mu.Unlock()
		if carried {
			linked = append(linked, d) // its tunnel ran over this peer's SA
		}
	}
	defer func() {
		for _, q := range linked {
			s.removePeer(q, fmt.Errorf("linked peer %s gone", p.addr))
		}
	}()

	if p.innerIP != nil {
		if s.cfg.OnSession != nil && p.up.Load() {
			s.cfg.OnSession(false, p.user, p.inner4, p.peerAddr())
		}
		s.pool.Release(p.innerIP)
	}
	p.mu.Lock()
	t := p.tunnel
	p.mu.Unlock()
	if t != nil {
		t.Close()
	}
	s.logger.Printf("l2tp: peer %s gone: %v", p.addr, err)
}

func (s *Server) auth(username string) ([]dataplane.Credential, bool) { // hy2scale P17
	if s.cfg.UserLookup != nil {
		return s.cfg.UserLookup(username)
	}
	pw, ok := s.cfg.Users[username]
	if !ok {
		return nil, false
	}
	return []dataplane.Credential{{Password: pw, Identity: username}}, true
}

// tunLoop routes TUN egress to the peer owning the inner destination address.
func (s *Server) tunLoop() {
	buf := make([]byte, 65535)
	for {
		n, err := s.tun.Read(buf)
		if err != nil {
			return
		}
		dst := ipv4Dst(buf[:n])
		if dst == nil {
			continue
		}
		p := s.peerByIP(dst)
		if p == nil {
			continue
		}
		p.mu.Lock()
		t, ps := p.tunnel, p.ppp
		p.mu.Unlock()
		if t != nil {
			// A non-zero target pads the PPP Information field out to it, so the
			// ESP packet this becomes is the same size whatever the inner packet
			// was. RFC 1661 5.1 sanctions the padding; ppp.IsIP trims it back.
			pkt := append([]byte(nil), buf[:n]...)
			frame := ppp.EncapsulateIPPadded(pkt, s.shaper.Target(pkt, s.mtu()))
			if ps != nil {
				frame = ps.Outbound(frame) // hy2scale P10: MPPE, when negotiated
			}
			_ = t.SendPPP(frame)
		}
	}
}

// serverPeer is one client's state on the server.
type serverPeer struct {
	srv    *Server
	cookie [8]byte
	ike    *ikev1.Session

	mu       sync.Mutex
	addr     *net.UDPAddr // where Main Mode came from
	nattAddr *net.UDPAddr // where floated IKE and ESP go
	sa       *esp.SA
	inSPI    uint32
	// hy2scale P18: the SA a rekey replaced, still accepted inbound until the
	// next rekey, since the client may send on it a little longer.
	prev    *esp.SA
	prevSPI uint32
	// hy2scale P18: a client that re-authenticates (new IKE SA, new ESP SA)
	// but keeps its L2TP tunnel reaches here through a new peer. That peer's
	// delegate is the peer owning the tunnel, whose via is the peer whose SA
	// the tunnel now runs over.
	delegate, via *serverPeer
	lastRx        atomic.Int64 // unix nanos of the last authenticated inbound
	probing       atomic.Bool
	tunnel        *Tunnel
	ppp           *ppp.ServerSession
	innerIP       net.IP

	// up is set when PPP reports the network up, which it does only after
	// MS-CHAPv2 has succeeded and IPCP has opened. Until then no IP frame from
	// this peer reaches the TUN and the TUN routes nothing back to it; the
	// group PSK that got the peer this far authenticates no user.
	up     atomic.Bool
	inner4 netip.Addr
	user   string // hy2scale P3: the MS-CHAPv2 username, set before up; P17: the matched Identity

	// l2tpPort is the inner UDP source port of the peer's last authenticated
	// L2TP datagram, the destination of ours (0: not seen yet, 1701). (hy2scale P9)
	l2tpPort atomic.Uint32
}

// noteIKEAddr records where a peer's IKE now comes from. After the float that is
// a new source port, and a NAT rebinding can change it again, so replies follow
// the address the last message actually arrived from.
func (p *serverPeer) noteIKEAddr(addr *net.UDPAddr, natt bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if natt {
		p.nattAddr = addr
	} else {
		p.addr = addr
	}
}

// noteAddr tracks the source of inbound ESP, so outbound ESP follows a peer
// whose NAT binding moves.
func (p *serverPeer) noteAddr(addr *net.UDPAddr) {
	p.mu.Lock()
	if p.nattAddr.Port != addr.Port || !p.nattAddr.IP.Equal(addr.IP) {
		p.nattAddr = addr
	}
	p.mu.Unlock()
}

func (p *serverPeer) sendIKE(msg []byte, natt bool) error {
	p.mu.Lock()
	ike, nat := p.addr, p.nattAddr
	p.mu.Unlock()
	if natt {
		_, err := p.srv.nattConn.WriteToUDP(markIKE(msg), nat)
		return err
	}
	_, err := p.srv.ikeConn.WriteToUDP(msg, ike)
	return err
}

// established reports whether phase 2 has given this peer an ESP SA, which is
// the point from which its addresses carry traffic worth stealing.
func (p *serverPeer) established() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.sa != nil
}

// handleESP opens one inbound ESP packet and hands its L2TP payload on. It
// reports whether the packet authenticated under the peer's SA, so the caller
// can follow the peer's address on that and nothing weaker.
func (p *serverPeer) handleESP(pkt []byte) (authenticated bool) {
	p.mu.Lock()
	sa, d := p.sa, p.delegate
	if p.prev != nil && len(pkt) >= 4 && binary.BigEndian.Uint32(pkt[:4]) == p.prevSPI {
		sa = p.prev // hy2scale P18
	}
	p.mu.Unlock()
	if sa == nil {
		return false
	}
	inner, nh, err := sa.Decapsulate(pkt)
	if err != nil {
		return false
	}
	p.touch()
	if nh != ipProtoUDP {
		return true // authentic, just not L2TP: nothing to deliver
	}
	if l2, port, ok := unwrapUDP(inner); ok {
		// hy2scale P18: a re-authenticated client's L2TP still belongs to the
		// tunnel it opened over its earlier IKE SA.
		target := p
		if d != nil {
			target = d
		} else if o := p.srv.adopt(p, l2); o != nil {
			target = o
		}
		target.touch()
		target.mu.Lock()
		tun := target.tunnel
		target.mu.Unlock()
		if tun == nil {
			return true
		}
		// hy2scale P9: replies go back to the port the peer's L2TP sent from.
		// Only an authenticated packet gets here, so this cannot be steered.
		target.l2tpPort.Store(uint32(port))
		tun.HandleInbound(l2)
	}
	return true
}

// touch records authenticated inbound traffic. (hy2scale P18)
func (p *serverPeer) touch() { p.lastRx.Store(time.Now().UnixNano()) }

func (p *serverPeer) idle(now time.Time) time.Duration {
	return now.Sub(time.Unix(0, p.lastRx.Load()))
}

// Rekeyed installs the ESP SA a Quick Mode on the established IKE SA
// negotiated. Outbound moves to it at once (the initiator holds its inbound
// half since QM2); the SA it replaces stays accepted inbound until the next
// rekey. (hy2scale P18)
func (p *serverPeer) Rekeyed(r ikev1.Result) {
	sa := newESPSA(r)
	p.mu.Lock()
	if p.sa == nil {
		p.mu.Unlock()
		return
	}
	drop := p.prevSPI
	p.prev, p.prevSPI = p.sa, p.inSPI
	p.sa, p.inSPI = sa, r.InSPI
	p.mu.Unlock()
	p.srv.mapSPI(r.InSPI, p)
	p.srv.nattConn.ClaimESP(r.InSPI, true) // hy2scale P12
	if drop != 0 {
		p.srv.mu.Lock()
		if p.srv.bySPI[drop] == p {
			delete(p.srv.bySPI, drop)
		}
		p.srv.mu.Unlock()
		p.srv.nattConn.ClaimESP(drop, false)
	}
	p.srv.logger.Printf("l2tp: IPsec SA rekeyed with %s (spi in=%#x out=%#x)", p.addr, r.InSPI, r.OutSPI)
}

// peersExcept snapshots every peer but p.
func (s *Server) peersExcept(p *serverPeer) []*serverPeer {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*serverPeer, 0, len(s.byCookie))
	for _, q := range s.byCookie {
		if q != p {
			out = append(out, q)
		}
	}
	return out
}

// adopt finds the tunnel an L2TP datagram from a newly keyed peer belongs to
// when it is not the peer's own: the client re-authenticated (new IKE SA and
// ESP SA) but kept the L2TP tunnel it opened over its earlier IKE SA, which a
// fresh tunnel here would discard. Only the same client qualifies: the same
// outer address, and the tunnel ID this server assigned to a tunnel that
// carried a session. The new peer then carries that tunnel. (hy2scale P18)
func (s *Server) adopt(p *serverPeer, l2 []byte) *serverPeer {
	h, err := parseHeader(l2)
	if err != nil || h.tunnelID == 0 {
		return nil
	}
	p.mu.Lock()
	own, ip := p.tunnel, p.addr.IP
	p.mu.Unlock()
	if own != nil && own.LocalTunnelID() == h.tunnelID {
		return nil
	}
	for _, q := range s.peersExcept(p) {
		q.mu.Lock()
		ok := q.delegate == nil && q.tunnel != nil && q.ppp != nil &&
			q.tunnel.LocalTunnelID() == h.tunnelID && q.addr.IP.Equal(ip)
		if ok {
			q.via = p
		}
		q.mu.Unlock()
		if !ok {
			continue
		}
		p.mu.Lock()
		p.delegate = q
		p.mu.Unlock()
		s.logger.Printf("l2tp: %s re-authenticated; its L2TP tunnel continues over the new SA", p.addr)
		return q
	}
	return nil
}

// supersede drops the peers a new session from the same client address
// replaces: a client that reconnects from scratch leaves its earlier peer
// behind, and nothing else says that one is gone. (hy2scale P18)
func (s *Server) supersede(p *serverPeer) {
	p.mu.Lock()
	at := p.nattAddr
	p.mu.Unlock()
	for _, q := range s.peersExcept(p) {
		q.mu.Lock()
		stale := q.delegate == nil && q.tunnel != nil &&
			q.nattAddr.Port == at.Port && q.nattAddr.IP.Equal(at.IP)
		q.mu.Unlock()
		if stale {
			s.removePeer(q, errors.New("superseded by a new session from the same client"))
		}
	}
}

// janitor removes peers whose client has gone without a word. Nothing in the
// protocol ends a session whose client simply disappears, so an established
// peer gone quiet is probed with an L2TP HELLO, which a live client must
// acknowledge, and removed when it does not. (hy2scale P18)
func (s *Server) janitor() {
	const (
		every      = 30 * time.Second
		quiet      = 3 * time.Minute // probe an established peer quiet this long
		noSession  = 5 * time.Minute // keyed but no L2TP session
		noSA       = 2 * time.Hour   // phase 1 only (re-authenticated ahead of use)
		retired    = 2 * time.Minute // a carrier the tunnel has moved on from
		helloAwait = 45 * time.Second
	)
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-t.C:
		}
		now := time.Now()
		for _, q := range s.peersExcept(nil) {
			q.mu.Lock()
			d, keyed, tun, ps := q.delegate, q.sa != nil, q.tunnel, q.ppp
			q.mu.Unlock()
			idle := q.idle(now)
			switch {
			case d != nil:
				d.mu.Lock()
				current := d.via == q
				d.mu.Unlock()
				if !current && idle > retired {
					s.removePeer(q, errors.New("re-authenticated again"))
				}
			case !keyed:
				if idle > noSA {
					s.removePeer(q, fmt.Errorf("no IPsec SA after %v", idle.Round(time.Second)))
				}
			case tun == nil || ps == nil:
				if idle > noSession {
					s.removePeer(q, fmt.Errorf("no L2TP session after %v", idle.Round(time.Second)))
				}
			case idle > quiet && q.probing.CompareAndSwap(false, true):
				go func(q *serverPeer, tun *Tunnel) {
					defer q.probing.Store(false)
					ctx, cancel := context.WithTimeout(context.Background(), helloAwait)
					defer cancel()
					if err := tun.SendHello(ctx); err != nil {
						s.removePeer(q, fmt.Errorf("no answer to an L2TP HELLO: %w", err))
					}
				}(q, tun)
			}
		}
	}
}

// --- ikev1.Handler ---

func (p *serverPeer) Established(r ikev1.Result) {
	p.mu.Lock()
	p.sa = newESPSA(r)
	p.inSPI = r.InSPI
	p.tunnel = NewTunnel(RoleLNS, p.espSend, p) // LNS starts passively on SCCRQ
	p.mu.Unlock()
	p.srv.mapSPI(r.InSPI, p)
	p.srv.nattConn.ClaimESP(r.InSPI, true) // hy2scale P12
	p.srv.logger.Printf("l2tp: IPsec SA established with %s (spi in=%#x out=%#x)", p.addr, r.InSPI, r.OutSPI)
}

func (p *serverPeer) Failed(err error) { p.srv.removePeer(p, err) }

func (p *serverPeer) espSend(l2tp []byte) error {
	p.mu.Lock()
	sa, to, via := p.sa, p.nattAddr, p.via
	p.mu.Unlock()
	if via != nil {
		// hy2scale P18: the tunnel now runs over a re-authenticated peer's SA.
		via.mu.Lock()
		sa, to = via.sa, via.nattAddr
		via.mu.Unlock()
	}
	if sa == nil {
		return errors.New("l2tp: ESP SA not ready")
	}
	pkt, err := sa.Encapsulate(wrapUDP(l2tp, uint16(p.l2tpPort.Load())), ipProtoUDP) // hy2scale P9
	if err != nil {
		return err
	}
	_, err = p.srv.nattConn.WriteToUDP(pkt, to)
	return err
}

// --- l2tp.Handler ---

func (p *serverPeer) SessionUp() {
	ip, err := p.srv.pool.Allocate()
	if err != nil {
		p.srv.removePeer(p, err)
		return
	}
	p.mu.Lock()
	p.innerIP = ip
	p.inner4, _ = netip.AddrFromSlice(ip.To4())
	p.ppp = ppp.NewServer(ppp.ServerConfig{
		ClientIP: ip,
		ServerIP: p.srv.gateway,
		DNS:      p.srv.cfg.DNS,
		Auth:     p.srv.auth,
	}, p.tunnel, serverPPP{p})
	ps := p.ppp
	p.mu.Unlock()
	p.srv.logger.Printf("l2tp: L2TP session up for %s, assigning %s", p.addr, ip)
	ps.Start()
}

func (p *serverPeer) DataFrame(frame []byte) {
	p.mu.Lock()
	ps := p.ppp
	p.mu.Unlock()
	if ps != nil {
		// hy2scale P10: open MPPE-encrypted frames, refuse cleartext ones
		// once MPPE is on.
		var ok bool
		if frame, ok = ps.Inbound(frame); !ok {
			return
		}
	}
	if ip, ok := ppp.IsIP(frame); ok {
		if p.up.Load() && dataplane.SourceIs(ip, p.inner4) {
			_, _ = p.srv.tun.Write(ip)
		}
		return
	}
	if ps != nil {
		ps.Receive(frame)
	}
}

func (p *serverPeer) Closed(err error) { p.srv.removePeer(p, err) }

// serverPPP adapts serverPeer to ppp.ServerHandler.
type serverPPP struct{ p *serverPeer }

// peerAddr is where the client's IKE came from (hy2scale P16).
func (p *serverPeer) peerAddr() netip.AddrPort {
	if p.addr == nil {
		return netip.AddrPort{}
	}
	return p.addr.AddrPort()
}

func (h serverPPP) Authenticated(u, pw string, nt [mschap.NTResponseLen]byte) {
	h.p.mu.Lock()
	h.p.user = u
	h.p.mu.Unlock()
}
func (h serverPPP) NetworkUp() {
	h.p.mu.Lock()
	ip := h.p.innerIP
	h.p.mu.Unlock()
	h.p.up.Store(true)
	// Mapped only now, so the TUN routes nothing to a peer that has not
	// authenticated.
	h.p.srv.mapIP(ip, h.p)
	h.p.srv.supersede(h.p) // hy2scale P18
	if cb := h.p.srv.cfg.OnSession; cb != nil {
		h.p.mu.Lock()
		user, a := h.p.user, h.p.inner4
		h.p.mu.Unlock()
		cb(true, user, a, h.p.peerAddr())
	}
	h.p.mu.Lock()
	ps := h.p.ppp
	h.p.mu.Unlock()
	mode := ""
	if ps != nil {
		mode = " (MPPE " + ps.MPPEMode() + ")" // hy2scale P10
	}
	h.p.srv.logger.Printf("l2tp: PPP up for %s%s", h.p.addr, mode)
}
func (h serverPPP) Closed(err error) { h.p.srv.removePeer(h.p, err) }

// ipv4Dst extracts the destination address from an IPv4 packet.
func ipv4Dst(pkt []byte) net.IP {
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return nil
	}
	return net.IPv4(pkt[16], pkt[17], pkt[18], pkt[19])
}
