package openvpn

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xen0bit/veepin/client"
	"github.com/xen0bit/veepin/dataplane"
	"github.com/xen0bit/veepin/internal/openvpn/control"
	"github.com/xen0bit/veepin/internal/openvpn/data"
	"github.com/xen0bit/veepin/internal/openvpn/keys"
	"github.com/xen0bit/veepin/internal/openvpn/tlswrap"
	"github.com/xen0bit/veepin/internal/openvpn/wire"
	"github.com/xen0bit/veepin/internal/pqpolicy"
	"github.com/xen0bit/veepin/internal/vlog"
)

// ServerConfig configures an OpenVPN responder and its userspace data path. It
// mirrors the client's certificate-authenticated, AES-256-GCM profile: mutual
// TLS against a shared CA, key method 2, and P_DATA_V2 with server-assigned
// peer-ids.
type ServerConfig struct {
	// CA, Cert, Key are PEM: the CA that client certificates must chain to, and
	// the server's own certificate and private key (all required).
	CA   []byte
	Cert []byte
	Key  []byte

	// ListenIP is the local address to bind the UDP socket on; empty binds all.
	ListenIP string
	// ListenPort is the UDP port to accept clients on (default 1194).
	ListenPort int

	// Pool is the internal address pool handed to clients in CIDR form (default
	// 10.8.0.0/24). Its first host is the server's tunnel address.
	Pool string
	// Pool6 is the tunnel's IPv6 prefix in CIDR form, e.g. "fd00:8::/64".
	// Empty, the default, leaves the tunnel IPv4-only.
	//
	// A client's v6 address is *derived* from its v4 one -- the v4 address's
	// offset within Pool, added to this prefix's base -- rather than drawn from
	// a second pool. That is a deliberate departure from OpenVPN's own
	// --ifconfig-ipv6-pool, and the reason is lifecycle rather than taste: a
	// second allocator is a second thing to release, on a path (reapClient)
	// that has exactly one chance to run and no peer to confirm it with.
	// Derivation is 1:1 with the v4 assignment by construction, so releasing
	// the v4 address releases both, and it makes the mapping legible --
	// 10.8.0.2 becomes fd00:8::2.
	Pool6 string
	// DNS servers pushed to clients.
	DNS []net.IP
	// MTU pushed to clients as tun-mtu (0 uses the default).
	MTU int

	// TLSCrypt and TLSAuth are an OpenVPN static key (the "OpenVPN Static key
	// V1" format) protecting the control channel, matching the client's
	// --tls-crypt / --tls-auth. TLSCrypt takes precedence. Both are optional and
	// neither changes the data channel.
	//
	// Setting one is what makes the server unanswerable to a peer that does not
	// hold the key: without it, a bare P_CONTROL_HARD_RESET_CLIENT_V2 from any
	// source is answered with a server hard reset and then the full certificate
	// flight, which is the active-probe stage of the OpenVPN fingerprinting work
	// (Xue et al., USENIX Security 2022). With one, an opener that fails the
	// HMAC is dropped before any session state exists.
	//
	// A client configured with --tls-crypt also cannot talk to a server without
	// this: the wrapping is not negotiated, so the two sides must agree.
	TLSCrypt []byte
	TLSAuth  []byte
	// Auth is the --auth digest for TLSAuth's HMAC (default SHA1). It is unused
	// with TLSCrypt, which fixes its own construction.
	Auth string
	// KeyDirection is the client's --key-direction for TLSAuth: 0 or 1, or -1
	// (the default) for a bidirectional key. The server takes the opposite
	// direction to the client automatically.
	KeyDirection int

	// TUNName is the desired TUN interface name; empty lets the kernel pick.
	TUNName string

	// Shape enables downstream traffic shaping: how much padded output each
	// inner flow is given before shaping stops for that flow, so it bounds what
	// shaping costs. A flow gets Shape/MTU padded packets whatever sizes it
	// carries. Zero, the default, disables it.
	//
	// It hides the size pattern of an inner TLS handshake, which otherwise shows
	// through as the size of the data packet carrying it (see
	// dataplane/shape.go). Clients need no support for it: the data channel
	// length-delimits its payload, so filler past the inner IP packet is
	// delimited by that packet's own header and a stock `openvpn` trims it.
	// dataplane.DefaultShapeBytes is a reasonable value.
	//
	// This is a different defence from TLSCrypt above: that one hides the
	// tunnel's own handshake from an active probe, this one hides the size
	// pattern of what the tunnel carries.
	Shape int

	// Logger receives progress logs; nil discards them.
	Logger *slog.Logger

	// PostQuantumOnly requires a post-quantum key exchange and ML-DSA
	// authentication, refusing anything less rather than negotiating down. It is
	// what the pq-openvpn registry name sets; see internal/pqpolicy for the contract
	// and doc/pq-variants-plan.md for why it is a name rather than a flag.
	PostQuantumOnly bool

	// Device, if set, replaces the kernel TUN. (hy2scale P1)
	Device dataplane.Device
	// ListenPacket, if set, opens the UDP socket. (hy2scale P2)
	ListenPacket dataplane.ListenFunc
	// VerifyUser, if set, authenticates clients by the auth-user-pass
	// credentials of key method 2; a client certificate becomes optional.
	// (hy2scale P4) It returns the identity the client is reported as.
	// (hy2scale P17)
	VerifyUser func(username, password string) (identity string, ok bool)
	// OnSession reports a client's address coming up / going away with the
	// username (or certificate common name) it authenticated as. (hy2scale P3)
	OnSession func(up bool, user string, addr netip.Addr, peer netip.AddrPort) // peer: the client's own address (hy2scale P16)

	// Proto is the transport: "udp" (the default), "tcp", or "both" -- UDP and
	// TCP on the same port. Over TCP every packet carries OpenVPN's 2-octet
	// length prefix. (hy2scale P15)
	Proto string
	// ListenStream, if set, opens the TCP listener. (hy2scale P15)
	ListenStream func(port int) (net.Listener, error)

	// RedirectGateway pushes redirect-gateway def1 (and ipv6 with
	// RedirectIPv6 on a dual-stack tunnel); PushRoutes pushes route /
	// route-ipv6 for each prefix. Clients that do not pull routes ignore both.
	// (hy2scale P14)
	RedirectGateway bool
	RedirectIPv6    bool
	PushRoutes      []netip.Prefix
}

// Transports. (hy2scale P15)
const (
	ProtoUDP  = "udp"
	ProtoTCP  = "tcp"
	ProtoBoth = "both"
)

// Validate reports whether a ServerConfig has what a server cannot start
// without. NewServer runs it; it is exported so the public package can say so
// before it opens anything.
func (c *ServerConfig) Validate() error {
	switch c.Proto {
	case "", ProtoUDP, ProtoTCP, ProtoBoth:
	default:
		return fmt.Errorf("openvpn: proto %q: udp, tcp or both", c.Proto)
	}
	switch {
	case len(c.CA) == 0:
		return errors.New("openvpn: server CA is required")
	case len(c.Cert) == 0 || len(c.Key) == 0:
		return errors.New("openvpn: server certificate and key are required")
	case len(c.TLSCrypt) > 0 && len(c.TLSAuth) > 0:
		return errors.New("openvpn: tls-crypt and tls-auth are mutually exclusive")
	}
	return nil
}

// serverWrapperFactory returns a function that mints one control-channel
// wrapper, or nil for the plain profile.
//
// It is a factory rather than a single shared Wrapper because each wrapper owns
// a send counter and an anti-replay window, and those are per-connection: one
// window shared across clients would reject the second client's packet ID 1 as
// a replay of the first's.
//
// The server takes the direction opposite the client's. tls-crypt fixes the
// client at Inverse, so the server is Normal; tls-auth follows the client's
// --key-direction, which the caller passes through unchanged.
func serverWrapperFactory(cfg *ServerConfig) (func() (control.Wrapper, error), error) {
	switch {
	case len(cfg.TLSCrypt) > 0:
		key, err := tlswrap.ParseStaticKey(cfg.TLSCrypt)
		if err != nil {
			return nil, fmt.Errorf("openvpn: tls-crypt key: %w", err)
		}
		return func() (control.Wrapper, error) { return tlswrap.NewCrypt(key, tlswrap.Normal) }, nil
	case len(cfg.TLSAuth) > 0:
		key, err := tlswrap.ParseStaticKey(cfg.TLSAuth)
		if err != nil {
			return nil, fmt.Errorf("openvpn: tls-auth key: %w", err)
		}
		digest, err := tlswrap.ParseDigest(cfg.Auth)
		if err != nil {
			return nil, fmt.Errorf("openvpn: tls-auth: %w", err)
		}
		dir := serverAuthDirection(cfg.KeyDirection)
		return func() (control.Wrapper, error) { return tlswrap.NewAuth(key, dir, digest), nil }, nil
	default:
		return nil, nil
	}
}

// serverAuthDirection mirrors authDirection: the server takes the slot pair the
// client does not. A bidirectional key (--key-direction unset) uses slot 0 both
// ways on both sides, so it is its own opposite.
func serverAuthDirection(keyDirection int) tlswrap.Direction {
	switch keyDirection {
	case 0:
		return tlswrap.Inverse
	case 1:
		return tlswrap.Normal
	default:
		return tlswrap.Bidirectional
	}
}

// Server is a running OpenVPN responder: one UDP socket serving many clients, a
// TUN device, an address pool, and the shared data-path pump. It owns the TUN but
// does not configure host networking — Gateway and Network report what a caller
// needs to do that itself.
type Server struct {
	tlsCfg *tls.Config
	// newWrapper mints a per-client control-channel wrapper, or is nil for the
	// plain profile. See serverWrapperFactory for why it is a factory.
	newWrapper func() (control.Wrapper, error)
	pool       *dataplane.AddrPool
	gateway    net.IP
	// pool6 is the tunnel's IPv6 prefix, zero when the tunnel is IPv4-only, and
	// gateway6 the server's own address inside it. There is no v6 allocator:
	// see ServerConfig.Pool6 for why a client's v6 address is derived from its
	// v4 one instead.
	pool6    netip.Prefix
	gateway6 netip.Addr
	dns      []net.IP
	mtu      int
	shape    int
	logger   *vlog.Logger
	gate     *dataplane.Gate

	listenAddr *net.UDPAddr
	listen     dataplane.ListenFunc
	// udp / tcp are the transports served; listenStream opens the TCP
	// listener, and streams maps each TCP client's identity address (the
	// pointer the pump hands back as a tunnel's peer) to its connection.
	// inMu serialises the pump's inbound side, which every transport feeds.
	// (hy2scale P15)
	udp, tcp     bool
	listenStream func(int) (net.Listener, error)
	streamLn     net.Listener
	streams      sync.Map // *net.UDPAddr -> *streamPeer
	inMu         sync.Mutex
	// pushed routing. (hy2scale P14)
	redirect, redirect6 bool
	pushRoutes          []netip.Prefix

	verifyUser func(string, string) (string, bool) // hy2scale P17
	onSession  func(bool, string, netip.Addr, netip.AddrPort)
	tun        dataplane.Device
	conn       *dataplane.PacketConn
	pump       *dataplane.Pump

	nextPeerID atomic.Uint32

	mu      sync.Mutex
	clients map[string]*serverClient

	closeOnce sync.Once
	closed    chan struct{}
}

// NewServer builds a server from cfg: it parses the certificates and pool and
// opens the TUN device. It does not bind the socket until ListenAndServe. Opening
// a TUN device requires CAP_NET_ADMIN.
func NewServer(cfg ServerConfig) (*Server, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	tlsCfg, err := serverTLSConfig(&cfg)
	if err != nil {
		return nil, fmt.Errorf("openvpn: %w", err)
	}
	newWrapper, err := serverWrapperFactory(&cfg)
	if err != nil {
		return nil, err
	}

	poolCIDR := cfg.Pool
	if poolCIDR == "" {
		poolCIDR = "10.8.0.0/24"
	}
	pool, gateway, err := dataplane.NewAddrPool(poolCIDR)
	if err != nil {
		return nil, fmt.Errorf("openvpn: pool: %w", err)
	}

	var pool6 netip.Prefix
	var gateway6 netip.Addr
	if cfg.Pool6 != "" {
		if pool6, err = netip.ParsePrefix(cfg.Pool6); err != nil {
			return nil, fmt.Errorf("openvpn: pool6: %w", err)
		}
		if !pool6.Addr().Is6() || pool6.Addr().Is4In6() {
			return nil, fmt.Errorf("openvpn: pool6 %q is not an IPv6 prefix", cfg.Pool6)
		}
		pool6 = pool6.Masked()
		// Check the prefix against the *largest* address the pool can hand out,
		// not against the gateway. The gateway is the pool's first host, so
		// deriving it proves nothing about the client at the far end -- and a
		// derivation that wrapped would put two clients on one address, which
		// is a routing bug that looks like packet loss.
		if err := prefix6Fits(pool6, pool.Network()); err != nil {
			return nil, fmt.Errorf("openvpn: pool6: %w", err)
		}
		if gateway6, err = derive6(pool6, pool.Network(), gateway); err != nil {
			return nil, fmt.Errorf("openvpn: pool6: %w", err)
		}
	}

	port := cfg.ListenPort
	if port == 0 {
		port = 1194
	}
	listenIP := net.ParseIP(cfg.ListenIP)
	if cfg.ListenIP == "" {
		listenIP = net.IPv4zero
	}
	if listenIP == nil {
		return nil, fmt.Errorf("openvpn: invalid listen IP %q", cfg.ListenIP)
	}

	logger := vlog.From(cfg.Logger)
	mtu := cfg.MTU
	if mtu == 0 {
		mtu = defaultMTU
	}

	// GSO: the kernel may hand the pump TCP super-frames to segment and batch
	// (doc/scaling-the-data-path.md); falls back to a plain TUN transparently.
	var tun dataplane.Device = cfg.Device
	if tun == nil {
		t, terr := dataplane.OpenTUNGSO(cfg.TUNName)
		if terr != nil {
			return nil, fmt.Errorf("openvpn: open TUN: %w", terr)
		}
		tun = t
	}

	return &Server{
		tlsCfg:     tlsCfg,
		newWrapper: newWrapper,
		gate:       dataplane.NewGate(dataplane.AdmissionConfig{}),
		pool:       pool,
		gateway:    gateway,
		pool6:      pool6,
		gateway6:   gateway6,
		dns:        cfg.DNS,
		mtu:        mtu,
		shape:      cfg.Shape,
		logger:     logger,
		listenAddr: &net.UDPAddr{IP: listenIP, Port: port},
		listen:     cfg.ListenPacket,
		udp:        cfg.Proto != ProtoTCP,
		tcp:        cfg.Proto == ProtoTCP || cfg.Proto == ProtoBoth,
		redirect:   cfg.RedirectGateway,
		redirect6:  cfg.RedirectIPv6,
		pushRoutes: cfg.PushRoutes,

		listenStream: cfg.ListenStream,

		verifyUser: cfg.VerifyUser,
		onSession:  cfg.OnSession,
		tun:        tun,
		clients:    make(map[string]*serverClient),
		closed:     make(chan struct{}),
	}, nil
}

// TUNName is the interface the data path is bound to.
func (s *Server) TUNName() string { return s.tun.Name() }

// Gateway is the server's own tunnel-side address (the pool's first host).
func (s *Server) Gateway() net.IP { return s.gateway }

// Network is the tunnel subnet, for routing and NAT rules.
func (s *Server) Network() *net.IPNet { return s.pool.Network() }

// Gateway6 is the server's own tunnel-side IPv6 address, or the zero Addr when
// the server was configured without an IPv6 prefix.
//
// It and Network6 implement client.DualStackServer, which carries the v6 half
// through to internal/hostnet: the interface address, forwarding, and the
// ip6tables MASQUERADE and FORWARD rules. Without them a client could be pushed
// a v6 address it could not reach anything with.
func (s *Server) Gateway6() netip.Addr { return s.gateway6 }

// Network6 is the tunnel's IPv6 prefix, for routing and NAT rules.
func (s *Server) Network6() netip.Prefix { return s.pool6 }

// Server implements client.DualStackServer. Asserted here so renaming either
// method is a compile error rather than a listener that silently stops
// configuring v6.
var _ client.DualStackServer = (*Server)(nil)

// prefix6Fits reports whether every address the v4 pool can hand out maps to a
// distinct address inside prefix. A /64 has 64 host bits and a /24 pool needs
// eight, so this only refuses a deliberately tiny prefix -- where silently
// wrapping two clients onto one address would be far worse.
func prefix6Fits(prefix netip.Prefix, network *net.IPNet) error {
	poolBits, _ := network.Mask.Size()
	need := 32 - poolBits
	if host := 128 - prefix.Bits(); host < need {
		return fmt.Errorf("%s has %d host bits, too few for the %d a %s pool needs",
			prefix, host, need, network)
	}
	return nil
}

// client6 is the IPv6 address a client holding ip is given, or false when the
// server has no v6 prefix. A derivation that fails here cannot: NewServer has
// already proved the prefix has room for every address the pool can hand out.
func (s *Server) client6(ip net.IP) (netip.Addr, bool) {
	if !s.pool6.IsValid() {
		return netip.Addr{}, false
	}
	addr, err := derive6(s.pool6, s.pool.Network(), ip)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr, true
}

// derive6 maps an address inside the v4 pool to its address inside the v6
// prefix, by adding the v4 address's offset within its network to the prefix's
// base. 10.8.0.2 in 10.8.0.0/24 under fd00:8::/64 becomes fd00:8::2.
//
// The mapping is total and injective over the pool, which is what lets it stand
// in for a second allocator: two clients cannot collide because their v4
// addresses cannot, and nothing has to be released because nothing was taken.
func derive6(prefix netip.Prefix, network *net.IPNet, ip net.IP) (netip.Addr, error) {
	v4 := ip.To4()
	base := network.IP.To4()
	if v4 == nil || base == nil {
		return netip.Addr{}, fmt.Errorf("%s is not an IPv4 address in %s", ip, network)
	}
	offset := binary.BigEndian.Uint32(v4) - binary.BigEndian.Uint32(base)

	addr := prefix.Addr().As16()
	binary.BigEndian.PutUint32(addr[12:16], binary.BigEndian.Uint32(addr[12:16])+offset)
	return netip.AddrFrom16(addr), nil
}

// ListenAndServe binds the UDP socket, starts the data path, and serves clients
// until Close. It blocks.
func (s *Server) ListenAndServe() error {
	if s.udp {
		if s.listen != nil {
			pc, err := s.listen(s.listenAddr.Port)
			if err != nil {
				return fmt.Errorf("openvpn: listen: %w", err)
			}
			s.conn = pc
		} else {
			conn, err := net.ListenUDP("udp", s.listenAddr)
			if err != nil {
				return fmt.Errorf("openvpn: listen: %w", err)
			}
			s.conn = dataplane.NewPacketConn(conn)
		}
	}
	if s.tcp { // hy2scale P15
		var ln net.Listener
		var err error
		if s.listenStream != nil {
			ln, err = s.listenStream(s.listenAddr.Port)
		} else {
			ln, err = net.ListenTCP("tcp", &net.TCPAddr{IP: s.listenAddr.IP, Port: s.listenAddr.Port})
		}
		if err != nil {
			if s.conn != nil {
				s.conn.Close()
			}
			return fmt.Errorf("openvpn: listen tcp: %w", err)
		}
		s.streamLn = ln
	}

	// The pump routes TUN packets to a client tunnel by destination /32, and sends
	// each encapsulated packet to that tunnel's current peer address; inbound data
	// packets are demuxed by their P_DATA_V2 peer-id.
	s.pump = dataplane.NewPump(s.tun, s.sendTo, serverDataDemux, s.logger.Slog())
	// GSO bursts flush with one sendmmsg, source-pinned like every send.
	s.pump.SetBatchSender(func(pkts [][]byte, to *net.UDPAddr) {
		if to == nil {
			return
		}
		if sp := s.stream(to); sp != nil {
			for _, p := range pkts {
				sp.send(p)
			}
			return
		}
		if s.conn == nil {
			return
		}
		if _, werr := s.conn.WriteBatch(pkts, to); werr != nil {
			s.logger.Printf("openvpn: batch send to %s: %v", to, werr)
		}
	})
	s.pump.SetInnerMTU(s.mtu)
	if s.shape > 0 {
		s.pump.SetShaper(dataplane.NewShaper(dataplane.ShapeConfig{Bytes: s.shape}))
		s.logger.Printf("openvpn: downstream shaping on, %d bytes per flow", s.shape)
	}
	go s.pump.Run()

	s.logger.Printf("openvpn: listening on %s (udp %v, tcp %v), gateway %s", s.listenAddr, s.udp, s.tcp, s.gateway)
	if s.streamLn != nil {
		if !s.udp {
			s.acceptLoop(s.streamLn)
			return nil
		}
		go s.acceptLoop(s.streamLn)
	}
	s.readLoop()
	return nil
}

// sendTo sends one datagram to a client: over its TCP connection when it has
// one, else on the UDP socket. (hy2scale P15)
func (s *Server) sendTo(pkt []byte, to *net.UDPAddr) {
	if to == nil {
		return
	}
	if sp := s.stream(to); sp != nil {
		sp.send(pkt)
		return
	}
	if s.conn == nil {
		return
	}
	if _, werr := s.conn.WriteToUDP(pkt, to); werr != nil {
		s.logger.Printf("openvpn: send to %s: %v", to, werr)
	}
}

// stream is the TCP connection whose identity address is to, or nil.
func (s *Server) stream(to *net.UDPAddr) *streamPeer {
	if !s.tcp {
		return nil
	}
	if v, ok := s.streams.Load(to); ok {
		return v.(*streamPeer)
	}
	return nil
}

// streamPeer is one TCP client connection. Writes go through a queue drained
// by one goroutine, so a slow client stalls only itself; when its queue is
// full, packets to it are dropped as a congested UDP path would drop them
// (the control channel retransmits). (hy2scale P15)
type streamPeer struct {
	conn net.Conn
	out  chan []byte
	done chan struct{}
	once sync.Once
}

const streamQueue = 512

func (p *streamPeer) send(pkt []byte) {
	if len(pkt) > 0xffff {
		return
	}
	b := make([]byte, 2+len(pkt))
	binary.BigEndian.PutUint16(b, uint16(len(pkt)))
	copy(b[2:], pkt)
	select {
	case p.out <- b:
	case <-p.done:
	default:
	}
}

func (p *streamPeer) writeLoop() {
	w := bufio.NewWriterSize(p.conn, 64<<10)
	for {
		select {
		case b := <-p.out:
			if _, err := w.Write(b); err != nil {
				p.close()
				return
			}
			for more := true; more; {
				select {
				case b = <-p.out:
					if _, err := w.Write(b); err != nil {
						p.close()
						return
					}
				default:
					more = false
				}
			}
			if err := w.Flush(); err != nil {
				p.close()
				return
			}
		case <-p.done:
			return
		}
	}
}

func (p *streamPeer) close() {
	p.once.Do(func() {
		close(p.done)
		p.conn.Close()
	})
}

// acceptLoop serves TCP clients until the listener closes. (hy2scale P15)
func (s *Server) acceptLoop(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			select {
			case <-s.closed:
				return
			default:
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			s.logger.Printf("openvpn: tcp accept: %v", err)
			return
		}
		go s.serveStream(c)
	}
}

// serveStream reads one TCP client's length-prefixed packets: the first must
// open a session (a hard reset), control packets then go to it and data
// packets to the pump. Closing the connection ends the session.
func (s *Server) serveStream(c net.Conn) {
	addr := &net.UDPAddr{} // identity in the pump: compared by pointer
	if ta, ok := c.RemoteAddr().(*net.TCPAddr); ok {
		addr.IP, addr.Port, addr.Zone = ta.IP, ta.Port, ta.Zone
	}
	sp := &streamPeer{conn: c, out: make(chan []byte, streamQueue), done: make(chan struct{})}
	s.streams.Store(addr, sp)
	go sp.writeLoop()
	var cl *serverClient
	defer func() {
		sp.close()
		if cl != nil {
			cl.ch.Close()
		}
		s.streams.Delete(addr)
	}()

	r := bufio.NewReaderSize(c, 64<<10)
	buf := make([]byte, 0xffff)
	pkts := make([][]byte, 1)
	froms := []*net.UDPAddr{addr}
	var hdr [2]byte
	_ = c.SetReadDeadline(time.Now().Add(handshakeTimeout))
	for {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(hdr[:]))
		if _, err := io.ReadFull(r, buf[:n]); err != nil {
			return
		}
		pkt := buf[:n]
		op, keyID, ok := wire.Opcode(pkt)
		if !ok {
			continue
		}
		switch {
		case data.IsDataOpcode(op):
			pkts[0] = pkt
			s.inMu.Lock()
			s.pump.HandleInboundBatch(pkts, froms)
			s.inMu.Unlock()
		case wire.IsControl(op):
			cp := append([]byte(nil), pkt...)
			if cl != nil {
				s.deliver(cl, op, keyID, cp) // hy2scale P19: by key state
				continue
			}
			if op != wire.PControlHardResetClientV2 || !s.authenticateOpener(cp) {
				return
			}
			if r := s.gate.Admit(addr); r != dataplane.Admitted {
				s.logger.Warnf("openvpn: refusing new tcp client %s: %v", addr, r)
				return
			}
			ncl, err := s.newClient(addr, keyID, func(b []byte) error { sp.send(b); return nil })
			if err != nil {
				s.gate.Done()
				s.logger.Printf("openvpn: tcp client %s: %v", addr, err)
				return
			}
			ncl.key, ncl.stream = "tcp:"+addr.String(), sp
			s.mu.Lock()
			s.clients[ncl.key] = ncl
			s.mu.Unlock()
			cl = ncl
			cl.ch.Deliver(cp)
			go func() {
				defer s.gate.Done()
				s.handshake(cl)
			}()
			// established sessions are reaped for silence by serveClient,
			// which closes the connection
			_ = c.SetReadDeadline(time.Time{})
		}
	}
}

// readLoop reads datagrams from every client on the shared socket and dispatches
// each by opcode: data packets to the pump, control packets to the owning (or a
// new) client session. Reads are batched (dataplane.PacketConn.ReadBatch): one
// recvmmsg drains up to readBatch datagrams under load and blocks like a plain
// read when idle.
func (s *Server) readLoop() {
	const readBatch = 16
	bufs := make([][]byte, readBatch)
	for i := range bufs {
		bufs[i] = make([]byte, 65535)
	}
	sizes := make([]int, readBatch)
	froms := make([]*net.UDPAddr, readBatch)
	dataPkts := make([][]byte, 0, readBatch)
	dataFroms := make([]*net.UDPAddr, 0, readBatch)
	for {
		n, err := s.conn.ReadBatch(bufs, sizes, froms)
		dataPkts, dataFroms = dataPkts[:0], dataFroms[:0]
		for i := range n {
			pkt, from := bufs[i][:sizes[i]], froms[i]
			op, keyID, ok := wire.Opcode(pkt)
			if !ok {
				continue
			}
			switch {
			case data.IsDataOpcode(op):
				// Collected without a copy: the whole batch goes to the pump
				// at once so inbound TCP can coalesce (GRO); the pump decrypts
				// in place and writes the TUN before returning — bufs[i] is
				// not touched again until the next ReadBatch.
				dataPkts = append(dataPkts, pkt)
				dataFroms = append(dataFroms, from)
			case wire.IsControl(op):
				// Copied out: control handling queues the packet to the owning
				// session, beyond this batch's buffers.
				s.handleControl(op, keyID, append([]byte(nil), pkt...), from)
			}
		}
		if len(dataPkts) > 0 {
			s.inMu.Lock() // hy2scale P15: TCP clients feed the pump too
			s.pump.HandleInboundBatch(dataPkts, dataFroms)
			s.inMu.Unlock()
		}
		if err != nil {
			return // socket closed
		}
	}
}

// handleControl routes a control datagram to its client session, creating one
// when a new client opens with a hard reset.
func (s *Server) handleControl(op, keyID uint8, pkt []byte, from *net.UDPAddr) {
	key := from.String()
	s.mu.Lock()
	cl, exists := s.clients[key]
	if !exists {
		if op != wire.PControlHardResetClientV2 {
			s.mu.Unlock()
			return // not a known session and not a new-connection opener
		}
		// With a protected control channel, prove the opener holds the static
		// key before anything is created for it. This has to happen here rather
		// than inside the Channel, because constructing a Channel queues the
		// server hard reset immediately — so by the time Unwrap could reject the
		// packet, the reply an active prober is looking for has already gone out.
		//
		// Failing here costs the prober a datagram and yields silence.
		if !s.authenticateOpener(pkt) {
			s.mu.Unlock()
			return
		}
		// A new session means a TLS handshake and the key exchange behind it,
		// all for an unauthenticated peer on a spoofable UDP source.
		if r := s.gate.Admit(from); r != dataplane.Admitted {
			s.mu.Unlock()
			s.logger.Warnf("openvpn: refusing new client %s: %v", from, r)
			return
		}
		dst := *from
		cl, err := s.newClient(from, keyID, func(b []byte) error {
			_, err := s.conn.WriteToUDP(b, &dst)
			return err
		})
		if err != nil {
			s.gate.Done()
			s.mu.Unlock()
			s.logger.Printf("openvpn: client %s: %v", from, err)
			return
		}
		cl.key = key
		s.clients[key] = cl
		s.mu.Unlock()
		cl.ch.Deliver(pkt)
		go func() {
			// The reservation is held for the whole handshake, which is the
			// expensive part; once it returns the client is either established
			// or gone.
			defer s.gate.Done()
			s.handshake(cl)
		}()
		return
	}
	s.mu.Unlock()
	s.deliver(cl, op, keyID, pkt)
}

// deliver hands an established session's control packet to the channel of
// its key state: the first one, or one the client opened later with a soft
// reset (key renegotiation), which is created here. (hy2scale P19)
func (s *Server) deliver(cl *serverClient, op, keyID uint8, pkt []byte) {
	if keyID == cl.keyID {
		cl.ch.Deliver(pkt)
		return
	}
	cl.renegoMu.Lock()
	ch := cl.renego[keyID]
	if ch == nil {
		if op != wire.PControlSoftResetV1 || !cl.up.Load() {
			cl.renegoMu.Unlock()
			return
		}
		var err error
		ch, err = control.NewServerRenegotiation(cl.send, keyID, controlTimeout, cl.wrap, cl.ch.LocalSessionID())
		if err != nil {
			cl.renegoMu.Unlock()
			s.logger.Warnf("openvpn: client %s: key %d: %v", cl.addr, keyID, err)
			return
		}
		if cl.renego == nil {
			cl.renego = map[uint8]*control.Channel{}
		}
		// the key state before the latest stays (its packets may still be in
		// flight); older ones go
		for id, old := range cl.renego {
			if id != cl.renegoLast {
				old.Close()
				delete(cl.renego, id)
			}
		}
		cl.renego[keyID] = ch
		cl.renegoLast = keyID
		go s.renegotiate(cl, keyID, ch)
	}
	cl.renegoMu.Unlock()
	ch.Deliver(pkt)
}

// renegotiate runs a new key state the client opened with a soft reset: TLS
// again over its own channel and the key_method_2 exchange (no push), then
// the tunnel accepts the new key at once and sends with it once the client
// has acknowledged the server's keys — so it holds them before the first
// packet under them arrives. The previous key keeps decrypting meanwhile.
// (hy2scale P19)
func (s *Server) renegotiate(cl *serverClient, keyID uint8, ch *control.Channel) {
	deadline := time.Now().Add(handshakeTimeout)
	_ = ch.SetDeadline(deadline)
	fail := func(reason string) {
		s.logger.Warnf("openvpn: client %s key %d renegotiation failed: %s", cl.addr, keyID, reason)
	}
	tlsConn := tls.Server(ch, s.tlsCfg)
	if err := tlsConn.Handshake(); err != nil {
		fail(fmt.Sprintf("TLS handshake: %v", err))
		return
	}
	hello, err := readClientKeys(tlsConn)
	if err != nil {
		fail(fmt.Sprintf("read client keys: %v", err))
		return
	}
	// A client that sends credentials again has them checked again; one that
	// does not (a cached-away password) keeps the identity it was admitted
	// with — the session ID, its source and the control-channel key already
	// tie this key state to that session.
	if s.verifyUser != nil && hello.Username != "" {
		id, ok := s.verifyUser(hello.Username, hello.Password)
		if !ok || id != cl.user {
			_, _ = tlsConn.Write([]byte("AUTH_FAILED\x00"))
			s.reapClient(cl, fmt.Sprintf("renegotiation: credentials for %q refused", hello.Username))
			return
		}
	}
	serverKS, err := keys.NewServerKeySource()
	if err != nil {
		fail(err.Error())
		return
	}
	remoteSID, _ := ch.RemoteSessionID()
	ks2 := &keys.KeySource2{Client: hello.KeySource, Server: *serverKS}
	dk := ks2.Derive(keys.SessionID(remoteSID), keys.SessionID(ch.LocalSessionID()), true)
	cipher, err := data.New(dk, cl.peerID, keyID)
	if err != nil {
		fail(fmt.Sprintf("data cipher: %v", err))
		return
	}
	// accepted before the client can have it, so its first packet under it
	// is never dropped
	cl.tunnel.addKey(keyID, cipher)
	if _, err := tlsConn.Write(serverKS.MarshalServer(s.occOptions(cl.stream != nil, cl.tunnel.comp))); err != nil {
		fail(fmt.Sprintf("send server keys: %v", err))
		return
	}
	if !ch.WaitAcked(time.Until(deadline)) {
		fail("the client did not acknowledge the server's keys")
		return
	}
	_ = ch.SetDeadline(time.Time{})
	cl.tunnel.useKey(keyID)
	s.logger.Printf("openvpn: client %s renegotiated, key %d", cl.addr, keyID)
}

// authenticateOpener reports whether a would-be new client's first datagram
// carries a valid control-channel wrapping. It always passes on the plain
// profile, which has nothing to check.
//
// The wrapper it builds is thrown away: its only job is to answer the question,
// and the session gets a fresh one whose anti-replay window has not yet seen
// this packet. That costs one extra HMAC per connection attempt — per
// connection, never per packet — and keeps the check from having to reach into
// the Channel's state.
func (s *Server) authenticateOpener(pkt []byte) bool {
	if s.newWrapper == nil {
		return true
	}
	w, err := s.newWrapper()
	if err != nil {
		return false
	}
	_, err = w.Unwrap(pkt)
	return err == nil
}

// newClient builds the control channel for a freshly-seen client; send carries
// its control packets (the shared UDP socket, or its TCP connection).
func (s *Server) newClient(from *net.UDPAddr, keyID uint8, send func([]byte) error) (*serverClient, error) {
	var wrap control.Wrapper
	if s.newWrapper != nil {
		var err error
		if wrap, err = s.newWrapper(); err != nil {
			return nil, fmt.Errorf("control channel wrapper: %w", err)
		}
	}
	ch, err := control.NewServer(send, keyID, controlTimeout, wrap)
	if err != nil {
		return nil, fmt.Errorf("control channel: %w", err)
	}
	return &serverClient{ch: ch, addr: from, keyID: keyID, send: send, wrap: wrap}, nil
}

// handshake runs the server side of the post-reset negotiation for one client:
// TLS, the key_method_2 exchange, and the config push, then installs the client's
// data tunnel in the pump.
func (s *Server) handshake(cl *serverClient) {
	deadline := time.Now().Add(handshakeTimeout)
	_ = cl.ch.SetDeadline(deadline)

	tlsConn := tls.Server(cl.ch, s.tlsCfg)
	if err := tlsConn.Handshake(); err != nil {
		s.dropClient(cl, fmt.Sprintf("TLS handshake: %v", err))
		return
	}
	s.logger.Printf("openvpn: client %s TLS established, reading keys", cl.addr)

	hello, err := readClientKeys(tlsConn)
	if err != nil {
		s.dropClient(cl, fmt.Sprintf("read client keys: %v", err))
		return
	}
	// hy2scale P4: auth-user-pass, and the identity reported to OnSession.
	if st := tlsConn.ConnectionState(); len(st.PeerCertificates) > 0 {
		cl.user = st.PeerCertificates[0].Subject.CommonName
	}
	// A refusal is answered the way OpenVPN's own server does: after the key
	// exchange, as the reply to PUSH_REQUEST, where clients expect it.
	authErr := ""
	if s.verifyUser != nil {
		switch {
		case hello.Username == "" && cl.user == "":
			authErr = "no credentials"
		case hello.Username != "":
			// hy2scale P17: the session reports the identity the password matched.
			if id, ok := s.verifyUser(hello.Username, hello.Password); ok {
				cl.user = id
			} else {
				authErr = fmt.Sprintf("bad credentials for %q", hello.Username)
			}
		}
	}

	serverKS, err := keys.NewServerKeySource()
	if err != nil {
		s.dropClient(cl, err.Error())
		return
	}
	comp := clientCompresses(hello.Options) // hy2scale P13
	if _, err := tlsConn.Write(serverKS.MarshalServer(s.occOptions(cl.stream != nil, comp))); err != nil {
		s.dropClient(cl, fmt.Sprintf("send server keys: %v", err))
		return
	}

	if err := readPushRequest(tlsConn); err != nil {
		s.dropClient(cl, fmt.Sprintf("await push request: %v", err))
		return
	}
	if authErr != "" {
		s.authFailed(tlsConn, cl, authErr)
		return
	}

	ip, err := s.pool.Allocate()
	if err != nil {
		s.dropClient(cl, fmt.Sprintf("allocate address: %v", err))
		return
	}
	peerID := s.nextPeerID.Add(1)

	// Derive the AES-256-GCM data keys as the server (the reverse direction of the
	// client), and build the cipher tagged with the peer-id we just assigned.
	remoteSID, _ := cl.ch.RemoteSessionID()
	clientSID := keys.SessionID(remoteSID)
	serverSID := keys.SessionID(cl.ch.LocalSessionID())
	ks2 := &keys.KeySource2{Client: hello.KeySource, Server: *serverKS}
	dk := ks2.Derive(clientSID, serverSID, true)
	cipher, err := data.New(dk, peerID, cl.keyID)
	if err != nil {
		s.pool.Release(ip)
		s.dropClient(cl, fmt.Sprintf("data cipher: %v", err))
		return
	}

	if _, err := tlsConn.Write(s.buildPushReply(ip, peerID, hello.PeerInfo, comp)); err != nil {
		s.pool.Release(ip)
		s.dropClient(cl, fmt.Sprintf("send push reply: %v", err))
		return
	}
	_ = cl.ch.SetDeadline(time.Time{})

	ipAddr, _ := netip.AddrFromSlice(ip.To4())
	routes := []netip.Prefix{netip.PrefixFrom(ipAddr, 32)}
	if addr6, ok := s.client6(ip); ok {
		// The pump's route trie is per-family, so a /128 beside the /32 is all
		// that is needed for outbound v6 to find this client.
		routes = append(routes, netip.PrefixFrom(addr6, 128))
	}
	tun := &serverTunnel{
		peerID: peerID,
		routes: routes,
		comp:   comp,
	}
	tun.keys.Store(newTunnelKeys(cl.keyID, cipher))
	tun.peer.Store(cl.addr)

	cl.tunnel = tun
	cl.assignedIP = ip
	cl.upAt = time.Now()
	cl.helloOptions, cl.peerID = hello.Options, peerID
	s.pump.AddTunnel(tun)
	cl.up.Store(true)

	s.reportSession(cl, true)
	s.logger.Printf("openvpn: client %s up, assigned %s (peer-id %d)", cl.addr, ip, peerID)
	go s.serveClient(cl)
}

// reportSession tells onSession about each tunnel address of cl: the IPv4
// one and, on a dual-stack tunnel, the IPv6 one derived from it. (hy2scale P7)
func (s *Server) reportSession(cl *serverClient, up bool) {
	if s.onSession == nil {
		return
	}
	var peer netip.AddrPort // hy2scale P16
	switch {
	case cl.addr != nil:
		peer = cl.addr.AddrPort()
	case cl.stream != nil && cl.stream.conn != nil:
		if ta, ok := cl.stream.conn.RemoteAddr().(*net.TCPAddr); ok {
			peer = ta.AddrPort()
		}
	}
	if a, ok := netip.AddrFromSlice(cl.assignedIP.To4()); ok {
		s.onSession(up, cl.user, a, peer)
	}
	if a6, ok := s.client6(cl.assignedIP); ok {
		s.onSession(up, cl.user, a6, peer)
	}
}

// serveClient owns one established client for as long as it is alive. It sends
// the data-channel ping the pushed keepalive promises, and it is the only thing
// that ever notices the client is gone. Both are on one ticker because they are
// the same question asked in opposite directions.
//
// A UDP client never says goodbye. It stops answering, and if nothing is
// listening for that silence its address, its tunnel and its map entry stay
// behind for the life of the process -- which is what this server did until
// this function did more than ping.
func (s *Server) serveClient(cl *serverClient) {
	tick := time.NewTicker(keepaliveInterval)
	defer tick.Stop()
	for {
		select {
		case <-s.closed:
			// The server is going away and is closing the pump and the TUN
			// behind us. Reaping here would release into an allocator nobody
			// will read again, through a pump that is already shutting down.
			return
		case <-cl.ch.Closed():
			s.reapClient(cl, "control channel closed")
			return
		case <-tick.C:
			if silent, gone := s.silentFor(cl); gone {
				s.reapClient(cl, fmt.Sprintf("silent for %s", silent.Round(time.Second)))
				return
			}
			// hy2scale P13: a ping is framed like every data packet
			pkt, err := cl.tunnel.sealer().Seal(cl.tunnel.frame(nil, data.Ping))
			if err != nil {
				return
			}
			s.sendTo(pkt, cl.tunnel.PeerAddr())
		}
	}
}

// silentFor reports how long the client has been silent, and whether that is
// past pingRestart.
//
// The clock is the pump's own per-tunnel LastSeen, which moves on any
// authenticated inbound packet -- including a keepalive ping, which decapsulates
// to nothing and is counted anyway for exactly this reason. So an idle tunnel
// with a present client is never reaped, and the check costs the data path
// nothing: it reads a counter the hot path was already writing.
func (s *Server) silentFor(cl *serverClient) (time.Duration, bool) {
	last := cl.upAt
	if st, ok := s.pump.TunnelStats(cl.tunnel); ok && !st.LastSeen.IsZero() {
		last = st.LastSeen
	}
	d := time.Since(last)
	return d, d > pingRestart
}

// reapClient tears down an established client: the tail of handshake undone, in
// reverse. It is idempotent -- the liveness tick and a closed control channel
// can both reach it -- and it is the only path that releases an address.
func (s *Server) reapClient(cl *serverClient, reason string) {
	if !cl.reaped.CompareAndSwap(false, true) {
		return
	}
	cl.ch.Close()
	cl.renegoMu.Lock()
	for _, ch := range cl.renego {
		ch.Close()
	}
	cl.renegoMu.Unlock()
	if cl.stream != nil {
		cl.stream.close() // hy2scale P15
	}
	s.pump.RemoveTunnel(cl.tunnel)
	s.reportSession(cl, false)
	s.pool.Release(cl.assignedIP)

	s.mu.Lock()
	// Only when the map still names THIS session. A client that reconnected
	// from the same address before its old session was reaped owns the key now,
	// and deleting it would strand the new session's control channel while
	// leaving its tunnel in the pump -- a worse leak than the one being fixed.
	if cur, ok := s.clients[cl.key]; ok && cur == cl {
		delete(s.clients, cl.key)
	}
	s.mu.Unlock()

	s.logger.Printf("openvpn: client %s down, released %s: %s", cl.addr, cl.assignedIP, reason)
}

// authFailed tells the client its credentials were refused, then drops it.
// (hy2scale P4)
func (s *Server) authFailed(tlsConn *tls.Conn, cl *serverClient, reason string) {
	_, _ = tlsConn.Write([]byte("AUTH_FAILED\x00"))
	time.Sleep(200 * time.Millisecond) // let the control channel carry it
	s.dropClient(cl, "auth: "+reason)
}

// dropClient tears down a half-open client after a handshake failure.
func (s *Server) dropClient(cl *serverClient, reason string) {
	s.logger.Warnf("openvpn: client %s dropped: %s", cl.addr, reason)
	cl.ch.Close()
	if cl.stream != nil {
		cl.stream.close() // hy2scale P15
	}
	s.mu.Lock()
	if cur, ok := s.clients[cl.key]; ok && cur == cl {
		delete(s.clients, cl.key)
	}
	s.mu.Unlock()
}

// occOptions is the server's advisory OCC options string, matching the client's
// AES-256-GCM profile from the responder side.
//
// hy2scale P11: the MTU in it is the configured one, as pushed, rather than
// OpenVPN's 1500 default. link-mtu is tun-mtu plus the 49 octets the AES-GCM
// data channel adds over UDPv4, the figure OpenVPN's own server reports.
//
// hy2scale P13/P15: the proto is the client's transport, and comp-lzo is
// listed for a client that has compression on, as OpenVPN's own server does.
func (s *Server) occOptions(tcp, comp bool) string {
	proto, link := "UDPv4", s.mtu+49
	if tcp {
		proto, link = "TCPv4_SERVER", s.mtu+51
	}
	c := ""
	if comp {
		c, link = ",comp-lzo", link+1
	}
	return fmt.Sprintf("V4,dev-type tun,link-mtu %d,tun-mtu %d,proto %s%s,cipher AES-256-GCM,auth [null-digest],keysize 256,key-method 2,tls-server",
		link, s.mtu, proto, c)
}

// peerVersionAtLeast reports whether a client's IV_VER is at least
// major.minor; a client that sends none is taken to be old.
func peerVersionAtLeast(peerInfo string, major, minor int) bool {
	for _, line := range strings.Split(peerInfo, "\n") {
		if k, v, _ := strings.Cut(strings.TrimSpace(line), "="); k == "IV_VER" {
			var ma, mi int
			if _, err := fmt.Sscanf(v, "%d.%d", &ma, &mi); err == nil {
				return ma > major || ma == major && mi >= minor
			}
		}
	}
	return false
}

// peerTakesPushedMTU reports whether a client applies a pushed tun-mtu: OpenVPN
// 2.6 does (it announces IV_MTU), while 2.4 and 2.5 refuse the option with an
// error in their log. Such clients take the MTU from their own config, which
// the exported profile sets. (hy2scale P11)
func peerTakesPushedMTU(peerInfo string) bool {
	return strings.Contains(peerInfo, "IV_MTU=") || peerVersionAtLeast(peerInfo, 2, 6)
}

// occMagic opens an OCC message on the data channel (OpenVPN occ.h): option
// queries, MTU probes, and the explicit-exit-notify a UDP client sends on the
// way out. None carries IP, and none is an error. (hy2scale P11)
var occMagic = []byte{0x28, 0x7f, 0x34, 0x6b, 0xd4, 0xef, 0x7a, 0x81, 0x2d, 0x56, 0xb8, 0xd3, 0xaf, 0xc5, 0x45, 0x9c}

// buildPushReply constructs the NUL-terminated PUSH_REPLY: the subnet-topology
// address assignment, the tunnel gateway, the negotiated cipher and peer-id, the
// keepalive timers, and any DNS servers.
func (s *Server) buildPushReply(ip net.IP, peerID uint32, peerInfo string, comp bool) []byte {
	var b strings.Builder
	b.WriteString("PUSH_REPLY")
	fmt.Fprintf(&b, ",route-gateway %s", s.gateway)
	b.WriteString(",topology subnet")
	b.WriteString(",ping 10,ping-restart 60")
	fmt.Fprintf(&b, ",ifconfig %s %s", ip, s.pool.Netmask())
	if addr6, ok := s.client6(ip); ok {
		// RFC-free territory: this is OpenVPN's own option, and its argument
		// order is the client's address first and the peer's second -- the
		// opposite way round from --ifconfig on the command line, which names
		// the local address then the remote. Getting it backwards produces a
		// client that configures the server's address on its own interface,
		// which looks like a routing problem and is not one.
		fmt.Fprintf(&b, ",ifconfig-ipv6 %s/%d %s", addr6, s.pool6.Bits(), s.gateway6)
		if peerVersionAtLeast(peerInfo, 2, 5) { // hy2scale P11: 2.4 refuses it
			fmt.Fprintf(&b, ",route-ipv6-gateway %s", s.gateway6)
		}
	}
	for _, d := range s.dns {
		fmt.Fprintf(&b, ",dhcp-option DNS %s", d)
	}
	// hy2scale P14: routing for clients that pull it
	if s.redirect {
		if s.redirect6 && s.pool6.IsValid() {
			b.WriteString(",redirect-gateway def1 ipv6")
		} else {
			b.WriteString(",redirect-gateway def1")
		}
	}
	for _, r := range s.pushRoutes {
		switch {
		case r.Addr().Is4():
			fmt.Fprintf(&b, ",route %s %s", r.Masked().Addr(), net.IP(net.CIDRMask(r.Bits(), 32)))
		case s.pool6.IsValid():
			fmt.Fprintf(&b, ",route-ipv6 %s", r.Masked())
		}
	}
	// hy2scale P13: keep the client's compression framing, without compression
	if comp {
		b.WriteString(",comp-lzo no")
	}
	if peerTakesPushedMTU(peerInfo) { // hy2scale P11
		fmt.Fprintf(&b, ",tun-mtu %d", s.mtu)
	}
	b.WriteString(",cipher AES-256-GCM")
	fmt.Fprintf(&b, ",peer-id %d", peerID)
	return append([]byte(b.String()), 0)
}

// Close stops the server: the socket, the pump, and the TUN. It is idempotent.
func (s *Server) Close() error {
	s.closeOnce.Do(func() {
		close(s.closed)
		if s.pump != nil {
			s.pump.Close()
		}
		if s.conn != nil {
			s.conn.Close()
		}
		if s.streamLn != nil { // hy2scale P15
			s.streamLn.Close()
		}
		s.streams.Range(func(_, v any) bool { v.(*streamPeer).close(); return true })
		if s.tun != nil {
			s.tun.Close()
		}
	})
	return nil
}

// Abandon implements client.AbandonableServer. It closes the TUN directly, so
// an abandoned listener's packet pump unparks and its fd is released even
// though Close never returned. See client.AbandonableServer for why this is not
// simply Close.
//
// The TUN is set in NewServer and never reassigned, so this reads it without the
// lock Close takes -- deliberately, because a wedged Close may be holding that
// lock. The nil check mirrors Close's.
func (s *Server) Abandon() {
	if s.tun != nil {
		s.tun.Close()
	}
}

// Server implements client.AbandonableServer, so the supervisor can take its
// descriptors back when Close overruns. Asserted here because the interface is
// found by type assertion at the one call site: without this, a renamed or
// re-signatured Abandon compiles fine and the assertion silently starts failing,
// which reads as the leak coming back.
var _ client.AbandonableServer = (*Server)(nil)

// serverClient is one accepted client's control-channel state plus, once up, its
// data tunnel and assignment.
type serverClient struct {
	ch    *control.Channel
	addr  *net.UDPAddr
	keyID uint8
	// send carries the client's control packets and wrap protects them, for
	// every key state of the session (hy2scale P19)
	send func([]byte) error
	wrap control.Wrapper
	// renego: the control channels of key states the client opened later
	// with a soft reset, by key_id (the latest two kept); up: established
	// (the tunnel and the fields below are set) (hy2scale P19)
	renegoMu     sync.Mutex
	renego       map[uint8]*control.Channel
	renegoLast   uint8
	up           atomic.Bool
	helloOptions string
	peerID       uint32
	// key names the client in Server.clients; stream is its TCP connection,
	// nil over UDP. (hy2scale P15)
	key    string
	stream *streamPeer

	tunnel     *serverTunnel
	assignedIP net.IP
	user       string // hy2scale P3/P4
	// upAt is when the client was established, and it is the liveness clock
	// until the first inbound data packet moves the pump's own LastSeen. A
	// client that completes the handshake and never speaks again is still on a
	// clock; without this it would be silent since the zero time and reaped on
	// the first tick.
	upAt time.Time
	// reaped guards the teardown, which the liveness tick and a closed control
	// channel can both reach.
	reaped atomic.Bool
}

// serverTunnel is the data-path view of one client, implementing dataplane.Tunnel:
// TUN packets destined to its /32 are sealed to it, and its inbound data packets
// are opened (dropping keepalive pings).
type serverTunnel struct {
	// keys: the data-channel ciphers by key_id; a renegotiation adds one and
	// later moves sending to it (hy2scale P19)
	keys   atomic.Pointer[tunnelKeys]
	peerID uint32
	routes []netip.Prefix
	peer   atomic.Pointer[net.UDPAddr]

	// comp: the client runs a compression context, so every data packet
	// carries its framing; compMode is the framing it was seen to use, and
	// scratch the pump's buffer for framing an outbound packet. (hy2scale P13)
	comp     bool
	compMode atomic.Uint32
	scratch  []byte
}

// errNoKey: a data packet under a key_id the tunnel holds no key for.
var errNoKey = errors.New("openvpn: data packet under an unknown key")

// tunnelKeys: the ciphers a tunnel decrypts with, by key_id, and the one it
// sends with. Replaced as a whole (copy on write). (hy2scale P19)
type tunnelKeys struct {
	send   *data.Cipher
	sendID uint8
	recv   [8]*data.Cipher
}

func newTunnelKeys(keyID uint8, c *data.Cipher) *tunnelKeys {
	k := &tunnelKeys{send: c, sendID: keyID & 7}
	k.recv[keyID&7] = c
	return k
}

// sealer is the cipher packets are sent with.
func (t *serverTunnel) sealer() *data.Cipher { return t.keys.Load().send }

// addKey accepts packets under a new key_id; the key sent with, and the one
// being added, are the only ones kept.
func (t *serverTunnel) addKey(keyID uint8, c *data.Cipher) {
	old := t.keys.Load()
	k := &tunnelKeys{send: old.send, sendID: old.sendID}
	k.recv[old.sendID] = old.send
	k.recv[keyID&7] = c
	t.keys.Store(k)
}

// useKey sends with key_id from now on; the previous key still decrypts
// (packets in flight, a peer slower to switch) until the next renegotiation.
func (t *serverTunnel) useKey(keyID uint8) {
	old := t.keys.Load()
	c := old.recv[keyID&7]
	if c == nil {
		return
	}
	k := &tunnelKeys{send: c, sendID: keyID & 7}
	k.recv[old.sendID] = old.send
	k.recv[keyID&7] = c
	t.keys.Store(k)
}

func (t *serverTunnel) InboundKey() uint32     { return t.peerID }
func (t *serverTunnel) Routes() []netip.Prefix { return t.routes }
func (t *serverTunnel) PeerAddr() *net.UDPAddr { return t.peer.Load() }
func (t *serverTunnel) Encapsulate(p []byte) ([]byte, error) {
	if t.comp { // hy2scale P13 (the pump's goroutine owns scratch)
		t.scratch = t.frame(t.scratch[:0], p)
		return t.sealer().Seal(t.scratch)
	}
	return t.sealer().Seal(p)
}

// VerifyInboundSource implements dataplane.SourceCheckedTunnel: a client may
// send only as the address(es) it was assigned, which are this tunnel's
// routes. Stock OpenVPN enforces the same rule ("bad source address").
func (t *serverTunnel) VerifyInboundSource() bool { return true }

// EncapsulatePadded implements dataplane.PaddingTunnel. The data channel
// length-delimits its payload, so filler past the inner IP packet is delimited
// by that packet's own header and is inert to any conforming receiver.
func (t *serverTunnel) EncapsulatePadded(p []byte, minInner int) ([]byte, error) {
	if t.comp { // hy2scale P13
		t.scratch = t.frame(t.scratch[:0], p)
		if t.compMode.Load()&^compSeen == compSwap {
			return t.sealer().Seal(t.scratch) // filler would land in the swapped octet's place
		}
		return t.sealer().SealPadded(t.scratch, minInner+1)
	}
	return t.sealer().SealPadded(p, minInner)
}

func (t *serverTunnel) Decapsulate(pkt []byte) ([]byte, error) {
	if len(pkt) == 0 {
		return nil, errNoKey
	}
	c := t.keys.Load().recv[pkt[0]&7] // the packet's key_id (hy2scale P19)
	if c == nil {
		return nil, errNoKey
	}
	pt, err := c.Open(pkt)
	if err != nil {
		return nil, err
	}
	if t.comp { // hy2scale P13
		if pt, err = t.unframe(pt); err != nil {
			return nil, err
		}
	}
	if data.IsPing(pt) {
		return nil, nil // keepalive: authenticated but nothing to deliver
	}
	if bytes.HasPrefix(pt, occMagic) {
		return nil, nil // hy2scale P11: OCC control, not data
	}
	// Trim any shaping filler past the inner packet; the data channel delimits
	// its payload by length, so only the IP header says where the packet ends.
	inner := dataplane.TrimToIP(pt)
	if inner == nil {
		return nil, errNotIP
	}
	return inner, nil
}

// serverTLSConfig builds the mutual-TLS config for the responder: the server's
// certificate, and RequireAndVerifyClientCert against the CA (OpenVPN's trust
// model is the shared CA, not hostnames).
func serverTLSConfig(cfg *ServerConfig) (*tls.Config, error) {
	cert, err := tls.X509KeyPair(cfg.Cert, cfg.Key)
	if err != nil {
		return nil, fmt.Errorf("server certificate: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(cfg.CA) {
		return nil, errors.New("ca: no certificates parsed")
	}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS13,
		// SessionTicketsDisabled is what allows TLS 1.3 here, and it is not a
		// privacy setting.
		//
		// This used to be capped at TLS 1.2, because OpenVPN runs TLS over its
		// own reliable control channel and TLS 1.3's post-handshake
		// NewSessionTicket messages do not fit that half-duplex
		// request/response model cleanly -- they stalled clients before they
		// sent key_method_2. The cap fixed the stall and cost the server half of
		// OpenVPN its post-quantum key exchange, since Go's default
		// CurvePreferences lead with X25519MLKEM768 and only TLS 1.3 has a
		// key_share to carry it. Every other TLS protocol here was hybrid and
		// this one was classical.
		//
		// Suppressing the tickets removes the actual cause rather than the
		// version that exposed it: the server emits no NewSessionTicket, so
		// there is nothing to arrive out of turn. Tickets buy nothing here
		// anyway -- OpenVPN negotiates one TLS session per tunnel and resumes
		// nothing.
		//
		// Verified against the real `openvpn` binary rather than reasoned about:
		// every OpenVPN interop cell passes with this -- plain, tls-auth,
		// tls-crypt, shaped, CBC, and the veepin-to-veepin pair. If a client is
		// ever found that still stalls, cap that path and name the client;
		// do not restore a blanket cap whose reason had a narrower cause.
		SessionTicketsDisabled: true,
		ClientAuth:             clientAuthMode(cfg),
		ClientCAs:              pool,
	}
	if cfg.PostQuantumOnly {
		// This was declared, set from the registry, and never read: `veepin
		// serve pq-openvpn` built exactly the config above and accepted a
		// classical peer, an RSA certificate and TLS 1.2, while its name
		// promised a refusal. The client half (clientTLSConfig) had always
		// hardened, so the veepin<->veepin cell passed and so did every unit
		// test -- the one direction that mattered was the one nothing drove.
		//
		// Checked before the TUN is opened and before anything binds: NewServer
		// calls this first, so an operator who pointed a pq- name at their
		// existing RSA certificate learns it here rather than from a listener
		// that comes up and then refuses every client.
		if err := pqpolicy.CheckCredential(cert); err != nil {
			return nil, err
		}
		// Mutual TLS, so HardenTLS covers both directions at once: it raises
		// the floor to 1.3, pins the curves, and chains RequireMLDSALeaf onto
		// the peer check -- which here runs against the CLIENT's certificate,
		// since this is the side that asked for one.
		pqpolicy.HardenTLS(tlsCfg)
	}
	return tlsCfg, nil
}

// readClientKeys reads TLS bytes until a complete client key_method_2 message is
// present, then parses it.
func readClientKeys(tlsConn *tls.Conn) (*keys.ClientHello, error) {
	buf := make([]byte, 0, 512)
	tmp := make([]byte, 4096)
	for {
		n, err := tlsConn.Read(tmp)
		if err != nil {
			return nil, err
		}
		buf = append(buf, tmp[:n]...)
		h, perr := keys.ParseClient(buf)
		if perr == nil {
			return h, nil
		}
		if !errors.Is(perr, keys.ErrShortMessage) {
			return nil, perr
		}
		if len(buf) > 8192 {
			return nil, errors.New("client key message too long")
		}
	}
}

// readPushRequest reads TLS control strings until a PUSH_REQUEST arrives, so a
// client that repeats it (until it gets a reply) is handled.
func readPushRequest(tlsConn *tls.Conn) error {
	buf := make([]byte, 0, 128)
	tmp := make([]byte, 512)
	for {
		n, err := tlsConn.Read(tmp)
		if err != nil {
			return err
		}
		buf = append(buf, tmp[:n]...)
		for {
			i := indexByte(buf, 0)
			if i < 0 {
				break
			}
			msg := string(buf[:i])
			buf = buf[i+1:]
			if strings.HasPrefix(msg, "PUSH_REQUEST") {
				return nil
			}
			// Ignore other control strings (e.g. an early OCC exchange).
		}
		if len(buf) > 4096 {
			return errors.New("push request not seen")
		}
	}
}

func indexByte(b []byte, c byte) int {
	for i, v := range b {
		if v == c {
			return i
		}
	}
	return -1
}

// serverDataDemux extracts the P_DATA_V2 peer-id (bytes 1..3) as the pump's
// inbound key, so each client's packets route to the tunnel keyed by the peer-id
// the server assigned it. P_DATA_V1 (no peer-id) is not accepted.
func serverDataDemux(pkt []byte) (uint32, bool) {
	op, _, ok := wire.Opcode(pkt)
	if !ok || op != wire.PDataV2 || len(pkt) < 4 {
		return 0, false
	}
	return uint32(pkt[1])<<16 | uint32(pkt[2])<<8 | uint32(pkt[3]), true
}

// clientAuthMode makes the client certificate optional when credentials are
// checked by VerifyUser instead. (hy2scale P4)
func clientAuthMode(cfg *ServerConfig) tls.ClientAuthType {
	if cfg.VerifyUser != nil {
		return tls.VerifyClientCertIfGiven
	}
	return tls.RequireAndVerifyClientCert
}

// Compression framing (hy2scale P13). A client with a compression context
// prefixes every data-channel payload: comp-lzo with one octet (0xFA plain,
// 0x66 LZO), "compress" v1 by swapping the payload's first octet to its end
// and putting its own there (0xFB plain, 0x69 LZ4), and v2 (stub-v2,
// lz4-v2) only escapes a payload that starts with 0x50. The server pushes
// comp-lzo no, so clients keep the framing and stop compressing; a payload
// that is compressed anyway is refused. Outbound packets use the framing the
// client was seen to use, comp-lzo until it has sent anything.
const (
	compLZO uint32 = iota
	compSwap
	compV2
	compSeen = 4 // or'ed in once the client's framing is known
)

const (
	lzoPlain   = 0xFA
	lzoPacked  = 0x66
	swapPlain  = 0xFB
	swapPacked = 0x69
	v2Escape   = 0x50
)

var errCompressed = errors.New("openvpn: compressed data packet (compression is not supported)")

// clientCompresses reports whether a client's OCC options string has a
// compression context; OpenVPN lists any of them as comp-lzo.
func clientCompresses(options string) bool {
	for _, o := range strings.Split(options, ",") {
		if o == "comp-lzo" || strings.HasPrefix(o, "compress") {
			return true
		}
	}
	return false
}

// frame appends p framed for the client to dst.
func (t *serverTunnel) frame(dst, p []byte) []byte {
	switch t.compMode.Load() &^ compSeen {
	case compSwap:
		if len(p) == 0 {
			return append(dst, swapPlain)
		}
		dst = append(dst, swapPlain)
		dst = append(dst, p[1:]...)
		return append(dst, p[0])
	case compV2:
		if len(p) > 0 && p[0] == v2Escape {
			dst = append(dst, v2Escape, 0)
		}
		return append(dst, p...)
	default:
		dst = append(dst, lzoPlain)
		return append(dst, p...)
	}
}

// unframe strips the client's framing from a decrypted payload, in place.
func (t *serverTunnel) unframe(pt []byte) ([]byte, error) {
	if len(pt) == 0 {
		return pt, nil
	}
	mode := t.compMode.Load()
	if mode == compSeen|compV2 { // v2 has no marker on a plain packet
		if pt[0] != v2Escape {
			return pt, nil
		}
		if len(pt) >= 2 && pt[1] == 0 {
			return pt[2:], nil
		}
		return nil, errCompressed
	}
	switch pt[0] {
	case lzoPlain:
		t.see(mode, compLZO)
		return pt[1:], nil
	case swapPlain:
		t.see(mode, compSwap)
		n := len(pt) - 1
		if n == 0 {
			return pt[:0], nil
		}
		pt[0] = pt[n]
		return pt[:n], nil
	case lzoPacked, swapPacked:
		return nil, errCompressed
	case v2Escape:
		if len(pt) >= 2 && pt[1] == 0 {
			t.see(mode, compV2)
			return pt[2:], nil
		}
		return nil, errCompressed
	default:
		t.see(mode, compV2) // a bare packet: v2 framing
		return pt, nil
	}
}

func (t *serverTunnel) see(cur, m uint32) {
	if cur != compSeen|m {
		t.compMode.Store(compSeen | m)
	}
}
