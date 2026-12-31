package engine

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/FrankoonG/hy2scale/core/proto"
	"github.com/FrankoonG/hy2scale/core/punch"
	"github.com/FrankoonG/hy2scale/core/udphop"
	hyclient "github.com/apernet/hysteria/core/v2/client"
)

func samePunch(a, b *PunchConfig) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Family == b.Family && a.NoPortMap == b.NoPortMap && a.NoBirthday == b.NoBirthday && slices.Equal(a.Signal, b.Signal)
}

func (e *Engine) punchPathAllowed(path []string) error {
	cfg := e.Config()
	seen := make(map[string]bool, len(path))
	for index, name := range path {
		if seen[name] {
			return fmt.Errorf("hop %q repeats", name)
		}
		seen[name] = true
		prefix := strings.Join(path[:index+1], "/")
		if slices.Contains(cfg.DisabledPaths, prefix) {
			return fmt.Errorf("path %q is disabled", prefix)
		}
		if tc := e.treeConfig(); index < len(path)-1 && !tc.Nested(prefix) {
			return fmt.Errorf("path %q is not nested-enabled", prefix)
		}
	}
	return nil
}

func (e *Engine) joinPunched(ctx context.Context, gs *gatewayState, tlsCfg hyclient.TLSConfig) (string, error) {
	gateway := gs.cfg
	request := punch.Request{Target: gateway.Name, Family: gateway.Punch.Family, RequireCreds: true}
	pathErr := punch.ErrNoPath
	var credsErr error
	for _, signal := range gateway.Punch.Signal {
		path := strings.Split(signal, "/")
		if path[len(path)-1] != gateway.Name || slices.Contains(path, "") {
			continue
		}
		if err := e.punchPathAllowed(path); err != nil {
			pathErr = fmt.Errorf("%w: %s: %v", punch.ErrNoPath, signal, err)
			continue
		}
		// in either mode the gateway passes a punch on only to such a node
		if len(path) > 1 {
			if peer, known := e.exit.NodeInfoAt(path); known && peer.Attrs[proto.AttrPunchCreds] == nil {
				credsErr = fmt.Errorf("%w: %s does not advertise punch credentials", punch.ErrNoCreds, signal)
				continue
			}
		}
		request.Signal = append(request.Signal, path)
	}
	if len(request.Signal) == 0 {
		if credsErr != nil {
			return "", credsErr
		}
		return "", pathErr
	}
	call := punch.DialCaller(func(ctx context.Context, path []string) (net.Conn, error) {
		if err := e.punchPathAllowed(path); err != nil {
			return nil, err
		}
		if len(path) == 1 {
			return e.node.DialTCP(ctx, path[0], proto.StreamPunch)
		}
		return e.node.DialVia(ctx, path, proto.StreamPunch)
	})
	gatherer := e.punchGatherer(ctx, gateway.Punch)
	gatherer.Call, gatherer.Reflectors = call, e.punchReflectors(ctx, gateway.Name)
	// Shapes: each attempt's checks look like pion's or libwebrtc's, as in
	// hy2scale; a target that does not take part keeps pion's
	initiator := punch.Initiator{Name: e.node.Name(), Gatherer: gatherer,
		Birthday: punch.Birthday{Disable: gateway.Punch.NoBirthday}, Shapes: true}
	result, err := initiator.Punch(ctx, request)
	if err != nil {
		return "", err
	}
	return e.loginPunched(ctx, gs, tlsCfg, result, false)
}

// punchGatherer is what every punch gathers this side's candidates with;
// the caller adds how the target is asked and who reflects.
func (e *Engine) punchGatherer(ctx context.Context, options *PunchConfig) punch.Gatherer {
	gatherer := punch.Gatherer{Logf: e.opts.Logf, AllowLoopback: PunchAllowLoopback}
	// this device's own addresses in its member networks are no candidates:
	// a gateway is not told of them, nor may the path run inside one
	if members := e.members.Load(); members != nil {
		gatherer.Own = members.OwnInterface()
	}
	if e.opts.Bypass != nil {
		listen := net.ListenConfig{Control: e.opts.Bypass}
		gatherer.Listen = func(network string, _ net.IP, port int) (net.PacketConn, error) {
			return listen.ListenPacket(ctx, network, ":"+strconv.Itoa(port))
		}
	}
	if !options.NoPortMap {
		gatherer.PortMap = func(ctx context.Context, local netip.AddrPort) (netip.AddrPort, func(), error) {
			lease, err := e.portmap.Map(ctx, local, time.Hour)
			if err != nil {
				return netip.AddrPort{}, nil, err
			}
			return lease.External(), func() { lease.Close() }, nil
		}
	}
	return gatherer
}

// loginPunched signs in over a punched path and keeps the gateway attached
// until the connection ends. public: it was met over public services.
func (e *Engine) loginPunched(ctx context.Context, gs *gatewayState, tlsCfg hyclient.TLSConfig, result *punch.Result, public bool) (string, error) {
	if ctx.Err() != nil {
		result.Close()
		return "", ctx.Err()
	}
	addr := result.Addr.String()
	// the login carries the password: only to the certificate the target
	// told while signalling, on top of the entry's own check (every target
	// of the current protocol tells it)
	if result.CertSHA256 == "" {
		result.Close()
		return addr, errors.New("no_pin: the target told no certificate")
	}
	if gs.cfg.Cert != "" && !strings.EqualFold(gs.cfg.Cert, result.CertSHA256) {
		result.Close()
		return addr, errors.New("the target told another certificate than the entry has")
	}
	tlsCfg.VerifyPeerCertificate = pinCert(result.CertSHA256)
	client, send, err := dialGateway(result.Factory(), result.Addr, addr, gs.dial(tlsCfg))
	if err != nil {
		result.Close()
		return addr, fmt.Errorf("punch login: %w", err)
	}
	defer result.Release()
	e.setStatus(gs, func(s *GatewayStatus) { s.Punched, s.Public = true, public })
	defer e.setStatus(gs, func(s *GatewayStatus) { s.Punched, s.Public = false, false })
	_, err = e.attachGateway(ctx, gs, client, addr, send)
	return addr, err
}

// pinCert is a TLS check accepting only the certificate whose SHA-256 is
// pin (hex).
func pinCert(pin string) func([][]byte, [][]*x509.Certificate) error {
	return func(raw [][]byte, _ [][]*x509.Certificate) error {
		if len(raw) == 0 {
			return errors.New("no certificate")
		}
		sum := sha256.Sum256(raw[0])
		if !strings.EqualFold(hex.EncodeToString(sum[:]), pin) {
			return errors.New("the certificate is not the expected one")
		}
		return nil
	}
}

func (e *Engine) punchReflectors(ctx context.Context, target string) []punch.Reflector {
	var reflectors []punch.Reflector
	e.mu.Lock()
	for _, gateway := range e.Config().Gateways {
		state := e.gateways[gateway.Name]
		if gateway.Name == target || state == nil || state.st.Native || !state.st.Connected {
			continue
		}
		name := state.st.Actual
		if name == "" {
			name = gateway.Name
		}
		if name != target && e.node.HasPeer(name) && len(state.cfg.Addrs) > 0 {
			reflectors = append(reflectors, punch.Reflector{Name: name, Path: []string{name}, Addrs: state.cfg.Addrs})
		}
	}
	e.mu.Unlock()
	// a hopping gateway is reached on several ports: its second port is a
	// second target for the NAT (another mapping, so the NAT's kind can be
	// told), as a second gateway would be
	var extra []punch.Reflector
	for index := range reflectors {
		var addrs, second []string
		for _, address := range reflectors[index].Addrs {
			host, spec, err := net.SplitHostPort(address)
			if err != nil {
				continue
			}
			ports := []string{firstPort(spec)}
			if hopPorts(spec) {
				if all := udphop.ParsePortUnion(spec).Ports(); len(all) > 1 {
					ports = append(ports, strconv.Itoa(int(all[1])))
				}
			}
			var ips []string
			if _, err := netip.ParseAddr(host); err == nil {
				ips = []string{host}
			} else if found, err := e.res.lookup(ctx, host); err == nil {
				for _, ip := range found {
					ips = append(ips, ip.String())
				}
			}
			for _, ip := range ips {
				addrs = append(addrs, net.JoinHostPort(ip, ports[0]))
				if len(ports) > 1 {
					second = append(second, net.JoinHostPort(ip, ports[1]))
				}
			}
		}
		reflectors[index].Addrs = addrs
		if len(second) > 0 {
			extra = append(extra, punch.Reflector{Name: reflectors[index].Name, Path: reflectors[index].Path, Addrs: second})
		}
	}
	return append(reflectors, extra...)
}

// watchPunch retries punched gateways at once when the device's interface
// or public addresses change, instead of waiting out their backoff.
func (e *Engine) watchPunch(ctx context.Context) {
	w := punch.Watch{
		Gatherer: punch.Gatherer{Logf: e.opts.Logf},
		ReflectorsFor: func() []punch.Reflector {
			// no public checks while no gateway punches
			for _, g := range e.Config().Gateways {
				if g.Punch != nil && !g.Disabled {
					return e.punchReflectors(ctx, "")
				}
			}
			return nil
		},
		OnChange: func(what string) {
			e.logf("punch: %s changed", what)
			e.mu.Lock()
			for _, gs := range e.gateways {
				gs.publicSoon()
				if (gs.cfg.Punch != nil || e.contactLocked(gs) != nil) && !gs.st.Connected {
					select {
					case gs.wake <- struct{}{}:
					default:
					}
				}
			}
			e.mu.Unlock()
		},
	}
	if e.opts.Bypass != nil {
		listen := net.ListenConfig{Control: e.opts.Bypass}
		w.Listen = func(network string, _ net.IP, port int) (net.PacketConn, error) {
			return listen.ListenPacket(ctx, network, ":"+strconv.Itoa(port))
		}
	}
	w.Call = punch.DialCaller(func(ctx context.Context, path []string) (net.Conn, error) {
		return e.node.DialTCP(ctx, path[0], proto.StreamPunch)
	})
	w.Run(ctx)
}
