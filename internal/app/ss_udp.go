package app

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha1"
	"fmt"
	"log"
	"net"
	"sync"
	"time"

	"github.com/FrankoonG/hy2scale/core/audit"
	"github.com/FrankoonG/hy2scale/core/policy"
	"github.com/FrankoonG/hy2scale/core/sockmark"
	"golang.org/x/crypto/hkdf"
)

// runSSUDP serves Shadowsocks UDP relay on the same address as the TCP
// listener (Listen). Each datagram is an independent AEAD-encrypted
// packet of shape:
//
//	[ salt (saltLen) ] [ AEAD-Seal( addr|payload, nonce=zero ) ] [ tag ]
//
// — distinct from TCP's stream framing. The salt is per-packet random and
// the AEAD nonce is fixed at zero (the salt provides freshness). The
// session subkey is derived per-packet with HKDF over (masterKey, salt,
// "ss-subkey"), matching the TCP path. This file does NOT implement the
// newer AEAD-2022 packet format; same cipher set the TCP path advertises
// (aes-128-gcm, aes-256-gcm, chacha20-ietf-poly1305).
//
// Per-flow lifecycle:
//   - Decrypt → parse SOCKS-style dst addr + payload.
//   - Identify the user by trial-decrypting against every enabled user's
//     key, same trial loop the TCP path uses. The first match locks the
//     (clientAddr → user) binding for the rest of this datagram.
//   - Open one upstream UDP conn per (clientAddr, destination) via the
//     user's ExitVia / ExitPaths / ExitMode (mirrors the TCP routing
//     exactly): a client uses one socket for all its destinations.
//   - A reader goroutine attached to each upstream conn re-encrypts every
//     reply with a FRESH salt + zero nonce, prepends the address header
//     that referenced the original target, and writes the response back
//     to clientAddr.
//   - Flows idle past udpFlowIdle are reaped. The reaper guards against
//     the original SS UDP design's "leaked socket per first-packet" bug
//     by tracking lastUsed under the same mutex that protects writes.
//
// Multi-hop / exit_via routing works because dialExitUDPPaths returns a
// net.Conn whose Write/Read traverse the relay chain transparently. The
// SS UDP layer therefore doesn't need to know whether the upstream is a
// direct UDP socket or a relay-tunnelled QUIC stream.

const udpFlowIdle = 90 * time.Second

// ssUDPMaxFlows bounds the destinations one client address talks to at once.
const ssUDPMaxFlows = trojanMaxUDPFlows

// ssUDPClient is one client address signed in as a user, with its flows.
type ssUDPClient struct {
	addr      *net.UDPAddr
	username  string
	masterKey []byte // captured so it is not rebuilt per packet
	release   func() // its device's sign-in (device_limit.go)

	mu    sync.Mutex
	cut   bool // its device was signed out
	flows map[string]*ssUDPFlow
}

// signOut ends the client's flows (not waiting for one being dialled).
func (c *ssUDPClient) signOut() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cut = true
	for _, f := range c.flows {
		go f.end()
	}
}

// flow is the client's live flow to dst, nil for none.
func (c *ssUDPClient) flow(dst string) *ssUDPFlow {
	c.mu.Lock()
	f := c.flows[dst]
	c.mu.Unlock()
	if f == nil {
		return nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.dead {
		return nil
	}
	return f
}

type ssUDPFlow struct {
	client *ssUDPClient
	dst    string
	header []byte // the destination as the client wrote it, for the replies

	mu       sync.Mutex
	upstream net.Conn
	lastUsed time.Time
	dead     bool        // upstream gone: the next datagram builds a new flow
	af       *audit.Flow // audit record (nil = not recorded)
}

func (f *ssUDPFlow) end() {
	f.mu.Lock()
	f.dead = true
	up := f.upstream
	f.mu.Unlock()
	if up != nil {
		up.Close()
	}
}

// ssUDPTable is the clients of one listener.
type ssUDPTable struct {
	mu      sync.Mutex
	clients map[string]*ssUDPClient
}

func (t *ssUDPTable) client(addr string) *ssUDPClient {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.clients[addr]
}

// dropLocked takes a client out of the table; its device sign-in ends.
func (t *ssUDPTable) dropLocked(addr string, c *ssUDPClient) {
	delete(t.clients, addr)
	c.signOut()
	c.release()
}

// remove takes a flow off its client, and the client with its last one.
func (t *ssUDPTable) remove(f *ssUDPFlow) {
	t.mu.Lock()
	defer t.mu.Unlock()
	c := f.client
	c.mu.Lock()
	if c.flows[f.dst] == f {
		delete(c.flows, f.dst)
	}
	empty := len(c.flows) == 0
	c.mu.Unlock()
	if addr := c.addr.String(); empty && t.clients[addr] == c {
		t.dropLocked(addr, c)
	}
}

// reap ends the flows idle since before.
func (t *ssUDPTable) reap(before time.Time) {
	t.mu.Lock()
	var idle []*ssUDPFlow
	for _, c := range t.clients {
		c.mu.Lock()
		for _, f := range c.flows {
			// a flow being dialled holds its lock: not idle
			if f.mu.TryLock() {
				if f.dead || f.lastUsed.Before(before) {
					idle = append(idle, f)
				}
				f.mu.Unlock()
			}
		}
		c.mu.Unlock()
	}
	t.mu.Unlock()
	for _, f := range idle {
		f.end()
		t.remove(f)
	}
}

func (a *App) runSSUDP(ctx context.Context, listenAddr, method string) {
	if method == "" || method == "none" {
		// Original SS spec doesn't define a "none" UDP profile, and our TCP
		// "none" path just relays plaintext+addr header — not enough by
		// itself to support a UDP transport (no per-packet framing or
		// session demux). Skip when method is empty/none so operators don't
		// see misleading "udp listening" log lines.
		return
	}
	lAddr, err := net.ResolveUDPAddr("udp", listenAddr)
	if err != nil {
		log.Printf("[ss-udp] resolve %s: %v", listenAddr, err)
		return
	}
	conn, err := sockmark.ListenUDP("udp", lAddr)
	if err != nil {
		log.Printf("[ss-udp] listen %s: %v", listenAddr, err)
		return
	}
	log.Printf("[ss-udp] server on %s (method=%s)", listenAddr, method)
	go func() { <-ctx.Done(); conn.Close() }()

	saltLen := keySize(method)
	probeAEAD, err := newAEAD(method, make([]byte, saltLen))
	if err != nil {
		log.Printf("[ss-udp] unsupported method: %s", method)
		conn.Close()
		return
	}
	overhead := probeAEAD.Overhead()
	zeroNonce := make([]byte, probeAEAD.NonceSize())

	table := &ssUDPTable{clients: map[string]*ssUDPClient{}}
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				table.reap(time.Now().Add(time.Hour))
				return
			case now := <-t.C:
				table.reap(now.Add(-udpFlowIdle))
			}
		}
	}()

	buf := make([]byte, 65535)
	for {
		n, src, err := conn.ReadFromUDP(buf)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		if n < saltLen+overhead {
			continue
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])

		go a.handleSSUDPPacket(ctx, conn, src, pkt, method, saltLen, zeroNonce, table)
	}
}

// handleSSUDPPacket decrypts a single inbound packet and forwards it to
// the user's chosen exit. Runs in its own goroutine so a slow user-loop
// trial-decrypt (≤ users × few-μs AEAD opens) doesn't stall the read
// loop.
func (a *App) handleSSUDPPacket(
	ctx context.Context,
	listener *net.UDPConn,
	src *net.UDPAddr,
	pkt []byte,
	method string,
	saltLen int,
	zeroNonce []byte,
	table *ssUDPTable,
) {
	salt := pkt[:saltLen]
	ciphertext := pkt[saltLen:]

	// a flow known here: its client's key fits
	if c := table.client(src.String()); c != nil {
		if dec, ok := ssUDPDecrypt(method, c.masterKey, salt, ciphertext, zeroNonce); ok {
			host, port, _, payload, perr := parseSocksAddrUDP(dec)
			if perr != nil {
				return
			}
			if f := c.flow(net.JoinHostPort(host, fmt.Sprintf("%d", port))); f != nil {
				a.ssUDPSend(f, payload)
				return
			}
		}
	}

	// a new flow: trial-decrypt against every eligible user
	cfg := a.store.Get()
	for i := range cfg.Users {
		u := &cfg.Users[i]
		if !u.Enabled || !u.Serves("ss") {
			continue
		}
		for _, cred := range u.Creds() {
			if a.IsPasswordConflicted(Ident(u.Username, cred.Row), "ss") {
				continue
			}
			key := evpBytesToKey(cred.Password, keySize(method))
			dec, ok := ssUDPDecrypt(method, key, salt, ciphertext, zeroNonce)
			if !ok {
				continue
			}
			if userExpired(u) || a.overTrafficLimit(u.Username) {
				return
			}
			// Plain payload = atype + addr + port + udp_data.
			host, port, atyp, payload, perr := parseSocksAddrUDP(dec)
			if perr != nil {
				return
			}
			dst := net.JoinHostPort(host, fmt.Sprintf("%d", port))
			f := a.ssUDPFlowOf(table, u, key, src, dst, buildSocksAddrUDP(atyp, host, port))
			if f == nil {
				return
			}
			// Dialled outside the table's lock; a second datagram of a new
			// flow waits for it here.
			f.mu.Lock()
			if f.dead {
				f.mu.Unlock()
				return
			}
			if f.upstream == nil {
				af := beginUserFlow(audit.InSS, "udp", Ident(u.Username, cred.Row), src, dst)
				remote, derr := a.dialRoutedUDP(audit.NewContext(withRestrict(ctx, a.userRestrict(u.Username)), af), userSelRow(u, cred.Row), a.userSrc(policy.KindSS, u, src), dst)
				if derr != nil {
					af.End(derr)
					f.dead = true
					f.mu.Unlock()
					table.remove(f)
					return
				}
				f.upstream, f.af = remote, af
				go a.ssUDPReverse(ctx, listener, table, f, method, saltLen, zeroNonce)
			}
			f.mu.Unlock()
			a.ssUDPSend(f, payload)
			return
		}
	}
	// No user matched. Could be a UDP scanner probe (silent reject ideal)
	// or a real client with a bad password / wrong cipher (operator wants
	// to see this). The TCP path resolves the same ambiguity by counting
	// `tried` vs `skippedConflict/Disabled` and logging once when zero
	// users were eligible — we don't yet plumb that diagnostic through
	// here. Drop on the floor for now; revisit if support traffic shows
	// "my client can't connect via UDP" cases that get swallowed.
}

// ssUDPFlowOf is the flow of u's client at src to dst, made when there is
// none (its upstream is still nil then); nil: refused.
func (a *App) ssUDPFlowOf(table *ssUDPTable, u *UserConfig, key []byte, src *net.UDPAddr, dst string, header []byte) *ssUDPFlow {
	addr := src.String()
	table.mu.Lock()
	defer table.mu.Unlock()
	c := table.clients[addr]
	if c != nil && (c.username != u.Username || !bytes.Equal(c.masterKey, key) || c.signedOut()) {
		// another user's now, or its device was signed out
		table.dropLocked(addr, c)
		c = nil
	}
	if c == nil {
		c = &ssUDPClient{addr: src, username: u.Username, masterKey: key, flows: map[string]*ssUDPFlow{}}
		// the client's device signs in; its cut ends the flows
		rel, admitted := a.DevLimits.Admit(u, src.IP.String(), "ss-udp:"+addr, c.signOut)
		if !admitted {
			return nil
		}
		c.release = rel
		table.clients[addr] = c
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if f := c.flows[dst]; f != nil && f.alive() {
		return f
	} else if f == nil && len(c.flows) >= ssUDPMaxFlows {
		return nil // too many destinations at once: dropped
	}
	f := &ssUDPFlow{client: c, dst: dst, header: header, lastUsed: time.Now()}
	c.flows[dst] = f
	return f
}

func (c *ssUDPClient) signedOut() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cut
}

// alive: false once the flow ended (one still being dialled is alive).
func (f *ssUDPFlow) alive() bool {
	if !f.mu.TryLock() {
		return true
	}
	defer f.mu.Unlock()
	return !f.dead
}

// ssUDPSend forwards one datagram of a dialled flow.
func (a *App) ssUDPSend(f *ssUDPFlow, payload []byte) {
	f.mu.Lock()
	f.lastUsed = time.Now()
	upstream, af := f.upstream, f.af
	f.mu.Unlock()
	username := f.client.username
	if upstream == nil || a.overTrafficLimit(username) || !a.userRate(username).allow(true, len(payload)) {
		return // over the user's traffic limit or rate: dropped
	}
	af.AddData(payload, true)
	_, _ = upstream.Write(payload) // a dead one ends the reverse reader, which ends the flow
	if username != "" {
		a.RecordTraffic(username, int64(len(payload)))
	}
}

// ssUDPReverse reads replies from the upstream UDP conn and writes them
// back to the original SS client, freshly encrypted with a per-reply
// random salt. Lives one-per-flow until upstream Read errors or ctx
// cancels.
func (a *App) ssUDPReverse(
	ctx context.Context,
	listener *net.UDPConn,
	table *ssUDPTable,
	flow *ssUDPFlow,
	method string,
	saltLen int,
	zeroNonce []byte,
) {
	up, af := flow.upstream, flow.af // set before this runs, never changed
	defer func() {
		// a flow left in the table with a closed upstream would drop every
		// later datagram until the client went quiet
		flow.end()
		table.remove(flow)
		af.End(nil)
	}()
	key, username := flow.client.masterKey, flow.client.username
	buf := make([]byte, 65535)
	for {
		if ctx.Err() != nil {
			return
		}
		_ = up.SetReadDeadline(time.Now().Add(udpFlowIdle))
		n, err := up.Read(buf)
		if err != nil {
			return
		}
		flow.mu.Lock()
		flow.lastUsed = time.Now()
		flow.mu.Unlock()

		// Build plaintext = atyp|addr|port|payload, then encrypt with a
		// fresh salt under the same master key.
		plain := make([]byte, 0, len(flow.header)+n)
		plain = append(plain, flow.header...)
		plain = append(plain, buf[:n]...)

		replySalt := make([]byte, saltLen)
		if _, err := rand.Read(replySalt); err != nil {
			return
		}
		sessionKey := make([]byte, saltLen)
		hkdfR := hkdf.New(sha1.New, key, replySalt, []byte("ss-subkey"))
		if _, err := hkdfR.Read(sessionKey); err != nil {
			return
		}
		aead, err := newAEAD(method, sessionKey)
		if err != nil {
			return
		}
		if a.overTrafficLimit(username) {
			continue // over the limit: replies are dropped
		}
		a.userRate(username).wait(false, n)
		ct := aead.Seal(nil, zeroNonce, plain, nil)
		out := make([]byte, 0, len(replySalt)+len(ct))
		out = append(out, replySalt...)
		out = append(out, ct...)
		_, _ = listener.WriteToUDP(out, flow.client.addr)
		af.Add(0, int64(n))
		if username != "" {
			a.RecordTraffic(username, int64(n))
		}
	}
}

// ssUDPDecrypt opens a single AEAD packet under master key + per-packet salt.
// Returns the decrypted plaintext or (nil,false) on AEAD failure.
func ssUDPDecrypt(method string, masterKey, salt, ciphertext, zeroNonce []byte) ([]byte, bool) {
	sessionKey := make([]byte, len(masterKey))
	hkdfR := hkdf.New(sha1.New, masterKey, salt, []byte("ss-subkey"))
	if _, err := hkdfR.Read(sessionKey); err != nil {
		return nil, false
	}
	aead, err := newAEAD(method, sessionKey)
	if err != nil {
		return nil, false
	}
	plain, err := openAEAD(aead, zeroNonce, ciphertext)
	if err != nil {
		return nil, false
	}
	return plain, true
}

// openAEAD wraps Open with a defensive bounds check — Open may modify the
// ciphertext buffer in place. We pass a copy via the destination slice so
// the caller's pkt isn't clobbered (this matters for the existing-flow
// retry path that may re-trial across user keys).
func openAEAD(aead cipher.AEAD, nonce, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) < aead.Overhead() {
		return nil, fmt.Errorf("short ciphertext")
	}
	dst := make([]byte, len(ciphertext)-aead.Overhead())
	return aead.Open(dst[:0], nonce, ciphertext, nil)
}

// parseSocksAddrUDP unpacks the SOCKS5-style address header used in the
// SS UDP packet (and SS UDP reply) framing. Returns host (literal/string),
// port, atyp, and the residual payload after the header.
func parseSocksAddrUDP(p []byte) (host string, port uint16, atyp byte, payload []byte, err error) {
	if len(p) < 1 {
		return "", 0, 0, nil, fmt.Errorf("empty")
	}
	atyp = p[0]
	switch atyp {
	case 0x01: // IPv4
		if len(p) < 1+4+2 {
			return "", 0, 0, nil, fmt.Errorf("short ipv4")
		}
		host = net.IP(p[1:5]).String()
		port = uint16(p[5])<<8 | uint16(p[6])
		payload = p[7:]
	case 0x03: // domain
		if len(p) < 2 {
			return "", 0, 0, nil, fmt.Errorf("short domain")
		}
		dlen := int(p[1])
		if len(p) < 2+dlen+2 {
			return "", 0, 0, nil, fmt.Errorf("short domain payload")
		}
		host = string(p[2 : 2+dlen])
		port = uint16(p[2+dlen])<<8 | uint16(p[2+dlen+1])
		payload = p[2+dlen+2:]
	case 0x04: // IPv6
		if len(p) < 1+16+2 {
			return "", 0, 0, nil, fmt.Errorf("short ipv6")
		}
		host = net.IP(p[1:17]).String()
		port = uint16(p[17])<<8 | uint16(p[18])
		payload = p[19:]
	default:
		return "", 0, 0, nil, fmt.Errorf("unknown atyp %d", atyp)
	}
	return
}

// buildSocksAddrUDP is the inverse of parseSocksAddrUDP — used to prepend
// the address header to UDP replies before encryption.
func buildSocksAddrUDP(atyp byte, host string, port uint16) []byte {
	var out bytes.Buffer
	switch atyp {
	case 0x01:
		ip := net.ParseIP(host).To4()
		if ip == nil {
			ip = []byte{0, 0, 0, 0}
		}
		out.WriteByte(0x01)
		out.Write(ip)
	case 0x03:
		// Domain replies are uncommon (most UDP applications work in IP
		// terms only), but we preserve atyp parity so a client that sent
		// us a domain gets a domain back.
		dn := host
		if len(dn) > 255 {
			dn = dn[:255]
		}
		out.WriteByte(0x03)
		out.WriteByte(byte(len(dn)))
		out.WriteString(dn)
	case 0x04:
		ip := net.ParseIP(host).To16()
		if ip == nil {
			ip = make([]byte, 16)
		}
		out.WriteByte(0x04)
		out.Write(ip)
	default:
		// Fallback to IPv4 zero so the wire format is always parseable.
		out.WriteByte(0x01)
		out.Write([]byte{0, 0, 0, 0})
	}
	out.WriteByte(byte(port >> 8))
	out.WriteByte(byte(port))
	return out.Bytes()
}
