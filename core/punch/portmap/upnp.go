package portmap

import (
	"bufio"
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/FrankoonG/hy2scale/core/sockmark"
)

// UPnP IGD (v1 and v2): SSDP discovery (unicast to the gateway and
// multicast), the device description, then SOAP on WANIPConnection or
// WANPPPConnection. Only the gateway is trusted: answers from other hosts
// and URLs pointing elsewhere are ignored.

const (
	ssdpWindow  = 1500 * time.Millisecond // how long discovery listens
	httpTimeout = 1500 * time.Millisecond
	maxBody     = 256 << 10
	crlf        = "\r\n"
	// mappingDesc: the description of our mappings, neutral text (routers
	// show it in their pages and logs)
	mappingDesc = "udp-portmap"
	// legacyDesc: the description earlier versions used (their stale
	// permanent mappings are cleaned up all the same)
	legacyDesc = "hy2scale"
	// maxEntries bounds the mapping table read when cleaning up
	maxEntries = 512
)

var ssdpGroup = netip.AddrFrom4([4]byte{239, 255, 255, 250})

// searchTargets: some gateways answer only the device type, some only
// ssdp:all.
var searchTargets = []string{
	"urn:schemas-upnp-org:device:InternetGatewayDevice:1",
	"urn:schemas-upnp-org:device:InternetGatewayDevice:2",
	"ssdp:all",
}

// serviceTypes in order of preference.
var serviceTypes = []string{
	"urn:schemas-upnp-org:service:WANIPConnection:2",
	"urn:schemas-upnp-org:service:WANIPConnection:1",
	"urn:schemas-upnp-org:service:WANPPPConnection:1",
}

// igd is a gateway's WAN connection services, best first.
type igd struct {
	desc     string   // the description of our mappings
	old      []string // this install's earlier descriptions
	gw       netip.Addr
	src      netip.Addr
	services []igdService
}

type igdService struct {
	typ, control string
	noAny        bool // AddAnyPortMapping refused: use AddPortMapping
}

type upnpError struct {
	code int
	desc string
}

func (e *upnpError) Error() string { return fmt.Sprintf("upnp: error %d %s", e.code, e.desc) }

func upnpCode(err error) int {
	var ue *upnpError
	if errors.As(err, &ue) {
		return ue.code
	}
	return 0
}

// httpClient dials from src through sockmark, never through a proxy, and
// keeps no idle connections.
func httpClient(src netip.Addr) *http.Client {
	d := sockmark.Dialer(net.Dialer{LocalAddr: &net.TCPAddr{IP: src.AsSlice()}, Timeout: httpTimeout})
	return &http.Client{
		Transport: &http.Transport{DialContext: d.DialContext, DisableKeepAlives: true, Proxy: nil,
			ResponseHeaderTimeout: httpTimeout},
		Timeout:       2 * httpTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// discoverIGD finds the gateway's IGD within the SSDP window.
func discoverIGD(ctx context.Context, src, gw netip.Addr, port uint16) (*igd, error) {
	ctx, cancel := context.WithTimeout(ctx, ssdpWindow+2*httpTimeout)
	defer cancel()
	pc, err := sockmark.ListenUDP("udp4", &net.UDPAddr{IP: src.AsSlice()})
	if err != nil {
		return nil, err
	}
	defer pc.Close()
	listenEnd := time.Now().Add(ssdpWindow)
	if dl, ok := ctx.Deadline(); ok && dl.Before(listenEnd) {
		listenEnd = dl
	}
	stop := context.AfterFunc(ctx, func() { pc.SetReadDeadline(time.Now()) })
	defer stop()

	send := func() {
		for _, st := range searchTargets {
			for _, dst := range []netip.AddrPort{netip.AddrPortFrom(gw, port), netip.AddrPortFrom(ssdpGroup, port)} {
				msg := strings.Join([]string{"M-SEARCH * HTTP/1.1", "HOST: 239.255.255.250:1900", "ST: " + st,
					`MAN: "ssdp:discover"`, "MX: 1", "", ""}, crlf)
				pc.WriteToUDPAddrPort([]byte(msg), dst) // multicast may fail (no route): ignored
			}
		}
	}
	send()
	resendAt := time.Now().Add(ssdpWindow / 3)
	hc := httpClient(src)
	defer hc.CloseIdleConnections()
	seen := map[string]bool{}
	var lastErr error = errNoAnswer
	buf := make([]byte, 2048)
	for {
		if ctx.Err() != nil || !time.Now().Before(listenEnd) {
			return nil, lastErr
		}
		if !resendAt.IsZero() && !time.Now().Before(resendAt) {
			resendAt = time.Time{}
			send()
		}
		dl := listenEnd
		if !resendAt.IsZero() && resendAt.Before(dl) {
			dl = resendAt
		}
		pc.SetReadDeadline(dl)
		if ctx.Err() != nil {
			return nil, lastErr
		}
		n, from, err := pc.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return nil, lastErr
		}
		if from.Addr().Unmap() != gw {
			continue
		}
		loc := ssdpLocation(buf[:n])
		if loc == "" || seen[loc] {
			continue
		}
		seen[loc] = true
		svcs, err := fetchServices(ctx, hc, loc, gw)
		if err != nil {
			lastErr = err
			continue
		}
		if len(svcs) > 0 {
			return &igd{gw: gw, src: src, services: svcs}, nil
		}
	}
}

func ssdpLocation(b []byte) string {
	resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(b)), nil)
	if err != nil {
		return ""
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		return ""
	}
	return strings.TrimSpace(resp.Header.Get("Location"))
}

// sameHost: u is http and points at gw.
func sameHost(u *url.URL, gw netip.Addr) bool {
	if u.Scheme != "http" {
		return false
	}
	a, err := netip.ParseAddr(u.Hostname())
	return err == nil && a.Unmap() == gw
}

type xmlDevice struct {
	Services []struct {
		Type    string `xml:"serviceType"`
		Control string `xml:"controlURL"`
	} `xml:"serviceList>service"`
	Devices []xmlDevice `xml:"deviceList>device"`
}

// fetchServices reads the description at loc: its WAN connection services,
// best first.
func fetchServices(ctx context.Context, hc *http.Client, loc string, gw netip.Addr) ([]igdService, error) {
	base, err := url.Parse(loc)
	if err != nil || !sameHost(base, gw) {
		return nil, fmt.Errorf("upnp: location %q not on the gateway", loc)
	}
	req, err := http.NewRequestWithContext(ctx, "GET", loc, nil)
	if err != nil {
		return nil, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("upnp: description: %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return nil, err
	}
	var root struct {
		URLBase string    `xml:"URLBase"`
		Device  xmlDevice `xml:"device"`
	}
	if err := xml.Unmarshal(body, &root); err != nil {
		return nil, fmt.Errorf("upnp: description: %w", err)
	}
	if ub, err := url.Parse(strings.TrimSpace(root.URLBase)); root.URLBase != "" && err == nil && sameHost(ub, gw) {
		base = ub
	}
	found := map[string]string{}
	var walk func(d *xmlDevice, depth int)
	walk = func(d *xmlDevice, depth int) {
		if depth > 8 {
			return
		}
		for _, s := range d.Services {
			t := strings.TrimSpace(s.Type)
			if _, ok := found[t]; !ok && s.Control != "" {
				found[t] = strings.TrimSpace(s.Control)
			}
		}
		for i := range d.Devices {
			walk(&d.Devices[i], depth+1)
		}
	}
	walk(&root.Device, 0)
	var out []igdService
	for _, t := range serviceTypes {
		c, ok := found[t]
		if !ok {
			continue
		}
		cu, err := base.Parse(c)
		if err != nil || !sameHost(cu, gw) {
			continue
		}
		out = append(out, igdService{typ: t, control: cu.String()})
	}
	return out, nil
}

type soapArg struct{ k, v string }

// soap calls action on s and returns the answer's leaf elements.
func soap(ctx context.Context, hc *http.Client, s *igdService, action string, args ...soapArg) (map[string]string, error) {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0"?>` + "\r\n" +
		`<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>`)
	fmt.Fprintf(&b, `<u:%s xmlns:u="%s">`, action, s.typ)
	for _, a := range args {
		b.WriteString("<" + a.k + ">")
		xml.EscapeText(&b, []byte(a.v))
		b.WriteString("</" + a.k + ">")
	}
	fmt.Fprintf(&b, `</u:%s></s:Body></s:Envelope>`, action)
	ctx, cancel := context.WithTimeout(ctx, 2*httpTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "POST", s.control, strings.NewReader(b.String()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", `text/xml; charset="utf-8"`)
	req.Header.Set("SOAPAction", `"`+s.typ+"#"+action+`"`)
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return nil, err
	}
	f := soapFields(body)
	if resp.StatusCode != 200 {
		if c, err := strconv.Atoi(f["errorCode"]); err == nil {
			return nil, &upnpError{c, f["errorDescription"]}
		}
		return nil, fmt.Errorf("upnp: %s: %s", action, resp.Status)
	}
	if _, ok := f[action+"Response"]; !ok {
		return nil, fmt.Errorf("upnp: %s: no response element", action)
	}
	return f, nil
}

// soapFields maps the local name of every element to its text (leaves) or
// "" (inner elements).
func soapFields(body []byte) map[string]string {
	out := map[string]string{}
	d := xml.NewDecoder(bytes.NewReader(body))
	var cur string
	for {
		t, err := d.Token()
		if err != nil {
			return out
		}
		switch t := t.(type) {
		case xml.StartElement:
			cur = t.Name.Local
			if _, ok := out[cur]; !ok {
				out[cur] = ""
			}
		case xml.CharData:
			if cur != "" {
				if s := strings.TrimSpace(string(t)); s != "" {
					out[cur] = s
				}
			}
		case xml.EndElement:
			cur = ""
		}
	}
}

// externalIP asks s for the WAN address.
func (g *igd) externalIP(ctx context.Context, hc *http.Client, s *igdService) (netip.Addr, error) {
	f, err := soap(ctx, hc, s, "GetExternalIPAddress")
	if err != nil {
		return netip.Addr{}, err
	}
	a, err := netip.ParseAddr(f["NewExternalIPAddress"])
	if err != nil || !a.Is4() || a.IsUnspecified() {
		return netip.Addr{}, fmt.Errorf("upnp: no external address (%q)", f["NewExternalIPAddress"])
	}
	return a, nil
}

// add maps external UDP port ext to local. Lifetime 0 is permanent; routers
// that only take permanent leases (725) get one (renewed and deleted all
// the same). It returns the service used and the external port.
func (g *igd) add(ctx context.Context, local netip.AddrPort, ext uint16, life time.Duration) (svc *igdService, ip netip.Addr, port uint16, err error) {
	hc := httpClient(g.src)
	defer hc.CloseIdleConnections()
	for i := range g.services {
		s := &g.services[i]
		ip, err = g.externalIP(ctx, hc, s)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		port, err = g.addOn(ctx, hc, s, local, ext, life)
		if err == nil {
			return s, ip, port, nil
		}
		if ctx.Err() != nil {
			return
		}
	}
	if err == nil {
		err = errors.New("upnp: no service")
	}
	return
}

func (g *igd) addOn(ctx context.Context, hc *http.Client, s *igdService, local netip.AddrPort, ext uint16, life time.Duration) (uint16, error) {
	if ext == 0 {
		ext = local.Port()
	}
	lease := secs(life)
	args := func(port uint16) []soapArg {
		return []soapArg{{"NewRemoteHost", ""}, {"NewExternalPort", strconv.Itoa(int(port))}, {"NewProtocol", "UDP"},
			{"NewInternalPort", strconv.Itoa(int(local.Port()))}, {"NewInternalClient", local.Addr().String()},
			{"NewEnabled", "1"}, {"NewPortMappingDescription", g.description()}, {"NewLeaseDuration", strconv.FormatUint(uint64(lease), 10)}}
	}
	if strings.HasSuffix(s.typ, ":2") && !s.noAny {
		f, err := soap(ctx, hc, s, "AddAnyPortMapping", args(ext)...)
		if err == nil {
			if p, err := strconv.ParseUint(f["NewReservedPort"], 10, 16); err == nil && p != 0 {
				return uint16(p), nil
			}
			return ext, nil
		}
		if upnpCode(err) == 0 && ctx.Err() != nil {
			return 0, err
		}
		s.noAny = true
	}
	var err error
	for try := 0; try < 4; try++ {
		if _, err = soap(ctx, hc, s, "AddPortMapping", args(ext)...); err == nil {
			return ext, nil
		}
		switch upnpCode(err) {
		case 725: // OnlyPermanentLeasesSupported
			lease = 0
		case 724: // SamePortValuesRequired
			ext = local.Port()
		case 718, 716, 728: // conflict / wildcard port / no maps left: another port
			ext = uint16(1024 + rand.IntN(65535-1024))
		default:
			return 0, err
		}
	}
	return 0, err
}

// stale lists the external ports of s's permanent UDP mappings to src with
// one of our descriptions, skipping held. The table is read by index until
// the router says the index is past its end.
func (g *igd) stale(ctx context.Context, hc *http.Client, s *igdService, src netip.Addr, held func(uint16) bool) ([]uint16, error) {
	var out []uint16
	for i := 0; i < maxEntries; i++ {
		f, err := soap(ctx, hc, s, "GetGenericPortMappingEntry", soapArg{"NewPortMappingIndex", strconv.Itoa(i)})
		if err != nil {
			if code := upnpCode(err); code == 713 || code == 714 || code == 402 {
				return out, nil // the end of the table
			}
			if i == 0 {
				return out, err
			}
			return out, nil
		}
		client, err := netip.ParseAddr(f["NewInternalClient"])
		port, perr := strconv.ParseUint(f["NewExternalPort"], 10, 16)
		desc := f["NewPortMappingDescription"]
		if err != nil || perr != nil || port == 0 || client.Unmap() != src || !strings.EqualFold(f["NewProtocol"], "UDP") ||
			strings.TrimSpace(f["NewLeaseDuration"]) != "0" || f["NewRemoteHost"] != "" ||
			(desc != g.description() && !slices.Contains(g.old, desc) && desc != mappingDesc && desc != legacyDesc) || held(uint16(port)) {
			continue
		}
		out = append(out, uint16(port))
	}
	return out, nil
}

// description: our mappings' description (Options.Description, else
// mappingDesc).
func (g *igd) description() string {
	if g.desc == "" {
		return mappingDesc
	}
	return g.desc
}

func (g *igd) remove(ctx context.Context, s *igdService, ext uint16) error {
	hc := httpClient(g.src)
	defer hc.CloseIdleConnections()
	_, err := soap(ctx, hc, s, "DeletePortMapping",
		soapArg{"NewRemoteHost", ""}, soapArg{"NewExternalPort", strconv.Itoa(int(ext))}, soapArg{"NewProtocol", "UDP"})
	return err
}
