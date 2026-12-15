//go:build !windows

package exitdns

import (
	"bufio"
	"net/netip"
	"os"
	"strings"
)

// resolvConf is read for the system's resolvers (a variable for tests).
var resolvConf = "/etc/resolv.conf"

// SystemUpstreams: the system's resolvers (the nameserver lines of
// /etc/resolv.conf).
func SystemUpstreams() []netip.AddrPort {
	f, err := os.Open(resolvConf)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []netip.AddrPort
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		host := fields[1]
		if i := strings.IndexByte(host, '%'); i >= 0 {
			continue // a zoned address cannot be dialled from here
		}
		if a, err := netip.ParseAddr(host); err == nil {
			out = append(out, netip.AddrPortFrom(a.Unmap(), Port))
		}
	}
	return out
}
