// Command check validates a public-services list (the release workflow runs
// it on the stamped list before signing).
package main

import (
	"fmt"
	"os"
	"time"

	"github.com/FrankoonG/hy2scale/core/publist"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: check LIST")
		os.Exit(2)
	}
	b, err := os.ReadFile(os.Args[1])
	if err == nil {
		var l *publist.List
		if l, err = publist.Parse(b); err == nil {
			switch {
			case !l.Expires.After(time.Now().Add(24 * time.Hour)):
				err = fmt.Errorf("expires too soon: %s", l.Expires)
			case len(l.Raw) == 0 || len(l.Release) == 0:
				err = fmt.Errorf("[raw] and [release] need an address each")
			default:
				fmt.Printf("sequence %d, expires %s: raw %d, release %d, ip %d, geoip %d, dht %d, nostr %d, mqtt %d, stun %d, deny %d\n",
					l.Sequence, l.Expires.Format(time.RFC3339), len(l.Raw), len(l.Release), len(l.IP), len(l.GeoIP), len(l.DHT), len(l.Nostr), len(l.MQTT), len(l.STUN), len(l.Deny))
			}
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
