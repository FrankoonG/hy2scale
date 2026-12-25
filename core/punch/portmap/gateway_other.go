//go:build !linux && !darwin && !windows

package portmap

import "net/netip"

func defaultGateway4() (netip.Addr, error) { return netip.Addr{}, errNoGateway }
func defaultGateway6() (netip.Addr, error) { return netip.Addr{}, errNoGateway }
