package engine

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strconv"

	"github.com/FrankoonG/hy2scale/core/policy"
	"github.com/FrankoonG/hy2scale/core/proto"
	"github.com/FrankoonG/hy2scale/clientkit/overlay"
)

func validateMemberTerminals(rules []policy.Rule, fallback *policy.Terminal) error {
	if fallback != nil {
		if err := validateMemberTerminal(*fallback); err != nil {
			return err
		}
	}
	for _, rule := range rules {
		if err := validateMemberTerminal(rule.Then); err != nil {
			return fmt.Errorf("rule %q: %w", rule.ID, err)
		}
	}
	return nil
}

func validateMemberTerminal(terminal policy.Terminal) error {
	if terminal.Type == policy.TermFlow {
		return validateMemberTerminals(terminal.Rules, terminal.Default)
	}
	if terminal.Type != policy.TermExit || !slices.ContainsFunc(terminal.Paths, overlay.IsMemberPath) {
		return nil
	}
	if len(terminal.Paths) != 1 || terminal.Mode != "" || terminal.Quality != nil || terminal.ExitIface != "" || (terminal.Expand != nil && *terminal.Expand) {
		return fmt.Errorf("member exit requires a single path without quality, aggregate, expansion or an exit interface")
	}
	return validateExitPath(terminal.Paths[0])
}

func (e *Engine) SetMemberManager(manager *overlay.Manager) { e.members.Store(manager) }

func (e *Engine) MemberPathHealth(path string) error {
	if err := validateExitPath(path); err != nil {
		return err
	}
	return e.members.Load().MemberPathHealth(path)
}

func (e *Engine) dialMemberPath(ctx context.Context, path, network, target string, sourcePort uint16) (net.Conn, error) {
	if err := e.MemberPathHealth(path); err != nil {
		return nil, err
	}
	if _, echo := proto.ParseEcho(target); echo || proto.EchoFrom(ctx) {
		return nil, fmt.Errorf("member exit does not support ICMP echo")
	}
	if network != "tcp" && network != "udp" {
		return nil, fmt.Errorf("member exit does not support %s", network)
	}
	destination, err := netip.ParseAddrPort(target)
	if err != nil {
		host, service, err := net.SplitHostPort(target)
		if err != nil {
			return nil, err
		}
		port, err := strconv.ParseUint(service, 10, 16)
		if err != nil {
			return nil, err
		}
		ips, err := e.LookupHost(ctx, host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("member exit destination has no address")
		}
		destination = netip.AddrPortFrom(ips[0], uint16(port))
	}
	if sourcePort == 0 {
		sourcePort = uint16(49152 + rand.IntN(16384))
	}
	destination = netip.AddrPortFrom(destination.Addr().Unmap(), destination.Port())
	return e.members.Load().DialMemberPath(ctx, path, network, sourcePort, destination)
}
