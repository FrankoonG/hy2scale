package proto

import (
	"context"
	"strings"
)

// ICMP echo: a VPN client's ping travels as a datagram flow to "ip:0" whose
// context carries the echo mark; the node that finally dials it sends real
// ICMP echo requests and returns the replies. Each datagram of the flow is
// the echo's 2-byte sequence number followed by its data.
//
// Through other nodes the mark rides on the target as a tag (WithEcho, then
// WithEgress, then WithRestrict). Only a node that publishes AttrEcho
// understands it, so a sender adds it only for such an exit and fails the
// flow otherwise: an older exit never answers a ping it did not send.

// EchoTag ends a target that is an ICMP echo flow.
const EchoTag = "#i=1"

// AttrEcho: present on every node that answers EchoTag.
const AttrEcho = "icmp_echo"

// WithEcho tags addr as an echo flow (echo false leaves addr as is).
func WithEcho(addr string, echo bool) string {
	if !echo {
		return addr
	}
	return addr + EchoTag
}

// ParseEcho strips the echo tag from a target (one without restriction or
// exit interface tags: ParseRestrict and ParseEgress first).
func ParseEcho(addr string) (string, bool) {
	if base, ok := strings.CutSuffix(addr, EchoTag); ok {
		return base, true
	}
	return addr, false
}

type echoKey struct{}

// ContextEcho marks the flow dialled with ctx as an ICMP echo flow.
func ContextEcho(ctx context.Context, echo bool) context.Context {
	if !echo {
		return ctx
	}
	return context.WithValue(ctx, echoKey{}, true)
}

// EchoFrom: whether ctx marks an ICMP echo flow.
func EchoFrom(ctx context.Context) bool {
	v, _ := ctx.Value(echoKey{}).(bool)
	return v
}

// EchoOf: whether a node's attributes say it answers echo flows.
func EchoOf(a Attrs) bool {
	_, ok := a[AttrEcho]
	return ok
}
