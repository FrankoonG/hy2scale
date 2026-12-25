package proto

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
)

// Exit interface: a flow may name the interface (and source address) of its
// exit node it leaves through. The choice rides on the target as a tag,
// before the restriction tag (WithEgress, then WithRestrict); only an exit
// that publishes AttrExitIfaces understands it, so a sender adds it only
// for such an exit and fails the flow otherwise.

// EgressTag precedes the chosen interface ("eth0" or "eth0/192.0.2.1",
// query-escaped) at the end of a target.
const EgressTag = "#e="

// AttrExitIfaces: the interfaces of the node other nodes may choose as
// their exit interface ([]ExitIface; present, possibly empty, on every node
// that understands EgressTag).
const AttrExitIfaces = "exit_ifaces"

// ExitIface is one interface a node offers as an exit interface.
type ExitIface struct {
	Name   string   `json:"name"`
	Parent string   `json:"parent,omitempty"` // a child interface's NIC
	Up     bool     `json:"up"`
	Addrs  []string `json:"addrs,omitempty"`
}

// WithEgress tags addr with the exit interface sel ("" leaves addr as is).
func WithEgress(addr, sel string) string {
	if sel == "" {
		return addr
	}
	return addr + EgressTag + url.QueryEscape(sel)
}

// ParseEgress strips the exit interface tag from a target (one without a
// restriction tag: ParseRestrict first).
func ParseEgress(addr string) (string, string) {
	i := strings.LastIndex(addr, EgressTag)
	if i < 0 {
		return addr, ""
	}
	sel, err := url.QueryUnescape(addr[i+len(EgressTag):])
	if err != nil || sel == "" {
		return addr, ""
	}
	return addr[:i], sel
}

// SplitEgress: an exit interface choice as interface and source address.
func SplitEgress(sel string) (iface, src string) {
	iface, src, _ = strings.Cut(sel, "/")
	return iface, src
}

type egressKey struct{}

// ContextEgress: the flow dialled with ctx leaves through sel ("" = no
// choice).
func ContextEgress(ctx context.Context, sel string) context.Context {
	if sel == "" {
		return ctx
	}
	return context.WithValue(ctx, egressKey{}, sel)
}

// EgressFrom: the exit interface ctx carries ("" = none).
func EgressFrom(ctx context.Context) string {
	s, _ := ctx.Value(egressKey{}).(string)
	return s
}

// ExitIfacesOf: the exit interfaces a node's attributes publish; ok=false
// when it does not understand EgressTag.
func ExitIfacesOf(a Attrs) ([]ExitIface, bool) {
	raw, ok := a[AttrExitIfaces]
	if !ok {
		return nil, false
	}
	var out []ExitIface
	if json.Unmarshal(raw, &out) != nil {
		return nil, false
	}
	return out, true
}
