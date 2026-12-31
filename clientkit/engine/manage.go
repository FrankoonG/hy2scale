package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"

	"github.com/FrankoonG/hy2scale/clientkit/overlay"
	"github.com/FrankoonG/hy2scale/core/proto"
)

// ErrManageRestricted: the gateway grants restricted access, which does
// not reach any node's management (the gateway refuses the stream).
var ErrManageRestricted = errors.New("restricted access does not manage nodes")

// DialManagement opens the management stream (proto.StreamAPI: the node's
// own web panel and API) of the node at path, "G1" or "G1/X/Y", as
// hy2scale's remote management does. The first hop must grant full
// access; the nested rules apply to the path. The node at the end decides
// whether the request needs signing in (its relay-trust setting).
func (e *Engine) DialManagement(ctx context.Context, path string) (net.Conn, error) {
	parts := strings.Split(path, "/")
	if path == "" || slices.Contains(parts, "") || overlay.IsMemberPath(path) {
		return nil, fmt.Errorf("management path %q: not a node path", path)
	}
	if slices.Contains(parts, e.Config().Name) {
		return nil, fmt.Errorf("management path %q passes this device", path)
	}
	if err := e.punchPathAllowed(parts); err != nil {
		return nil, fmt.Errorf("management path %q: %w", path, err)
	}
	if !e.node.HasPeer(parts[0]) {
		return nil, fmt.Errorf("management path %q: %s is not connected", path, parts[0])
	}
	if e.node.IsRestricted(parts[0]) {
		return nil, ErrManageRestricted
	}
	if len(parts) == 1 {
		return e.node.DialTCP(ctx, parts[0], proto.StreamAPI)
	}
	return e.node.DialVia(ctx, parts, proto.StreamAPI)
}
