package engine

import (
	"context"
	"fmt"
	"net"
	"slices"
	"strings"

	"github.com/FrankoonG/hy2scale/clientkit/overlay"
	"github.com/FrankoonG/hy2scale/core/policy"
)

// DialPath dials target ("host:port") out of the exit at path ("G1",
// "G1/X", a member path), whatever the rules say: for a forward the user
// opened on this device (a port, a proxy). Restricted access carries it
// (it is traffic); the nested rules apply to a node path.
func (e *Engine) DialPath(ctx context.Context, path, network, target string) (net.Conn, error) {
	if path == "" {
		return nil, fmt.Errorf("an exit path is required")
	}
	if !overlay.IsMemberPath(path) {
		parts := strings.Split(path, "/")
		if slices.Contains(parts, "") {
			return nil, fmt.Errorf("exit path %q: an empty hop", path)
		}
		if slices.Contains(parts, e.Config().Name) {
			return nil, fmt.Errorf("exit path %q passes this device", path)
		}
		if err := e.punchPathAllowed(parts); err != nil {
			return nil, fmt.Errorf("exit path %q: %w", path, err)
		}
	}
	d := policy.Decision{Terminal: policy.Terminal{Type: policy.TermExit, Paths: []string{path}}, Reason: policy.ReasonRule}
	conn, _, err := e.dialExit(policy.WithDecided(ctx), d, network, target, 0)
	return conn, err
}
