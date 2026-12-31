package engine

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/FrankoonG/hy2scale/clientkit/overlay"
	"github.com/FrankoonG/hy2scale/core/msess"
	"github.com/FrankoonG/hy2scale/core/node"
	"github.com/FrankoonG/hy2scale/core/policy"
)

// ExitDown is an exit that flows are sent to and that does not answer.
type ExitDown struct {
	Paths []string  `json:"paths"` // as the rule or the exit mode names it
	Since time.Time `json:"since"` // the start of the first flow it left unanswered
	Error string    `json:"error"` // what the last one failed with
}

// When an exit counts as down: this many flows in a row without an answer
// of its own, over at least this long. One not tried any more is not known
// to be down.
const (
	exitDownFlows  = 3
	exitDownSpan   = 5 * time.Second
	exitDownForget = 2 * time.Minute
)

// exitHealth follows how the exits answer the flows sent to them. The node
// tree does not tell: a node stays listed over another path while the one
// in use is dead.
type exitHealth struct {
	mu    sync.Mutex
	exits map[string]*exitRun
}

type exitRun struct {
	paths    []string
	answered time.Time // when it answered last
	since    time.Time // the start of the first flow unanswered after that
	last     time.Time
	failed   int
	err      string
}

// note records the outcome of a flow started at start and sent as d says.
func (h *exitHealth) note(d policy.Decision, start, now time.Time, err error) {
	if d.Terminal.Type != policy.TermExit || len(d.Terminal.Paths) == 0 {
		return
	}
	answered := err == nil || exitAnswered(err)
	if !answered && !exitSilent(d.Terminal.Paths, err) {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	key := strings.Join(d.Terminal.Paths, "\n")
	r := h.exits[key]
	if r == nil {
		if answered {
			return
		}
		r = &exitRun{paths: slices.Clone(d.Terminal.Paths)}
		if h.exits == nil {
			h.exits = map[string]*exitRun{}
		}
		h.exits[key] = r
	}
	if answered {
		r.answered, r.failed = now, 0
		return
	}
	if start.Before(r.answered) { // it has answered another one since
		return
	}
	if r.failed == 0 || now.Sub(r.last) > exitDownForget {
		r.failed, r.since = 0, start
	}
	if start.Before(r.since) {
		r.since = start
	}
	r.failed++
	r.last, r.err = now, err.Error()
}

// down lists the exits that do not answer now.
func (h *exitHealth) down(now time.Time) []ExitDown {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []ExitDown
	for key, r := range h.exits {
		if now.Sub(r.last) > exitDownForget {
			delete(h.exits, key)
			continue
		}
		if r.failed >= exitDownFlows && r.last.Sub(r.since) >= exitDownSpan {
			out = append(out, ExitDown{Paths: r.paths, Since: r.since, Error: r.err})
		}
	}
	slices.SortFunc(out, func(a, b ExitDown) int { return a.Since.Compare(b.Since) })
	return out
}

func (h *exitHealth) clear() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.exits = nil
}

// exitAnswered: err is the exit's own answer that it could not reach the
// target: the exit works.
func exitAnswered(err error) bool {
	var de *msess.DialError
	return errors.Is(err, node.ErrRemoteDial) || errors.As(err, &de)
}

// exitSilent: err says that the exit gave no answer, not that this device
// refused the flow or that whoever wanted it gave up.
func exitSilent(paths []string, err error) bool {
	if errors.Is(err, context.Canceled) || errors.Is(err, ErrNoFamily) {
		return false
	}
	if deny, _ := IsDeny(err); deny {
		return false
	}
	// through a member, a target that does not answer looks the same as a
	// member that does not: only the member's own state tells
	if overlay.IsMemberPath(paths[0]) {
		return errors.Is(err, overlay.ErrUnreachable)
	}
	return true
}

// ExitUsable reports whether something at the other end of one of paths can
// be expected to answer: its gateway or member is connected, and flows sent
// to these paths are not left unanswered.
func (e *Engine) ExitUsable(paths []string) bool {
	if slices.ContainsFunc(e.ExitsDown(), func(d ExitDown) bool { return slices.Equal(d.Paths, paths) }) {
		return false
	}
	return slices.ContainsFunc(paths, func(path string) bool {
		if overlay.IsMemberPath(path) {
			return e.MemberPathHealth(path) == nil
		}
		root, _, _ := strings.Cut(path, "/")
		return e.gatewayUp(root)
	})
}

// gatewayUp reports whether the gateway of that name, its entry's or its
// node's, is connected.
func (e *Engine) gatewayUp(name string) bool {
	return slices.ContainsFunc(e.Gateways(), func(s GatewayStatus) bool {
		return s.Connected && (s.Name == name || s.Actual == name)
	})
}

// ExitsDown lists the exits in use that do not answer, longest first.
func (e *Engine) ExitsDown() []ExitDown { return e.health.down(time.Now()) }
