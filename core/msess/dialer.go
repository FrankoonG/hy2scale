package msess

import (
	"bufio"
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

// ErrUnsupported: no candidate exit speaks msess (legacy exit) — callers
// fall back to the pre-1.3.10 dispatch.
var ErrUnsupported = errors.New("msess: exit does not support sessions")

// ErrBusy: every candidate exit is at its session limit — callers fall back
// to a plain relay stream for this connection.
var ErrBusy = errors.New("msess: exit at session capacity")

// DialError: the exit answered but could not reach the target.
type DialError struct{ Msg string }

func (e *DialError) Error() string { return "msess: exit dial failed: " + e.Msg }

// Path manager tunables (the selector's own: selector.go).
var (
	RetireGrace = 2 * time.Second // a carrier switched away from is kept at least this long
	JoinStagger = time.Second     // failover: start the next candidate if none attached yet
	MaxSubflows = 6
	// MaxPathJoins: joins racing on one path. Through a relay hop each join
	// may be forwarded over another connection, so when the only candidate
	// path has a join stuck on a dead connection, another join on the same
	// path is the way out.
	MaxPathJoins = 3
)

// DialConfig describes one user connection.
type DialConfig struct {
	Mode   Mode
	Target string
	Paths  []Path // candidates; may end at different exits (selector)
	Prober *Prober
	// Grace: how long the connection survives with no working path to its
	// exit before it is closed (0 = OrphanBudget). The exit uses the same
	// value (sent in the handshake).
	Grace time.Duration
	// NoProbeWait: dial the first ranked path at once instead of waiting
	// (≤ 800 ms) for RTT samples — for a pinned route (direct mode), whose
	// candidates are only the carriers of one path.
	NoProbeWait bool
	// Tuning: the selector's own settings (zero = defaults).
	Tuning Tuning
	// Budget bounds the session's buffers together with the others that have
	// it (nil = the process's, see SetMemoryLimit; none by default).
	Budget *Budget
	Logf   func(string, ...any)
}

// Conn is the app-facing end of a session (net.Conn + CloseWrite).
type Conn struct {
	s  *session
	pm *pathMgr
}

func (c *Conn) Read(p []byte) (int, error)         { return c.s.Read(p) }
func (c *Conn) Write(p []byte) (int, error)        { return c.s.Write(p) }
func (c *Conn) Close() error                       { return c.s.Close() }
func (c *Conn) CloseWrite() error                  { return c.s.CloseWrite() }
func (c *Conn) LocalAddr() net.Addr                { return sessAddr("msess-local") }
func (c *Conn) RemoteAddr() net.Addr               { return sessAddr(c.pm.cfg.Target) }
func (c *Conn) SetReadDeadline(t time.Time) error  { return c.s.SetReadDeadline(t) }
func (c *Conn) SetWriteDeadline(t time.Time) error { return c.s.SetWriteDeadline(t) }
func (c *Conn) SetDeadline(t time.Time) error {
	c.s.SetReadDeadline(t)
	return c.s.SetWriteDeadline(t)
}

// Subflows reports the live carriers (diagnostics / tests).
func (c *Conn) Subflows() []SubflowStat { return c.s.subflowStats() }

// Exit is the exit node this session is bound to.
func (c *Conn) Exit() string { return c.pm.exit }

// Done is closed when the session has fully ended.
func (c *Conn) Done() <-chan struct{} { return c.s.done }

// Abort ends the session at once (both ends): the application's reads and
// writes fail with err.
func (c *Conn) Abort(err error) { c.s.abort(err) }

type sessAddr string

func (a sessAddr) Network() string { return "msess" }
func (a sessAddr) String() string  { return string(a) }

// Dial opens a stream (TCP) session to the best exit among cfg.Paths.
func Dial(ctx context.Context, cfg DialConfig) (*Conn, error) { return dial(ctx, cfg, false) }

// DialPacket opens a datagram (UDP) session: each Write is one datagram to
// cfg.Target, each Read one datagram back. The exit keeps a single UDP
// socket for the flow while the carrying paths change underneath.
func DialPacket(ctx context.Context, cfg DialConfig) (*Conn, error) { return dial(ctx, cfg, true) }

func dial(ctx context.Context, cfg DialConfig, packet bool) (*Conn, error) {
	if len(cfg.Paths) == 0 {
		return nil, errors.New("msess: no paths")
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	if cfg.Prober == nil {
		cfg.Prober = NewProber(cfg.Logf)
	}
	cfg.Budget = cfg.Budget.orProcess()
	pr := cfg.Prober
	if cfg.Mode == ModeAdaptive && pr.noAdaptive(cfg.Paths[0].Exit) {
		cfg.Mode = ModeBond // the exit predates adaptive sessions
	}
	pr.Track(cfg.Paths)
	ranked := pr.Rank(cfg.Paths)
	if _, ok := pr.Score(ranked[0].Name); !ok && !cfg.NoProbeWait {
		pr.ProbeNow(ctx, cfg.Paths, 800*time.Millisecond)
		ranked = pr.Rank(cfg.Paths)
	}
	var sid [16]byte
	rand.Read(sid[:])

	// exit groups in order of their best path
	var exits []string
	seen := map[string]bool{}
	for _, p := range ranked {
		if !seen[p.Exit] {
			seen[p.Exit] = true
			exits = append(exits, p.Exit)
		}
	}
	unsupported, busy, tried := 0, 0, 0
	var lastErr, unsupErr error
	for _, exit := range exits {
		// the paths to this exit: the selector keeps configuration order and
		// opens on the first settled one (usable for UpWindow), then the
		// first usable one; bond takes the ranked order
		var group, try []Path
		if cfg.Mode == ModeSelector || cfg.Mode == ModeAdaptive {
			var usable, rest []Path
			for _, p := range cfg.Paths {
				if p.Exit == exit {
					group = append(group, p)
				}
			}
			if cfg.Mode == ModeAdaptive {
				// light first: the group's interactive path leads, chosen
				// among the usable preferred paths when there are any
				tier := group
				var preferred []Path
				for _, p := range group {
					if p.Preferred && pr.HealthFor(p.Name, &cfg.Tuning).State.Usable() {
						preferred = append(preferred, p)
					}
				}
				if len(preferred) != 0 {
					tier = preferred
				}
				group = adaptiveOrder(group, pr.Interactive(tier, &cfg.Tuning))
			}
			for _, p := range group {
				switch h := pr.HealthFor(p.Name, &cfg.Tuning); {
				case h.Settled(cfg.Tuning.upWindow()):
					try = append(try, p)
				case h.State.Usable():
					usable = append(usable, p)
				default:
					rest = append(rest, p)
				}
			}
			try = append(append(try, usable...), rest...)
		} else {
			for _, p := range ranked {
				if p.Exit == exit {
					group = append(group, p)
				}
			}
			try = group
		}
		for _, p := range try {
			tried++
			grace := ClampGrace(cfg.Grace)
			kind := byte(kindOpen)
			if packet {
				kind = kindOpenPacket
			}
			conn, br, caps, err := handshake(ctx, p, hello{kind: kind, sid: sid, sub: 1, mode: cfg.Mode,
				grace: uint16(grace / time.Second), target: cfg.Target, rbuf: cfg.Budget.readerSize()})
			if err != nil {
				var de *DialError
				if errors.As(err, &de) {
					return nil, err // the exit can't reach the target; other paths won't help
				}
				if errors.Is(err, errNoAdaptive) {
					pr.markNoAdaptive(exit)
					cfg.Mode = ModeBond
					return dial(ctx, cfg, packet)
				}
				if errors.Is(err, ErrUnsupported) {
					unsupported++
					unsupErr = err
				}
				lastErr = err
				if errors.Is(err, ErrBusy) {
					busy++ // the exit answered: the path works
					continue
				}
				pr.Fail(p.Name)
				continue
			}
			s := newSession(sid, cfg.Mode, false, cfg.Logf)
			s.mu.Lock()
			s.orphan = grace
			s.packet = packet
			s.setBudgetLocked(cfg.Budget)
			s.canSwitch = caps
			s.lastDgram = time.Now()
			s.mu.Unlock()
			pm := &pathMgr{s: s, cfg: cfg, exit: exit, paths: group, backoff: map[string]time.Time{},
				dialing: map[string]int{}, lastSwitch: time.Now(), opened: time.Now(), rateAt: time.Now()}
			// paths that lost other sessions' subflows lately rest for this one too
			for _, q := range group {
				if until := cfg.Prober.RestUntil(q.Name); !until.IsZero() {
					pm.backoff[q.Name] = until
				}
			}
			for _, q := range cfg.Paths {
				if q.Exit == exit {
					pm.display = append(pm.display, q)
				}
			}
			s.mu.Lock() // (its timer runs already)
			s.nextSub = 1
			s.onEvent = pm.onEvent
			s.mu.Unlock()
			sf := s.attach(conn, br, 1, p.Name)
			if sf == nil {
				return nil, ErrAborted
			}
			pm.mu.Lock()
			pm.started = true
			pm.mu.Unlock()
			return &Conn{s: s, pm: pm}, nil
		}
	}
	if tried > 0 && unsupported == tried {
		return nil, unsupErr // wraps ErrUnsupported and says why
	}
	if tried > 0 && unsupported+busy == tried {
		return nil, ErrBusy
	}
	return nil, fmt.Errorf("msess: no usable path: %w", lastErr)
}

// handshake dials p and performs HELLO / HELLO_ACK; caps: the exit takes
// fMode (Conn.Retarget may switch the session's mode).
func handshake(ctx context.Context, p Path, h hello) (c net.Conn, br *bufio.Reader, caps bool, err error) {
	c, br, a, err := handshakeAck(ctx, p, h)
	return c, br, err == nil && a.msg == ackCaps, err
}

func handshakeAck(ctx context.Context, p Path, h hello) (net.Conn, *bufio.Reader, helloAck, error) {
	dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	c, err := p.open(dctx, h)
	cancel()
	if err != nil {
		return nil, nil, helloAck{}, err
	}
	c.SetDeadline(time.Now().Add(15 * time.Second))
	br := bufio.NewReaderSize(c, cmp.Or(h.rbuf, 32<<10))
	a, err := readHelloAck(br)
	if err != nil {
		c.Close()
		if (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)) && !p.Capable {
			// the far end closed on our HELLO: a pre-1.3.10 exit treating
			// the subflow address as a (failed) TCP target
			return nil, nil, helloAck{}, fmt.Errorf("%w (%s)", ErrUnsupported, p.Name)
		}
		return nil, nil, helloAck{}, err
	}
	switch a.status {
	case stOK:
	case stDialFailed:
		c.Close()
		return nil, nil, helloAck{}, &DialError{Msg: a.msg}
	case stUnknown:
		c.Close()
		return nil, nil, helloAck{}, fmt.Errorf("%w (%s)", errUnknownSession, a.msg)
	case stRefused:
		c.Close()
		if a.msg == refusedCapacity {
			return nil, nil, helloAck{}, fmt.Errorf("%w (%s)", ErrBusy, p.Name)
		}
		if a.msg == refusedModeChanged {
			return nil, nil, helloAck{}, fmt.Errorf("%w (%s)", errModeChanged, p.Name)
		}
		if a.msg == refusedBadMode && h.mode == ModeAdaptive {
			return nil, nil, helloAck{}, fmt.Errorf("%w (%s)", errNoAdaptive, p.Name)
		}
		return nil, nil, helloAck{}, fmt.Errorf("msess: %s refused: %s", p.Name, a.msg)
	default:
		c.Close()
		return nil, nil, helloAck{}, fmt.Errorf("msess: %s refused (%d): %s", p.Name, a.status, a.msg)
	}
	c.SetDeadline(time.Time{})
	return c, br, a, nil
}

// pathMgr keeps a client session supplied with carriers.
type pathMgr struct {
	mu      sync.Mutex // guards the fields below (never held with s.mu... see onEvent)
	s       *session
	cfg     DialConfig
	exit    string
	paths   []Path
	started bool

	backoff    map[string]time.Time
	dialing    map[string]int // joins in flight per path
	lastEval   time.Time
	lastJoin   time.Time
	lastSwitch time.Time
	roleAt     time.Time // the selector's carrier last restated (RoleRepeat)
	opened     time.Time

	// selector (selector.go)
	win       map[string]time.Duration // a path's longer up-window after it flapped
	upAt      map[string]time.Time     // when the session last moved to a path
	leftStuck map[string]bool          // left because data stalled on it
	leftAt    map[string]time.Time     // when the session last left a path that did not serve it
	lastDecay time.Time
	lastHot   time.Time
	jitter    time.Duration
	busyUntil time.Time // moved BusyRate recently (both directions)
	busySince time.Time // start of the current busy spell
	rateBytes uint64
	rateAt    time.Time
	loaded    []rttSample // the active path's RTT while busy (loadedRefLocked)
	loadPath  string

	// live view (live.go)
	display  []Path // the exit's paths in configuration order
	switches int
	events   []LiveEvent
	liveAt   time.Time
	liveSnap map[string]uint64
	liveRate map[string]float64

	ad *adaptState // adaptive aggregate (adaptive.go)

	wantMode Mode // Retarget: the mode to switch to once a carrier exists (0: none)

	lastChanceAt time.Time // the last join past the backoff (join_backoff.go)
}

// onEvent runs under s.mu: only bookkeeping and goroutine spawns here.
func (pm *pathMgr) onEvent(ev string, sf *subflow) {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	if !pm.started {
		return
	}
	now := time.Now()
	switch ev {
	case "down":
		// a carrier closing with its session (the app closed, or both
		// directions are done) is no fault of the path
		s := pm.s
		if sf.retiring || s.dead || s.closed || s.finAcked && s.peerFin {
			return
		}
		if !sf.standby.Load() || s.mode == ModeBond || s.mode == ModeAdaptive && sf.carry {
			pm.noteLocked(LiveEvent{At: now, Kind: "down", To: sf.path})
		}
		pm.backoff[sf.path] = now.Add(pm.cfg.Prober.PathDown(sf.path, now.Sub(sf.added)))
		pm.cfg.Prober.Fail(sf.path)
		pm.lastEval = time.Time{} // react on the next tick
	case "tick":
		if now.Sub(pm.lastEval) < 200*time.Millisecond {
			return
		}
		pm.lastEval = now
		if pm.wantMode != 0 {
			pm.applyModeLocked()
		}
		pm.evalLocked(now)
		pm.restateRoleLocked(now)
	}
}

// RoleRepeat: how often a selector session restates its carrier to the
// exit. A choice can arrive before the mode switch it follows (another
// subflow) and be dropped there; the exit then sends on another subflow
// than the one chosen until this restatement.
const RoleRepeat = 3 * time.Second

func (pm *pathMgr) restateRoleLocked(now time.Time) {
	s := pm.s
	if s.mode != ModeSelector || s.active == nil || s.active.dead || now.Sub(pm.roleAt) < RoleRepeat {
		return
	}
	pm.roleAt = now
	s.active.queueCtrl(fRole, []byte{1})
	s.cond.Broadcast()
}

// readyLocked: the path does not rest (backoff) — or every path of the
// group rests: a rest is a preference among paths, never the reason a
// session has none.
func (pm *pathMgr) readyLocked(name string, now time.Time) bool {
	if !pm.cfg.Prober.joinOpen(name, now) && !pm.lastChanceLocked(now) {
		return false // a failed join backs off even as the only path (join_backoff.go)
	}
	if !now.Before(pm.backoff[name]) {
		return true
	}
	for _, p := range pm.paths {
		if p.Name != name && !now.Before(pm.backoff[p.Name]) {
			return false
		}
	}
	return true
}

func (pm *pathMgr) livePathsLocked() map[string]*subflow {
	m := map[string]*subflow{}
	for _, sf := range pm.s.subs {
		if !sf.dead && !sf.retiring {
			m[sf.path] = sf
		}
	}
	return m
}

func (pm *pathMgr) evalLocked(now time.Time) {
	s := pm.s
	if s.dead || s.closed && s.finAcked {
		return
	}
	pm.liveRateLocked(now)
	live := pm.livePathsLocked()
	ranked := pm.cfg.Prober.Rank(pm.paths)
	usable := func(p Path) bool {
		return live[p.Name] == nil && pm.dialing[p.Name] == 0 && pm.readyLocked(p.Name, now)
	}
	// raceAgain: every candidate already has a join in flight and none has
	// attached for JoinStagger — start one more on the best of them.
	raceAgain := func(kind int) bool {
		if len(live) > 0 || len(pm.dialing) == 0 || now.Sub(pm.lastJoin) < JoinStagger {
			return false
		}
		for _, p := range ranked {
			if live[p.Name] == nil && pm.dialing[p.Name] > 0 && pm.dialing[p.Name] < MaxPathJoins {
				pm.startJoinLocked(p, kind)
				pm.lastJoin = now
				return true
			}
		}
		return false
	}
	if s.mode == ModeAdaptive {
		pm.evalAdaptiveLocked(now)
		return
	}
	if s.mode == ModeBond {
		n := len(live) + len(pm.dialing)
		for _, p := range ranked {
			if n >= MaxSubflows {
				break
			}
			if usable(p) && !pm.cfg.Prober.Failed(p.Name) {
				pm.startJoinLocked(p, joinSpare)
				n++
			}
		}
		// nothing alive and every path marked failed: still keep trying
		if len(live) == 0 && len(pm.dialing) == 0 {
			for _, p := range ranked {
				if usable(p) {
					pm.startJoinLocked(p, joinSpare)
					pm.lastJoin = now
					break
				}
			}
		}
		raceAgain(joinSpare)
		return
	}
	pm.evalSelectorLocked(now)
}

// Join kinds.
const (
	joinSpare    = iota // bond: one more carrier
	joinFailover        // selector: becomes active unless a racing join already did
	joinSwitch          // selector switch: becomes active
	joinStandby         // selector: an idle warm standby (holds a standby slot)
)

// startJoinLocked dials a join subflow on p in the background.
func (pm *pathMgr) startJoinLocked(p Path, kind int) {
	started := time.Now()
	if !pm.cfg.Prober.joinStart(p.Name, started) {
		if !pm.lastChanceLocked(started) {
			if kind == joinStandby {
				standbyLive.Add(-1)
			}
			return // backing off, or another session's trial join holds the path
		}
		pm.lastChanceAt = started
	}
	pm.dialing[p.Name]++
	s := pm.s
	s.nextSub++
	id := s.nextSub
	rx := s.rRead
	sid := s.id
	mode := s.mode
	go func() {
		conn, br, _, err := handshake(context.Background(), p, hello{kind: kindJoin, sid: sid, sub: id, mode: mode, rxNext: rx,
			rbuf: pm.cfg.Budget.readerSize()})
		pm.mu.Lock()
		if pm.dialing[p.Name]--; pm.dialing[p.Name] <= 0 {
			delete(pm.dialing, p.Name)
		}
		if errors.Is(err, errModeChanged) {
			// started before Retarget switched the mode: no fault of the path
			pm.cfg.Prober.joinRelease(p.Name, started)
			if kind == joinStandby {
				standbyLive.Add(-1)
			}
			pm.lastEval = time.Time{}
			pm.mu.Unlock()
			return
		}
		if err != nil {
			if kind == joinStandby {
				standbyLive.Add(-1)
			}
			pm.backoff[p.Name] = time.Now().Add(pm.cfg.Prober.PathDown(p.Name, 0))
			pm.mu.Unlock()
			if errors.Is(err, errUnknownSession) {
				pm.cfg.Prober.joinRelease(p.Name, started)
			} else {
				pm.cfg.Prober.joinDone(p.Name, started, false)
			}
			pm.cfg.Prober.Fail(p.Name)
			pm.cfg.Logf("[msess] %s: join %s failed: %v", s.sidShort(), p.Name, err)
			if errors.Is(err, errUnknownSession) {
				s.abort(err)
			}
			return
		}
		pm.mu.Unlock()
		pm.cfg.Prober.joinDone(p.Name, started, true)
		sf := s.attach(conn, br, id, p.Name)
		if sf == nil {
			if kind == joinStandby {
				standbyLive.Add(-1)
			}
			return
		}
		if kind == joinStandby {
			sf.standby.Store(true)
		}
		if mode == ModeBond {
			pm.mu.Lock()
			pm.noteLocked(LiveEvent{At: time.Now(), Kind: "join", To: p.Name})
			pm.mu.Unlock()
		}
		s.mu.Lock()
		if s.mode == ModeAdaptive {
			pm.mu.Lock()
			a := pm.ad
			light := a == nil || a.stage == 0
			if !light {
				switch {
				case kind == joinSwitch && a.pending == p.Name && a.stage == 1:
					a.pending = ""
					s.switchKeepLocked(sf, a.pendingRequeue)
				case kind == joinSpare:
					pm.noteLocked(LiveEvent{At: time.Now(), Kind: "join", To: p.Name})
				}
				pm.lastEval = time.Time{} // place it on the next tick
			}
			pm.mu.Unlock()
			if light {
				// light: like quality
				if kind == joinSwitch || s.active == nil || s.active.dead || s.active == sf {
					s.switchKeepLocked(sf, true)
				} else if kind != joinStandby {
					sf.retiring = true
					go s.kill(sf, errors.New("lost join race"))
				}
			}
		} else if s.mode == ModeSelector {
			// attach() already made sf active when nothing was: that is a win too
			if kind == joinSwitch || s.active == nil || s.active.dead || s.active == sf {
				s.switchKeepLocked(sf, true)
			} else if kind == joinStandby {
				// warm standby: attached and idle
			} else {
				sf.retiring = true // lost the failover race: no penalty for its path
				go s.kill(sf, errors.New("lost join race"))
			}
		}
		s.mu.Unlock()
	}()
}

var errUnknownSession = errors.New("msess: exit lost the session")

var errModeChanged = errors.New("msess: the session changed mode")

// setActiveLocked makes sf the selector data carrier and retires the old
// one: its unacked data is resent on sf (the receiver drops duplicates).
func (s *session) setActiveLocked(sf *subflow) {
	old := s.active
	s.active = sf
	sf.queueCtrl(fRole, []byte{1})
	if old != nil && old != sf && !old.dead {
		for _, sp := range old.infl {
			s.requeueLocked(sp)
		}
		old.infl = nil
		old.retiring = true
		go func() {
			time.Sleep(RetireGrace)
			s.kill(old, errors.New("retired"))
		}()
	}
	s.cond.Broadcast()
}
