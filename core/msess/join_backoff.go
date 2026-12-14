package msess

import (
	"math/rand/v2"
	"time"
)

// Join backoff. A failed join keeps the path out of every session of the
// node (the Prober is shared) for JoinBackoffMin, doubling with each further
// failure up to JoinBackoffMax, with ±20% jitter. Unlike a lost subflow's
// rest (PathDown), this holds even when every path of a session rests: a
// path that cannot be joined is not retried at once just because it is the
// only one.
//
// While a path is in this state, one session at a time tries it (a trial
// join); the others wait for its result. Success ends the backoff for all;
// failure extends it. Joins that were already under way when a failure was
// recorded are the same incident and do not extend it again.
//
// Every join error counts, including local congestion errors (ENOBUFS /
// WSAENOBUFS): those mean the sender's queue is full, and retrying at once is
// what fills it.
var (
	JoinBackoffMin = 200 * time.Millisecond
	JoinBackoffMax = 8 * time.Second
	// JoinTrialMax: a trial join not finished in this long no longer holds
	// the path (the handshake has its own deadline).
	JoinTrialMax = 15 * time.Second
)

type joinState struct {
	fails    int
	until    time.Time // retry not before
	lastFail time.Time
	trial    time.Time // a session's trial join started then (zero: none)
}

// joinOpen: path name may be joined now — not backing off after a failed
// join, and no other session's trial join in flight.
func (pr *Prober) joinOpen(name string, now time.Time) bool {
	pr.mu.Lock()
	defer pr.mu.Unlock()
	st := pr.joins[name]
	return st == nil || !now.Before(st.until) && (st.trial.IsZero() || now.Sub(st.trial) >= JoinTrialMax)
}

// joinStart: a session starts a join on name at now; false when it may not
// (backing off, or another session's trial holds the path).
func (pr *Prober) joinStart(name string, now time.Time) bool {
	pr.mu.Lock()
	defer pr.mu.Unlock()
	st := pr.joins[name]
	if st == nil {
		return true
	}
	if now.Before(st.until) || !st.trial.IsZero() && now.Sub(st.trial) < JoinTrialMax {
		return false
	}
	st.trial = now
	return true
}

// joinDone records the end of a join on name started at started.
func (pr *Prober) joinDone(name string, started time.Time, ok bool) {
	now := time.Now()
	pr.mu.Lock()
	defer pr.mu.Unlock()
	if pr.joins == nil {
		pr.joins = map[string]*joinState{}
	}
	st := pr.joins[name]
	if ok {
		delete(pr.joins, name)
		return
	}
	if st == nil {
		st = &joinState{}
		pr.joins[name] = st
	}
	if st.trial.Equal(started) {
		st.trial = time.Time{}
	}
	if !st.lastFail.IsZero() && started.Before(st.lastFail) {
		return // under way when the last failure was recorded: same incident
	}
	st.fails++
	wait := JoinBackoffMin << min(st.fails-1, 16)
	if wait <= 0 || wait > JoinBackoffMax {
		wait = JoinBackoffMax
	}
	wait = time.Duration(float64(wait) * (0.8 + 0.4*rand.Float64()))
	st.lastFail, st.until = now, now.Add(wait)
}

// joinRelease ends a join on name that says nothing about the path (the
// session changed mode, or the exit no longer knows the session).
func (pr *Prober) joinRelease(name string, started time.Time) {
	pr.mu.Lock()
	defer pr.mu.Unlock()
	if st := pr.joins[name]; st != nil && st.trial.Equal(started) {
		st.trial = time.Time{}
	}
}

// LastChance: in the last this-long of its grace, a session without a
// carrier joins every LastChanceEvery, backoff or not — so the backoff never
// outlasts the grace of a session whose path came back while it waited.
var (
	LastChance      = 1500 * time.Millisecond
	LastChanceEvery = 500 * time.Millisecond
)

// lastChanceLocked: the session (no carrier) is in the last LastChance of
// its grace and has not joined in the last LastChanceEvery (s.mu held).
func (pm *pathMgr) lastChanceLocked(now time.Time) bool {
	s := pm.s
	if len(s.subs) != 0 || s.noSubFrom.IsZero() || now.Sub(pm.lastChanceAt) < LastChanceEvery {
		return false
	}
	return s.orphanBudgetLocked()-now.Sub(s.noSubFrom) <= LastChance
}

// JoinBackoff reports how long joins on name wait now (0: none) and how many
// failed in a row.
func (pr *Prober) JoinBackoff(name string) (time.Duration, int) {
	pr.mu.Lock()
	defer pr.mu.Unlock()
	st := pr.joins[name]
	if st == nil {
		return 0, 0
	}
	return max(time.Until(st.until), 0), st.fails
}
