package mesh

import (
	mathrand "math/rand/v2"
	"slices"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// Retained lobbies: a member back from old epochs costs a listener one ECDH
// per relay connection, rarely. Each retained topic has a budget of its own
// (a removed member who floods the topics it knows starves only those, not
// the retained lobbies of later epochs, whose names it never learnt), all
// of them within a node-wide cap. A removed member that knows every topic a
// device keeps (maxRecoveryLobbies, 16, two topics each across a period
// change: 32) drives at most 32 × 0.5 = 16 a second, half the cap, so the
// topics it does not know keep theirs. Keep the two in step if
// maxRecoveryLobbies grows.
//
// Within a topic, the ECDH goes by turns, not to whoever comes first: a new
// author's event waits (parked, a few per topic, up to a minute) and each
// ECDH the budget allows goes to one of the waiting authors drawn at random,
// one that asked again after a pause (a member beacons from one key until
// it is heard; a flood of fresh keys asks once each) before one that asked
// once. A removed
// member flooding a topic with fresh keys then gets most turns only while
// its keys ask again too, and even then the turns are drawn among authors,
// not events: a member waiting there is heard within a few of its beacons.
const (
	nostrRetainedTopicRate  = 0.5 // ECDHs a second on one retained topic
	nostrRetainedTopicBurst = 2
	nostrRetainedRate       = 32 // and on all of them, node-wide

	nostrParkedPerTopic = 16                     // new authors' events waiting on one topic
	nostrParkedContent  = 4096                   // the largest content kept waiting (a beacon's is about 450)
	nostrParkedAge      = publicFreshness        // a waiting event this old is dropped
	nostrAskAgain       = 500 * time.Millisecond // an author asking again after this pause asked twice
	nostrAsksPerTopic   = 512                    // authors remembered on one topic
	nostrAskMemory      = 2 * time.Minute
)

type nostrParked struct {
	conn    *nostrConn
	role    nostrKeyRole
	secret  [32]byte
	author  [32]byte
	from    string
	content string
	at      time.Time
	again   bool // its author asked before
}

type nostrAsk struct {
	last  time.Time
	again bool
}

type nostrRetainedTopic struct {
	limiter *rate.Limiter
	parked  []*nostrParked
	asks    map[[32]byte]*nostrAsk
	waiting bool // a timer takes the next turn
}

var (
	nostrRetainedKeys = rate.NewLimiter(nostrRetainedRate, 2*nostrRetainedRate)
	nostrRetainedMu   sync.Mutex
	nostrRetainedBy   = make(map[string]*nostrRetainedTopic)
)

// nostrRetainedTurn parks entry (a new author's event on a retained topic,
// as one connection got it) and, when the topic's budget allows an ECDH now,
// takes the waiting events whose turn it is: one author's, as each
// connection got it (one ECDH serves them all), entry's or another's; none
// yet when the budget does not allow it.
func nostrRetainedTurn(topic string, entry *nostrParked, now time.Time) []*nostrParked {
	nostrRetainedMu.Lock()
	defer nostrRetainedMu.Unlock()
	state := nostrRetainedBy[topic]
	if state == nil {
		if len(nostrRetainedBy) >= 1024 {
			clear(nostrRetainedBy)
		}
		state = &nostrRetainedTopic{limiter: rate.NewLimiter(nostrRetainedTopicRate, nostrRetainedTopicBurst), asks: make(map[[32]byte]*nostrAsk)}
		nostrRetainedBy[topic] = state
	}
	entry.at, entry.again = now, state.askLocked(entry.author, now)
	state.parkLocked(entry)
	return state.takeLocked(now)
}

// nostrOpenTurn opens the events a turn took.
func nostrOpenTurn(turn []*nostrParked) {
	for _, parked := range turn {
		parked.conn.open(parked.role, parked.secret, parked.author, parked.from, parked.content, nostrBudgetGranted)
	}
}

// takeLocked: the waiting events whose turn it is now, if the budget allows
// an ECDH; while events wait and it does not, a timer takes the next turn
// when it does.
func (state *nostrRetainedTopic) takeLocked(now time.Time) []*nostrParked {
	state.parked = slices.DeleteFunc(state.parked, func(parked *nostrParked) bool {
		return now.Sub(parked.at) > nostrParkedAge || parked.conn.failure() != nil
	})
	if len(state.parked) == 0 {
		return nil
	}
	if state.limiter.TokensAt(now) < 1 || nostrRetainedKeys.TokensAt(now) < 1 {
		if !state.waiting {
			state.waiting = true
			wait := time.Duration((1 - state.limiter.TokensAt(now)) / nostrRetainedTopicRate * float64(time.Second))
			time.AfterFunc(max(wait, 50*time.Millisecond), func() {
				nostrRetainedMu.Lock()
				state.waiting = false
				turn := state.takeLocked(time.Now())
				nostrRetainedMu.Unlock()
				nostrOpenTurn(turn)
			})
		}
		return nil
	}
	state.limiter.AllowN(now, 1)
	nostrRetainedKeys.AllowN(now, 1)
	pick := nostrPick(state.parked, func(parked *nostrParked) bool { return parked.again })
	if pick < 0 {
		pick = mathrand.N(len(state.parked))
	}
	author := state.parked[pick].author
	var turn []*nostrParked
	state.parked = slices.DeleteFunc(state.parked, func(parked *nostrParked) bool {
		if parked.author == author {
			turn = append(turn, parked)
			return true
		}
		return false
	})
	return turn
}

// askLocked notes that author asked now; true when it asked before, after a
// pause.
func (state *nostrRetainedTopic) askLocked(author [32]byte, now time.Time) bool {
	ask := state.asks[author]
	if ask == nil {
		if len(state.asks) >= nostrAsksPerTopic {
			state.forgetLocked(now)
		}
		state.asks[author] = &nostrAsk{last: now}
		return false
	}
	if now.Sub(ask.last) >= nostrAskAgain {
		ask.again = true
	}
	ask.last = now
	return ask.again
}

// forgetLocked makes room among the remembered authors: those silent for
// nostrAskMemory, else one that asked only once, else any one.
func (state *nostrRetainedTopic) forgetLocked(now time.Time) {
	for author, ask := range state.asks {
		if now.Sub(ask.last) > nostrAskMemory {
			delete(state.asks, author)
		}
	}
	if len(state.asks) < nostrAsksPerTopic {
		return
	}
	var any [32]byte
	found := false
	for author, ask := range state.asks {
		if !ask.again {
			delete(state.asks, author)
			return
		}
		if !found {
			any, found = author, true
		}
	}
	delete(state.asks, any)
}

// parkLocked keeps entry waiting: in place of its author's earlier event on
// the same connection, else in a free place, else in place of a random one
// that asked once (one that asked again gives way only to another such).
// The same author's event on another connection waits beside it (another
// device's, in a process holding several).
func (state *nostrRetainedTopic) parkLocked(entry *nostrParked) {
	if len(entry.content) > nostrParkedContent {
		return
	}
	if i := slices.IndexFunc(state.parked, func(parked *nostrParked) bool {
		return parked.author == entry.author && parked.conn == entry.conn
	}); i >= 0 {
		state.parked[i] = entry
		return
	}
	if entry.again {
		// its author asked again: its earlier events elsewhere count so too
		for _, parked := range state.parked {
			if parked.author == entry.author {
				parked.again = true
			}
		}
	}
	if len(state.parked) < nostrParkedPerTopic {
		state.parked = append(state.parked, entry)
		return
	}
	victim := nostrPick(state.parked, func(parked *nostrParked) bool { return !parked.again })
	if victim < 0 && entry.again {
		victim = mathrand.N(len(state.parked))
	}
	if victim >= 0 {
		state.parked[victim] = entry
	}
}

// nostrPick: the index of a random entry for which match holds, or -1.
func nostrPick(entries []*nostrParked, match func(*nostrParked) bool) int {
	pick, seen := -1, 0
	for i, entry := range entries {
		if match(entry) {
			if seen++; mathrand.N(seen) == 0 {
				pick = i
			}
		}
	}
	return pick
}
