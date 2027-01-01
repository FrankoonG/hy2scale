package nodepunch

import (
	"errors"
	"math/rand/v2"
	"time"
)

// Retry spaces the tries of one way over public services; zero: try now.
//
// A try that reached no relay asked nobody: this device is offline, or its
// network is bad for a while. The next one follows soon however many there
// were, else a device back online would wait out what had grown meanwhile.
// One the other side did not answer waits twice as long as the last, but
// not long at first: the other side, or a relay, may be away for a moment.
// Every wait is up to half as long again, by chance.
type Retry struct {
	at    time.Time     // not before
	wait  time.Duration // after the last try that was not answered
	since time.Time     // the first of these tries failed
}

const (
	retryUnmet = 20 * time.Second // without a relay
	retryMin   = 30 * time.Second // a node takes three requests in a row, then one every 20 s
	retrySoon  = 2 * time.Minute  // at most, for the first retryFor; then also without a relay
	retryFor   = 30 * time.Minute
	retryLater = 10 * time.Minute
)

// Due: a try may begin now.
func (retry *Retry) Due(now time.Time) bool { return !now.Before(retry.at) }

// Failed notes that a try ended with err.
func (retry *Retry) Failed(err error, now time.Time) {
	if retry.since.IsZero() {
		retry.since = now
	}
	long := now.Sub(retry.since) >= retryFor
	if errors.Is(err, ErrNoRelay) {
		retry.wait = 0
		wait := retryUnmet
		if long {
			wait = retrySoon
		}
		retry.at = now.Add(wait + rand.N(wait/2))
		return
	}
	most := retrySoon
	if long {
		most = retryLater
	}
	retry.wait = min(max(2*retry.wait, retryMin), most)
	retry.at = now.Add(retry.wait + rand.N(retry.wait/2))
}
