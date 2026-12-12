package publist

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net/http"
	"slices"
	"sync"
	"time"
)

// Health of a GitHub address.
type Health struct {
	LastOK    *time.Time `json:"last_ok"`
	LatencyMS *int64     `json:"latency_ms"`
	Error     string     `json:"error"`
}

// Status is what the updater knows.
type Status struct {
	// List is the accepted list (nil: none yet).
	List *List `json:"list"`
	// Raw and Release are the GitHub addresses in use, in order.
	Raw     []string `json:"raw"`
	Release []string `json:"release"`
	// Health by address (an address in both lists has one entry per use:
	// "raw " or "release " + address).
	Health    map[string]*Health `json:"health"`
	LastCheck *time.Time         `json:"last_check"`
	Error     string             `json:"error"`
}

// Updater keeps the list current. Load and Save keep the last accepted list
// (its exact bytes and signature); Apply receives every accepted list, the
// saved one first. All callbacks are optional.
type Updater struct {
	Client *http.Client
	Load   func() (text, sig []byte, err error)
	Save   func(text, sig []byte) error
	Apply  func(*List)
	// Interval between checks (default 6h, with up to 10% jitter); Retry
	// after a failed one (default 15m).
	Interval, Retry time.Duration
	Now             func() time.Time
	// UserAgent for requests (default "hy2scale").
	UserAgent string
	// Active gates scheduled checks (nil: always); Refresh still works.
	Active func() bool

	mu        sync.Mutex
	list      *List
	health    map[string]*Health
	lastCheck *time.Time
	lastErr   string
	lastOK    *time.Time
	loaded    bool
}

func (u *Updater) now() time.Time {
	if u.Now != nil {
		return u.Now()
	}
	return time.Now()
}

func (u *Updater) client() *http.Client {
	if u.Client != nil {
		return u.Client
	}
	return http.DefaultClient
}

// Restore loads the kept list once (before Run or Refresh).
func (u *Updater) Restore() {
	u.mu.Lock()
	if u.loaded {
		u.mu.Unlock()
		return
	}
	u.loaded = true
	u.mu.Unlock()
	if u.Load == nil {
		return
	}
	text, sig, err := u.Load()
	if err != nil || len(text) == 0 {
		return
	}
	l, err := Load(text, sig)
	if err != nil {
		log.Printf("[publist] kept list rejected: %v", err)
		return
	}
	u.mu.Lock()
	u.list = l
	u.mu.Unlock()
	if u.Apply != nil {
		u.Apply(l)
	}
}

// List is the accepted list (nil: none).
func (u *Updater) List() *List {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.list
}

// RawAddresses are the addresses for repository files, in order: the
// accepted list's, or BuiltinRaw before one has been accepted (or when it
// names none).
func (u *Updater) RawAddresses() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.rawLocked()
}

// ReleaseAddresses are the addresses for release downloads, in order.
func (u *Updater) ReleaseAddresses() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.releaseLocked()
}

func (u *Updater) rawLocked() []string {
	if u.list != nil && len(u.list.Raw) > 0 {
		return slices.Clone(u.list.Raw)
	}
	return slices.Clone(BuiltinRaw)
}

func (u *Updater) releaseLocked() []string {
	if u.list != nil && len(u.list.Release) > 0 {
		return slices.Clone(u.list.Release)
	}
	return slices.Clone(BuiltinRelease)
}

// Status snapshot.
func (u *Updater) Status() Status {
	u.mu.Lock()
	defer u.mu.Unlock()
	s := Status{List: u.list, Raw: u.rawLocked(), Release: u.releaseLocked(), Health: map[string]*Health{}, LastCheck: u.lastCheck, Error: u.lastErr}
	for k, h := range u.health {
		c := *h
		s.Health[k] = &c
	}
	return s
}

// HealthKey is the Status.Health key of an address in one use.
func HealthKey(use, address string) string { return use + " " + address }

// Report records how an address did in a use ("raw" or "release"); nil err
// is a success taking latency.
func (u *Updater) Report(use, address string, latency time.Duration, err error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.health == nil {
		u.health = map[string]*Health{}
	}
	key := HealthKey(use, address)
	h := u.health[key]
	if h == nil {
		h = &Health{}
		u.health[key] = h
	}
	if err != nil {
		h.Error = err.Error()
		return
	}
	t, ms := u.now().UTC(), latency.Milliseconds()
	h.LastOK, h.LatencyMS, h.Error = &t, &ms, ""
}

// FetchRaw GETs a file of Branch through a raw address, at most limit bytes.
func (u *Updater) FetchRaw(ctx context.Context, address, path string, limit int64) ([]byte, error) {
	target, err := RawURL(address, path)
	if err != nil {
		return nil, err
	}
	return u.Get(ctx, target, limit)
}

// Get fetches a URL, at most limit bytes.
func (u *Updater) Get(ctx context.Context, target string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	ua := u.UserAgent
	if ua == "" {
		ua = "hy2scale"
	}
	req.Header.Set("User-Agent", ua)
	resp, err := u.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, ErrNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errors.New("too large")
	}
	return b, nil
}

// Refresh makes one check over the raw addresses in order and stops at
// the first that yields the current or a newer valid list. A list that does
// not verify, has expired or is older than the accepted one is passed over;
// the accepted list stays.
func (u *Updater) Refresh(ctx context.Context) error {
	u.Restore()
	var errs []error
	for _, a := range u.RawAddresses() {
		start := time.Now()
		actx, cancel := context.WithTimeout(ctx, 20*time.Second)
		text, err := u.FetchRaw(actx, a, FileName, MaxList)
		var sig []byte
		if err == nil {
			sig, err = u.FetchRaw(actx, a, FileName+".sig", MaxSig)
		}
		cancel()
		var l *List
		if err == nil {
			l, err = Accept(text, sig, u.List(), u.now())
			if errors.Is(err, ErrStale) && l.Sequence == u.List().Sequence {
				err, l = nil, nil // up to date
			}
		}
		u.Report("raw", a, time.Since(start), err)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", a, err))
			if ctx.Err() != nil {
				break
			}
			continue
		}
		if l != nil {
			if u.Save != nil {
				if serr := u.Save(text, sig); serr != nil {
					log.Printf("[publist] keep list: %v", serr)
				}
			}
			u.mu.Lock()
			u.list = l
			u.mu.Unlock()
			log.Printf("[publist] list %d accepted via %s", l.Sequence, a)
			if u.Apply != nil {
				u.Apply(l)
			}
		}
		u.finish(nil)
		return nil
	}
	err := errors.Join(errs...)
	if err == nil {
		err = errors.New("no GitHub address")
	}
	u.finish(err)
	return err
}

func (u *Updater) finish(err error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	t := u.now().UTC()
	u.lastCheck = &t
	u.lastErr = ""
	if err != nil {
		u.lastErr = err.Error()
	} else {
		u.lastOK = &t
	}
}

// Stale: no check has succeeded within d.
func (u *Updater) Stale(d time.Duration) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.list == nil || u.lastOK == nil || u.now().Sub(*u.lastOK) > d
}

// Run restores the kept list, then checks now and on schedule until ctx ends.
func (u *Updater) Run(ctx context.Context) {
	u.Restore()
	interval, retry := u.Interval, u.Retry
	if interval <= 0 {
		interval = 6 * time.Hour
	}
	if retry <= 0 {
		retry = 15 * time.Minute
	}
	for {
		wait := interval + rand.N(interval/10+1)
		if u.Active != nil && !u.Active() {
			wait = time.Minute
		} else if err := u.Refresh(ctx); err != nil {
			wait = retry
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}
