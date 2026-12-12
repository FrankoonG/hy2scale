package publist

import (
	"bytes"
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
	// Checked: when the address was last tried, success or failure. An
	// error older than another address's success is from an earlier check.
	Checked *time.Time `json:"checked"`
}

// Status is what the updater knows.
type Status struct {
	// List is the list in use; Source says which: "local" (the user's own
	// file), "signed" (accepted from the repository) or "builtin".
	List   *List  `json:"list"`
	Source string `json:"source"`
	// Signed is the newest accepted signed list (nil: none yet).
	Signed *List `json:"signed"`
	// LocalError: the local file exists but cannot be read as a list.
	LocalError string `json:"local_error"`
	// Raw and Release are the GitHub addresses in use, in order.
	Raw     []string `json:"raw"`
	Release []string `json:"release"`
	// Health by use and address (HealthKey).
	Health    map[string]*Health `json:"health"`
	LastCheck *time.Time         `json:"last_check"`
	Error     string             `json:"error"`
}

// Sources of the list in use.
const (
	SourceLocal   = "local"
	SourceSigned  = "signed"
	SourceBuiltin = "builtin"
)

// Updater keeps the lists. Load and Save keep the last accepted signed list
// (its exact bytes and signature); Local reads the user's own list (nil or
// empty: none); Apply receives the list in use whenever it changes, first at
// Restore. All callbacks are optional.
type Updater struct {
	Client *http.Client
	Load   func() (text, sig []byte, err error)
	Save   func(text, sig []byte) error
	Local  func() ([]byte, error)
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
	builtin   *List
	signed    *List
	local     *List
	localText []byte
	localErr  string
	applied   *List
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

// activeLocked: the list in use and its source.
func (u *Updater) activeLocked() (*List, string) {
	switch {
	case u.local != nil:
		return u.local, SourceLocal
	case u.signed != nil:
		return u.signed, SourceSigned
	}
	if u.builtin == nil {
		u.builtin = Default()
	}
	return u.builtin, SourceBuiltin
}

// publish hands the list in use to Apply when it changed.
func (u *Updater) publish() {
	u.mu.Lock()
	l, _ := u.activeLocked()
	if l == u.applied {
		u.mu.Unlock()
		return
	}
	u.applied = l
	u.mu.Unlock()
	if u.Apply != nil {
		u.Apply(l)
	}
}

// readLocal (re)reads the user's own list; an unreadable one is not used.
func (u *Updater) readLocal() {
	if u.Local == nil {
		return
	}
	text, err := u.Local()
	u.mu.Lock()
	defer u.mu.Unlock()
	if err != nil || len(bytes.TrimSpace(text)) == 0 {
		u.local, u.localText, u.localErr = nil, nil, ""
		return
	}
	if bytes.Equal(text, u.localText) {
		return
	}
	u.localText = slices.Clone(text)
	l, perr := ParseSource(text)
	if perr != nil {
		u.local, u.localErr = nil, perr.Error()
		log.Printf("[publist] local list not used: %v", perr)
		return
	}
	u.local, u.localErr = l, ""
	log.Printf("[publist] using the local list")
}

// ReloadLocal re-reads the user's own list and applies the list in use if
// it changed (cheap: a small file).
func (u *Updater) ReloadLocal() {
	u.Restore()
	u.readLocal()
	u.publish()
}

// Restore loads the kept signed list and the local one once (before Run
// or Refresh) and applies the list in use.
func (u *Updater) Restore() {
	u.mu.Lock()
	if u.loaded {
		u.mu.Unlock()
		return
	}
	u.loaded = true
	u.mu.Unlock()
	if u.Load != nil {
		if text, sig, err := u.Load(); err == nil && len(text) > 0 {
			if l, err := Load(text, sig); err != nil {
				log.Printf("[publist] kept list rejected: %v", err)
			} else {
				u.mu.Lock()
				u.signed = l
				u.mu.Unlock()
			}
		}
	}
	u.readLocal()
	u.publish()
}

// List is the list in use (never nil).
func (u *Updater) List() *List {
	u.mu.Lock()
	defer u.mu.Unlock()
	l, _ := u.activeLocked()
	return l
}

// Signed is the newest accepted signed list (nil: none).
func (u *Updater) Signed() *List {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.signed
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
	if l, _ := u.activeLocked(); len(l.Raw) > 0 {
		return slices.Clone(l.Raw)
	}
	return slices.Clone(BuiltinRaw)
}

func (u *Updater) releaseLocked() []string {
	if l, _ := u.activeLocked(); len(l.Release) > 0 {
		return slices.Clone(l.Release)
	}
	return slices.Clone(BuiltinRelease)
}

// Status snapshot.
func (u *Updater) Status() Status {
	u.mu.Lock()
	defer u.mu.Unlock()
	l, src := u.activeLocked()
	s := Status{List: l, Source: src, Signed: u.signed, LocalError: u.localErr, Raw: u.rawLocked(), Release: u.releaseLocked(),
		Health: map[string]*Health{}, LastCheck: u.lastCheck, Error: u.lastErr}
	for k, h := range u.health {
		c := *h
		s.Health[k] = &c
	}
	return s
}

// Ranked orders addresses for a use by what this instance has measured, no
// region assumed: those whose last try worked (within a day) by latency,
// then the untried in list order, then those whose last try failed, the
// longest-failed first (it may have recovered).
func (u *Updater) Ranked(use string, addrs []string) []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	now := u.now()
	type ranked struct {
		addr  string
		group int
		key   int64
		pos   int
	}
	rs := make([]ranked, len(addrs))
	for i, a := range addrs {
		r := ranked{addr: a, group: 1, pos: i}
		if h := u.health[HealthKey(use, a)]; h != nil && h.Checked != nil {
			switch {
			case h.Error != "":
				r.group, r.key = 2, h.Checked.UnixNano()
			case h.LastOK != nil && now.Sub(*h.LastOK) < 24*time.Hour && h.LatencyMS != nil:
				r.group, r.key = 0, *h.LatencyMS
			}
		}
		rs[i] = r
	}
	slices.SortStableFunc(rs, func(a, b ranked) int {
		if a.group != b.group {
			return a.group - b.group
		}
		if a.key != b.key {
			if a.key < b.key {
				return -1
			}
			return 1
		}
		return a.pos - b.pos
	})
	out := make([]string, len(rs))
	for i, r := range rs {
		out[i] = r.addr
	}
	return out
}

// Probe reads the first n bytes of target (a Range request) and records
// the time it took as the address's health for use; it measures how well
// an address delivers, for ranking release downloads.
func (u *Updater) Probe(ctx context.Context, use, address, target string, n int64) (time.Duration, error) {
	start := time.Now()
	err := func() error {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			return err
		}
		req.Header.Set("Range", fmt.Sprintf("bytes=0-%d", n-1))
		ua := u.UserAgent
		if ua == "" {
			ua = "hy2scale"
		}
		req.Header.Set("User-Agent", ua)
		resp, err := u.client().Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
			return fmt.Errorf("status %d", resp.StatusCode)
		}
		got, err := io.Copy(io.Discard, io.LimitReader(resp.Body, n))
		if err == nil && got < n && resp.ContentLength != got {
			err = io.ErrUnexpectedEOF
		}
		return err
	}()
	took := time.Since(start)
	u.Report(use, address, took, err)
	return took, err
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
	t := u.now().UTC()
	h.Checked = &t
	if err != nil {
		h.Error = err.Error()
		return
	}
	ms := latency.Milliseconds()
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
	u.readLocal()
	u.publish()
	var errs []error
	for _, a := range u.Ranked("raw", u.RawAddresses()) {
		r := u.tryRaw(ctx, a)
		if r.err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", a, r.err))
			if ctx.Err() != nil {
				break
			}
			continue
		}
		u.adopt(r)
		u.finish(nil)
		return nil
	}
	return u.failed(errs)
}

// CheckAll tries every raw address at once, records each one's health and
// takes the newest valid list among them (the manual "check now"; Refresh,
// on schedule, stops at the first address that works).
func (u *Updater) CheckAll(ctx context.Context) error {
	u.Restore()
	u.readLocal()
	u.publish()
	addrs := u.RawAddresses()
	results := make([]rawResult, len(addrs))
	var wg sync.WaitGroup
	for i, a := range addrs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = u.tryRaw(ctx, a)
		}()
	}
	wg.Wait()
	var best *rawResult
	var errs []error
	ok := false
	for i := range results {
		r := &results[i]
		if r.err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", r.address, r.err))
			continue
		}
		ok = true
		if r.list != nil && (best == nil || r.list.Sequence > best.list.Sequence) {
			best = r
		}
	}
	if !ok {
		return u.failed(errs)
	}
	if best != nil {
		u.adopt(*best)
	}
	u.finish(nil)
	return nil
}

// rawResult: one address tried. list is nil when the address answered with
// the list already accepted.
type rawResult struct {
	address   string
	text, sig []byte
	list      *List
	err       error
}

// tryRaw fetches the list and its signature through one raw address and
// records the address's health. A list that does not verify, has expired
// or is older than the accepted one is an error.
func (u *Updater) tryRaw(ctx context.Context, a string) rawResult {
	r := rawResult{address: a}
	start := time.Now()
	actx, cancel := context.WithTimeout(ctx, 20*time.Second)
	r.text, r.err = u.FetchRaw(actx, a, FileName, MaxList)
	if r.err == nil {
		r.sig, r.err = u.FetchRaw(actx, a, FileName+".sig", MaxSig)
	}
	cancel()
	if r.err == nil {
		cur := u.Signed()
		r.list, r.err = Accept(r.text, r.sig, cur, u.now())
		if errors.Is(r.err, ErrStale) && cur != nil && r.list.Sequence == cur.Sequence {
			r.err, r.list = nil, nil // up to date
		}
		if r.err != nil {
			r.list = nil
		}
	}
	u.Report("raw", a, time.Since(start), r.err)
	return r
}

// adopt keeps and applies a newly accepted signed list (a nil list: none).
func (u *Updater) adopt(r rawResult) {
	if r.list == nil {
		return
	}
	u.mu.Lock()
	if u.signed != nil && r.list.Sequence <= u.signed.Sequence {
		u.mu.Unlock()
		return
	}
	u.signed = r.list
	u.mu.Unlock()
	if u.Save != nil {
		if err := u.Save(r.text, r.sig); err != nil {
			log.Printf("[publist] keep list: %v", err)
		}
	}
	log.Printf("[publist] list %d accepted via %s", r.list.Sequence, r.address)
	u.publish()
}

func (u *Updater) failed(errs []error) error {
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
	return u.signed == nil || u.lastOK == nil || u.now().Sub(*u.lastOK) > d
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
			u.readLocal()
			u.publish()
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
