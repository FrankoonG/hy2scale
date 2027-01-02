package geostore

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/FrankoonG/hy2scale/core/publist"
	"github.com/FrankoonG/hy2scale/core/sockmark"
)

// Automatic updates: the files of the automatic entries that are on
// (entries.go) come from the publishers named by the public-services list
// ([geoip]): DB-IP Lite (city, asn; monthly) and, standing by for them,
// IPLocate (country, asn; daily). Nothing is built in: without a list there
// is nothing to fetch. Checked shortly after the start, then every 24 h;
// conditional requests skip unchanged files.

// Modes: auto = some automatic entry is on.
const (
	ModeManual = "manual"
	ModeAuto   = "auto"
)

// Sources: the download URLs. {month} in the DB-IP ones is the UTC month
// (YYYY-MM); when that file is not there yet, the previous month's is used.
type Sources struct {
	DBIPCity        string `json:"dbip_city"`
	DBIPASN         string `json:"dbip_asn"`
	IPLocateCountry string `json:"iplocate_country"`
	IPLocateASN     string `json:"iplocate_asn"`
}

// SourcesFromList reads the public-services list's [geoip] section; the
// client builds in no address.
func SourcesFromList(l *publist.List) Sources {
	if l == nil {
		return Sources{}
	}
	m := l.GeoIP
	return Sources{DBIPCity: m["dbip_city"], DBIPASN: m["dbip_asn"], IPLocateCountry: m["iplocate_country"], IPLocateASN: m["iplocate_asn"]}
}

// Empty: no source at all.
func (s Sources) Empty() bool { return s == Sources{} }

// ReasonNoList: the automatic updates wait for a public-services list
// (AutoStatus.Reason, Entry.Reason). They do not follow the "never use
// public services" switch: a database download is a periodic one-off and
// lookups stay local.
const ReasonNoList = "no_list"

// AutoStatus is the "auto" block of GET /v1/geoip/status. Times are RFC
// 3339 UTC, "" = never / not scheduled.
type AutoStatus struct {
	State      string `json:"state"`  // idle | checking | error
	Source     string `json:"source"` // dbip | iplocate | "" (active source)
	LastCheck  string `json:"last_check"`
	LastUpdate string `json:"last_update"`
	NextCheck  string `json:"next_check"`
	Error      string `json:"error"`
	Reason     string `json:"reason"` // no_list | ""
}

// Timing of the checks.
const (
	FileTimeout   = 10 * time.Minute // one download
	CheckInterval = 24 * time.Hour
	RetryInterval = time.Hour // after a check where no source worked
)

type autoState struct {
	mu      sync.Mutex
	enabled map[string]bool // automatic entries that are on
	running bool            // a check runs
	started bool            // checks may start by themselves (Start)
	closed  bool            // no check any more (Stop)
	cancel  context.CancelFunc
	timer   *time.Timer
	gen     uint64 // bumped when the timer is dropped
	next    time.Time

	// the next check: everything, or these entries and what is missing
	all   bool
	only  map[string]bool
	again bool // asked for while one runs

	// the running check: what it has still to do, and the entry it is at
	todo        map[string]bool
	cur         string
	curCancel   context.CancelFunc
	loading     bool // its file is coming
	done, total atomic.Int64

	sources Sources
	client  *http.Client
	now     func() time.Time
}

func (a *autoState) init() {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = http.ProxyFromEnvironment
	t.DialContext = sockmark.Dialer(net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	a.client = &http.Client{Transport: t}
	a.now = time.Now
}

// enable sets what is on, without a check.
func (a *autoState) enable(ids []string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.enabled = map[string]bool{}
	for _, id := range ids {
		if ValidAuto(id) {
			a.enabled[id] = true
		}
	}
}

// on says whether the automatic entry id is on.
func (a *autoState) on(id string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.enabled[id]
}

// queue adds id to the next check; a.mu is held.
func (a *autoState) queue(id string) {
	if a.only == nil {
		a.only = map[string]bool{}
	}
	a.only[id] = true
}

// unschedule drops the timer; a.mu is held.
func (a *autoState) unschedule() {
	a.gen++
	if a.timer != nil {
		a.timer.Stop()
		a.timer = nil
	}
	a.next = time.Time{}
}

// SetClient replaces the download client.
func (s *Store) SetClient(c *http.Client) {
	s.auto.mu.Lock()
	s.auto.client = c
	s.auto.mu.Unlock()
}

// Start begins the automatic updates: while an entry is on, the first check
// runs 30 to 60 s after, then every 24 h.
func (s *Store) Start() {
	a := &s.auto
	a.mu.Lock()
	defer a.mu.Unlock()
	a.started = true
	if len(a.enabled) > 0 && !a.running && a.timer == nil {
		s.scheduleLocked(BootDelay())
	}
}

// Stop ends the automatic updates with the program: a running check is
// cancelled, none starts any more; the databases stay in use.
func (s *Store) Stop() {
	a := &s.auto
	a.mu.Lock()
	defer a.mu.Unlock()
	a.closed = true
	a.unschedule()
	if a.cancel != nil {
		a.cancel()
	}
}

// SetSources replaces the download URLs; the first sources arriving after
// Start begin a check.
func (s *Store) SetSources(src Sources) {
	s.auto.mu.Lock()
	first := s.auto.started && s.auto.sources.Empty() && !src.Empty()
	s.auto.sources = src
	s.auto.mu.Unlock()
	if first {
		s.TriggerCheck()
	}
}

// SetClock replaces the clock (tests: the month of the DB-IP files).
func (s *Store) SetClock(now func() time.Time) {
	s.auto.mu.Lock()
	s.auto.now = now
	s.auto.mu.Unlock()
}

// Mode is auto while some automatic entry is on, else manual.
func (s *Store) Mode() string {
	s.auto.mu.Lock()
	defer s.auto.mu.Unlock()
	if len(s.auto.enabled) > 0 {
		return ModeAuto
	}
	return ModeManual
}

// BootDelay: when the first check runs after the start (30–60 s).
func BootDelay() time.Duration {
	return 30*time.Second + rand.N(30*time.Second)
}

// TriggerCheck starts a check now, of the entries ids only when given;
// false when nothing is on, or one of everything is asked for while one runs.
func (s *Store) TriggerCheck(ids ...string) bool {
	a := &s.auto
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed || len(a.enabled) == 0 || a.running && len(ids) == 0 {
		return false
	}
	a.all = len(ids) == 0
	for _, id := range ids {
		if !a.enabled[id] {
			return false
		}
		if id != a.cur {
			a.queue(id)
		}
	}
	if a.running {
		a.again = true
		return true
	}
	s.startLocked()
	return true
}

// CheckNow runs one check and waits for it (tests).
func (s *Store) CheckNow(ctx context.Context) AutoStatus {
	a := &s.auto
	a.mu.Lock()
	for a.running {
		a.mu.Unlock()
		time.Sleep(50 * time.Millisecond)
		a.mu.Lock()
	}
	a.running = true
	a.all = true
	a.mu.Unlock()
	s.check(ctx)
	a.mu.Lock()
	a.running = false
	a.mu.Unlock()
	_, st := s.autoStatus()
	return st
}

func (s *Store) scheduleLocked(d time.Duration) {
	a := &s.auto
	a.unschedule()
	if a.closed {
		return
	}
	gen := a.gen
	a.next = a.now().Add(d)
	a.timer = time.AfterFunc(d, func() {
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.gen != gen || len(a.enabled) == 0 || a.running {
			return
		}
		a.all = true
		s.startLocked()
	})
}

// startLocked runs the next check in the background, and again while more
// was asked for meanwhile; s.auto.mu is held.
func (s *Store) startLocked() {
	a := &s.auto
	a.unschedule()
	if a.closed {
		return
	}
	a.running = true
	ctx, cancel := context.WithCancel(context.Background())
	a.cancel = cancel
	go func() {
		defer cancel()
		for {
			s.check(ctx)
			a.mu.Lock()
			if a.again && ctx.Err() == nil {
				a.mu.Unlock()
				continue
			}
			a.running, a.cancel = false, nil
			switch {
			case len(a.enabled) == 0:
			case a.again: // all turned off, then some on again, while it ended
				s.startLocked()
			default:
				s.scheduleLocked(nextInterval(s.autoMeta().Failed))
			}
			a.mu.Unlock()
			return
		}
	}()
}

// nextInterval: 24 h ± 30 min, or 1 h ± 10 min after a failed check.
func nextInterval(failed bool) time.Duration {
	if failed {
		return RetryInterval - 10*time.Minute + rand.N(20*time.Minute)
	}
	return CheckInterval - 30*time.Minute + rand.N(time.Hour)
}

func (s *Store) autoStatus() (string, AutoStatus) {
	a := &s.auto
	a.mu.Lock()
	on, running, next, noList := len(a.enabled) > 0, a.running, a.next, a.sources.Empty()
	a.mu.Unlock()
	m := s.autoMeta()
	st := AutoStatus{State: "idle", Source: m.Source, LastCheck: m.LastCheck, LastUpdate: m.LastUpdate, Error: m.Error}
	switch {
	case running:
		st.State = "checking"
	case on && m.Failed:
		st.State = "error"
	}
	if noList && !running {
		st.Reason = ReasonNoList
	}
	if !on {
		return ModeManual, st
	}
	if !running && !next.IsZero() {
		st.NextCheck = next.UTC().Format(time.RFC3339)
	}
	return ModeAuto, st
}

// check goes through the automatic entries in order: each that is on and
// needed (nothing above it answers) is fetched. It takes what was asked of
// the next check: everything, or some entries and what is missing.
func (s *Store) check(ctx context.Context) {
	a := &s.auto
	a.mu.Lock()
	all, only := a.all, a.only
	a.all, a.only, a.again = false, nil, false
	a.todo = map[string]bool{}
	for id := range a.enabled {
		a.todo[id] = all || only[id] || !s.has(id)
	}
	src, now := a.sources, a.now().UTC()
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		a.todo = nil
		a.mu.Unlock()
	}()
	if src.Empty() {
		s.updateAutoMeta(func(m *autoMeta) {
			m.LastCheck = now.Format(time.RFC3339)
			m.Error, m.Failed = "no public-services list yet", true
		})
		return
	}
	log.Printf("[geostore] checking for database updates")
	updated, looked := false, false
	for _, e := range autoEntries {
		skip := !a.on(e.id) || s.coveredBy(e.id) != "" || !all && !only[e.id] && s.has(e.id)
		if !skip {
			looked = true
			ch, err := s.fetchEntry(ctx, e, src, now)
			if ctx.Err() != nil {
				log.Printf("[geostore] check cancelled")
				return
			}
			if err == nil || a.on(e.id) { // (else: turned off while it ran)
				m := s.entryMeta(e.id)
				m.LastCheck, m.Error = s.auto.now().UTC().Format(time.RFC3339), ""
				if ch {
					m.LastUpdate, updated = m.LastCheck, true
				}
				if err != nil {
					m.Error = err.Error()
					log.Printf("[geostore] %s: %v", e.id, err)
				}
				s.setEntryMeta(e.id, m)
			}
		}
		a.mu.Lock()
		delete(a.todo, e.id)
		a.mu.Unlock()
	}
	if !looked {
		return
	}
	// what fails now, also of those not looked at; it matters less while
	// another automatic entry stands in
	var errs []string
	bad := false
	for _, e := range autoEntries {
		m := s.entryMeta(e.id)
		if m.Error == "" || !a.on(e.id) || s.coveredBy(e.id) != "" {
			continue
		}
		errs = append(errs, e.id+": "+m.Error)
		in := s.activeID(e.kind)
		if in == "" && e.kind == KindCity {
			in = s.activeID(KindCountry)
		}
		bad = bad || in == e.id || !ValidAuto(in)
	}
	source := "" // the backup's, while one of its files answers
	for _, e := range autoEntries {
		if s.activeID(e.kind) == e.id && s.coveredBy(e.id) == "" && source != SourceIPLocate {
			source = e.source
		}
	}
	s.updateAutoMeta(func(m *autoMeta) {
		m.LastCheck = s.auto.now().UTC().Format(time.RFC3339)
		if updated {
			m.LastUpdate = m.LastCheck
		}
		if source != "" {
			m.Source = source
		}
		m.Error, m.Failed = strings.Join(errs, "; "), bad
	})
	log.Printf("[geostore] check done: updated %v, errors %q", updated, strings.Join(errs, "; "))
}

// fetchEntry fetches e as the entry the check is at.
func (s *Store) fetchEntry(ctx context.Context, e autoEntry, src Sources, now time.Time) (bool, error) {
	a := &s.auto
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	a.mu.Lock()
	a.cur, a.curCancel, a.loading = e.id, cancel, false
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		a.cur, a.curCancel, a.loading = "", nil, false
		a.mu.Unlock()
	}()
	switch url := src.url(e.id); {
	case url == "":
		return false, errors.New("not in the public-services list")
	default:
		return s.fetchMonthly(ctx, url, e.id, e.source, now)
	}
}

var errNotFound = errors.New("HTTP 404")

// fetchMonthly: url with {month} = this month, else the previous one.
func (s *Store) fetchMonthly(ctx context.Context, url, id, source string, now time.Time) (bool, error) {
	if !strings.Contains(url, "{month}") {
		return s.fetch(ctx, url, id, source)
	}
	cur := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	ch, err := s.fetch(ctx, strings.ReplaceAll(url, "{month}", cur.Format("2006-01")), id, source)
	if errors.Is(err, errNotFound) {
		prev := cur.AddDate(0, -1, 0).Format("2006-01")
		return s.fetch(ctx, strings.ReplaceAll(url, "{month}", prev), id, source)
	}
	return ch, err
}

// fetch downloads url as the file of entry id unless it is unchanged since
// the last download (conditional request); true = replaced.
func (s *Store) fetch(ctx context.Context, url, id, source string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, FileTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("User-Agent", s.UserAgent)
	if fm := s.fileMeta(id); fm != nil && fm.Source == source && fm.URL == url && s.has(id) {
		if fm.ETag != "" {
			req.Header.Set("If-None-Match", fm.ETag)
		}
		if fm.LastModified != "" {
			req.Header.Set("If-Modified-Since", fm.LastModified)
		}
	}
	s.auto.mu.Lock()
	client := s.auto.client
	s.auto.mu.Unlock()
	resp, err := client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotModified:
		return false, nil
	case resp.StatusCode == http.StatusNotFound:
		return false, errNotFound
	case resp.StatusCode < 200 || resp.StatusCode > 299:
		return false, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	fm := fileMeta{Source: source, URL: url, ETag: resp.Header.Get("ETag"),
		LastModified: resp.Header.Get("Last-Modified"), Fetched: s.auto.now().UTC().Format(time.RFC3339)}
	a := &s.auto
	a.done.Store(0)
	a.total.Store(resp.ContentLength)
	a.mu.Lock()
	a.loading = true
	a.mu.Unlock()
	if _, err := s.installStream(&capped{r: &counted{resp.Body, &a.done}, n: MaxUpload}, id, fm); err != nil {
		return false, err
	}
	return true, nil
}

// counted adds what is read to n.
type counted struct {
	r io.Reader
	n *atomic.Int64
}

func (c *counted) Read(p []byte) (int, error) {
	k, err := c.r.Read(p)
	c.n.Add(int64(k))
	return k, err
}

// capped reads at most n bytes, then fails with ErrTooLarge.
type capped struct {
	r io.Reader
	n int64
}

func (c *capped) Read(p []byte) (int, error) {
	if c.n <= 0 {
		var one [1]byte
		if k, _ := c.r.Read(one[:]); k > 0 {
			return 0, ErrTooLarge
		}
		return c.r.Read(p)
	}
	if int64(len(p)) > c.n {
		p = p[:c.n]
	}
	k, err := c.r.Read(p)
	c.n -= int64(k)
	return k, err
}
