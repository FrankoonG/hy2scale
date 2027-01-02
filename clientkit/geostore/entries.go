package geostore

import (
	"fmt"
	"log"
	"os"
	"slices"
	"time"

	core "github.com/FrankoonG/hy2scale/core/geoip"
)

// The databases a client can have, as one list: the automatic entries (each
// a publisher's file, kept up to date while it is on) and below them one
// uploaded file per kind. Of each kind the topmost entry that is on and has
// its file answers; the others stand by. An entry that stands by is not
// downloaded until it is needed.

type autoEntry struct{ id, source, kind string }

// autoEntries: every automatic entry, the preferred one of a kind first.
var autoEntries = []autoEntry{
	{"dbip-city", SourceDBIP, KindCity},
	{"iplocate-country", SourceIPLocate, KindCountry},
	{"dbip-asn", SourceDBIP, KindASN},
	{"iplocate-asn", SourceIPLocate, KindASN},
}

// AutoIDs lists the automatic entries.
func AutoIDs() []string {
	var out []string
	for _, e := range autoEntries {
		out = append(out, e.id)
	}
	return out
}

// ValidAuto: id is an automatic entry.
func ValidAuto(id string) bool { return slices.Contains(AutoIDs(), id) }

// rank: an entry's place in the list (an upload's id is its kind).
func rank(id string) int {
	return slices.Index(append(AutoIDs(), Kinds...), id)
}

func kindOf(id string) string {
	for _, e := range autoEntries {
		if e.id == id {
			return e.kind
		}
	}
	return id
}

func (s Sources) url(id string) string {
	switch id {
	case "dbip-city":
		return s.DBIPCity
	case "dbip-asn":
		return s.DBIPASN
	case "iplocate-country":
		return s.IPLocateCountry
	case "iplocate-asn":
		return s.IPLocateASN
	}
	return ""
}

// States of an entry.
const (
	EntryOff         = "off"
	EntryWaiting     = "waiting"     // its turn in the running check comes
	EntryChecking    = "checking"    // asking the publisher
	EntryDownloading = "downloading" // Done of Total bytes
	EntryMissing     = "missing"     // on, no file yet
	EntryStandby     = "standby"     // CoveredBy answers
	EntryActive      = "active"
)

// Entry is one row of the list (GET /v1/geoip/status).
type Entry struct {
	ID        string `json:"id"` // an automatic entry's, or the kind of an upload
	Kind      string `json:"kind"`
	Source    string `json:"source"`
	Auto      bool   `json:"auto"`
	Enabled   bool   `json:"enabled"`
	State     string `json:"state"`
	CoveredBy string `json:"covered_by,omitempty"`
	// of the file ("" and 0: none)
	Type  string `json:"type,omitempty"`
	Build string `json:"build,omitempty"`
	Size  int64  `json:"size"`
	// of its updates
	LastCheck  string `json:"last_check,omitempty"`
	LastUpdate string `json:"last_update,omitempty"`
	Error      string `json:"error,omitempty"`
	Reason     string `json:"reason,omitempty"` // no_list: nothing tells yet where the file is
	Done       int64  `json:"done,omitempty"`
	Total      int64  `json:"total,omitempty"` // 0 = not told
}

// has says whether id has its file.
func (s *Store) has(id string) bool {
	s.srcMu.Lock()
	defer s.srcMu.Unlock()
	_, ok := s.files[id]
	return ok
}

func (s *Store) setFile(id string, in *core.Info) {
	s.srcMu.Lock()
	defer s.srcMu.Unlock()
	if in == nil {
		delete(s.files, id)
	} else {
		s.files[id] = *in
	}
}

func (s *Store) activeID(kind string) string {
	s.srcMu.Lock()
	defer s.srcMu.Unlock()
	return s.active[kind]
}

// coveredBy: the entry that answers instead of id ("" = id is needed). A
// city database answers what a country database would.
func (s *Store) coveredBy(id string) string {
	kind := kindOf(id)
	if kind == KindCountry {
		if c := s.activeID(KindCity); c != "" {
			return c
		}
	}
	if a := s.activeID(kind); a != "" && a != id && rank(a) < rank(id) {
		return a
	}
	return ""
}

// choose: the entry of kind that should answer.
func (s *Store) choose(kind string) string {
	for _, e := range autoEntries {
		if e.kind == kind && s.auto.on(e.id) && s.has(e.id) {
			return e.id
		}
	}
	if s.has(kind) {
		return kind
	}
	return ""
}

// IsOn says whether id is an automatic entry that is on.
func (s *Store) IsOn(id string) bool { return s.auto.on(id) }

// activate puts the chosen entry of kind in use; reload: its file changed.
// s.install is held.
func (s *Store) activate(kind string, reload bool) {
	for {
		want, cur := s.choose(kind), s.activeID(kind)
		if want == cur && !reload {
			return
		}
		if kind == KindCity && cur != "" {
			defer s.dropPlaces()()
		}
		if want == "" {
			s.swap(kind, "", nil)
			return
		}
		d, err := core.Open(s.Path(want))
		if err == nil {
			s.swap(kind, want, d)
			log.Printf("[geostore] %s: using %s (%s, built %s)", kind, want, d.Info().Type, d.Info().Build)
			return
		}
		log.Printf("[geostore] %s: %v", s.Path(want), err)
		s.setFile(want, nil)
		reload = true
	}
}

// adopt gives a file kept under its kind's name to the automatic entry it
// was downloaded for (all databases had such names once). s.install is held.
func (s *Store) adopt() {
	for _, k := range Kinds {
		fm := s.fileMeta(k)
		if fm == nil || !s.has(k) {
			continue
		}
		for _, e := range autoEntries {
			if e.kind != k || e.source != fm.Source || !s.auto.on(e.id) || s.has(e.id) {
				continue
			}
			if s.activeID(k) == k {
				if k == KindCity {
					defer s.dropPlaces()()
				}
				s.swap(k, "", nil) // (a mapped file cannot be renamed on Windows)
			}
			if err := os.Rename(s.Path(k), s.Path(e.id)); err != nil {
				log.Printf("[geostore] %s: %v", e.id, err)
				continue
			}
			s.srcMu.Lock()
			s.files[e.id] = s.files[k]
			delete(s.files, k)
			s.srcMu.Unlock()
			s.setFileMeta(e.id, fm)
			s.setFileMeta(k, nil)
		}
	}
}

// SetMode turns every automatic entry on ("auto") or off ("manual")
// and keeps that.
func (s *Store) SetMode(mode string) error {
	switch mode {
	case ModeAuto:
		s.changeAuto(func([]string) []string { return AutoIDs() })
	case ModeManual:
		s.changeAuto(func([]string) []string { return nil })
	default:
		return fmt.Errorf("unknown mode %q", mode)
	}
	return nil
}

// SetEntry turns one automatic entry on or off and keeps that.
func (s *Store) SetEntry(id string, on bool) error {
	if !ValidAuto(id) {
		return fmt.Errorf("unknown automatic database %q", id)
	}
	s.changeAuto(func(now []string) []string {
		var ids []string
		for _, a := range AutoIDs() {
			if a == id && on || a != id && slices.Contains(now, a) {
				ids = append(ids, a)
			}
		}
		return ids
	})
	return nil
}

// changeAuto: one change of what is on at a time, kept and applied.
func (s *Store) changeAuto(next func(now []string) []string) {
	s.changeMu.Lock()
	defer s.changeMu.Unlock()
	ids := next(s.storedAuto())
	s.storeAuto(ids)
	s.SetAuto(ids, 0)
}

// SetAuto turns exactly the automatic entries ids on. What is missing is
// fetched after delay (0 = now, already "checking" when this returns); a
// download of an entry turned off ends. Files stay, and are not used while
// their entry is off.
func (s *Store) SetAuto(ids []string, delay time.Duration) {
	a := &s.auto
	a.mu.Lock()
	on, changed := map[string]bool{}, false
	for _, id := range ids {
		if ValidAuto(id) {
			on[id] = true
			if !a.enabled[id] {
				changed = true
				a.queue(id)
			}
		}
	}
	for id := range a.enabled {
		if !on[id] {
			changed = true
			delete(a.only, id)
		}
	}
	a.enabled = on
	if a.cur != "" && !on[a.cur] && a.curCancel != nil {
		a.curCancel()
	}
	if len(on) == 0 {
		a.unschedule()
		a.only, a.all, a.again = nil, false, false
		if a.cancel != nil {
			a.cancel()
		}
	}
	a.mu.Unlock()

	s.install.Lock()
	s.adopt()
	for _, k := range Kinds {
		s.activate(k, false)
	}
	s.install.Unlock()

	a.mu.Lock()
	defer a.mu.Unlock()
	if !changed || len(a.enabled) == 0 {
		return
	}
	switch {
	case a.running:
		a.again = true
	case delay > 0:
		a.all = true
		s.scheduleLocked(delay)
	default:
		s.startLocked()
	}
}

// entries is the list, as it is now.
func (s *Store) entries() []Entry {
	a := &s.auto
	a.mu.Lock()
	src, cur, loading, running := a.sources, a.cur, a.loading, a.running
	starting, queued := running && a.todo == nil, map[string]bool{}
	for _, id := range AutoIDs() {
		queued[id] = running && (a.todo[id] || a.only[id])
	}
	a.mu.Unlock()
	s.srcMu.Lock()
	files := map[string]core.Info{}
	for id, in := range s.files {
		files[id] = in
	}
	s.srcMu.Unlock()

	out := []Entry{}
	row := func(id, source string, auto, on bool) {
		in, has := files[id]
		e := Entry{ID: id, Kind: kindOf(id), Source: source, Auto: auto, Enabled: on,
			Type: in.Type, Build: in.Build, Size: in.Size}
		if auto {
			m := s.entryMeta(id)
			e.LastCheck, e.LastUpdate, e.Error = m.LastCheck, m.LastUpdate, m.Error
		}
		switch {
		case !on:
			e.State, e.Error = EntryOff, ""
		case auto && cur == id && loading:
			e.State, e.Done, e.Total = EntryDownloading, a.done.Load(), max(a.total.Load(), 0)
		case auto && cur == id:
			e.State = EntryChecking
		default:
			if e.CoveredBy = s.coveredBy(id); e.CoveredBy != "" {
				e.State, e.Error = EntryStandby, ""
			} else if queued[id] || auto && starting && !has {
				e.State = EntryWaiting
			} else if has {
				e.State = EntryActive
			} else {
				e.State = EntryMissing
				if src.Empty() {
					e.Reason, e.Error = ReasonNoList, ""
				}
			}
		}
		out = append(out, e)
	}
	for _, e := range autoEntries {
		_, has := files[e.id]
		if on := a.on(e.id); on || has || src.Empty() || src.url(e.id) != "" {
			row(e.id, e.source, true, on)
		}
	}
	for _, k := range Kinds {
		if _, has := files[k]; has {
			row(k, s.fileMeta(k).source(), false, true)
		}
	}
	return out
}
