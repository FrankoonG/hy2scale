package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/FrankoonG/hy2scale/core/publist"
	"github.com/FrankoonG/hy2scale/internal/buildsig"
	"github.com/FrankoonG/hy2scale/internal/selfupdate"
)

// Online-update subsystem. Goal: any logged-in session can press a single
// button to fetch the latest GitHub Release tarball for the running
// platform; the download runs once on the server and every other session
// observes the same progress; on completion the same button morphs into
// "Apply Update" which calls applyDownloadedUpgrade. Server-singleton
// state means switching browsers / tabs / devices doesn't restart the
// download.
//
// State machine:
//   idle → checking → idle           (check-update, no download triggered)
//   idle → downloading → ready       (happy path)
//   downloading|ready → applying     (apply triggers binary swap + os.Exit)
//   any → error (sticky until next check or download attempt)

const (
	upgradeStateIdle        = "idle"
	upgradeStateChecking    = "checking"
	upgradeStateDownloading = "downloading"
	upgradeStateReady       = "ready"
	upgradeStateApplying    = "applying"
	upgradeStateError       = "error"
)

// githubLatestURL is the GitHub REST endpoint for a repo's latest release.
// Hard-coded to FrankoonG/hy2scale to match the repository field surfaced
// by /api/build-info — switching the in-app updater to a fork would
// require a code change, which is the intended behaviour (operators
// shouldn't be able to redirect updates via runtime config).
const githubLatestURL = "https://api.github.com/repos/FrankoonG/hy2scale/releases/latest"

// upgradeJob holds the singleton state observed by all sessions.
type upgradeJob struct {
	mu sync.Mutex

	State       string  `json:"state"`
	Current     string  `json:"current"`
	Latest      string  `json:"latest"`
	Asset       string  `json:"asset"`
	DownloadURL string  `json:"download_url"`
	Progress    float64 `json:"progress"` // 0–100
	BytesDone   int64   `json:"bytes_done"`
	BytesTotal  int64   `json:"bytes_total"`
	Error       string  `json:"error,omitempty"`

	filePath string    // local path to downloaded tarball (state=ready)
	urls     []release // where the checked release can be downloaded, in order
	cancel   context.CancelFunc

	// SSE subscribers — fan out a snapshot on every state mutation. Slow
	// consumers drop frames; each frame carries a full snapshot so a
	// missed event self-heals on the next.
	subs   map[uint64]chan upgradeJobSnapshot
	subSeq uint64
	subsMu sync.Mutex
}

type upgradeJobSnapshot struct {
	State       string  `json:"state"`
	Current     string  `json:"current"`
	Latest      string  `json:"latest"`
	Asset       string  `json:"asset"`
	DownloadURL string  `json:"download_url"`
	Progress    float64 `json:"progress"`
	BytesDone   int64   `json:"bytes_done"`
	BytesTotal  int64   `json:"bytes_total"`
	Error       string  `json:"error,omitempty"`
}

func newUpgradeJob() *upgradeJob {
	return &upgradeJob{
		State:   upgradeStateIdle,
		Current: Version,
		subs:    make(map[uint64]chan upgradeJobSnapshot),
	}
}

// snapshot copies the public fields under the lock. Caller must hold j.mu.
func (j *upgradeJob) snapshotLocked() upgradeJobSnapshot {
	return upgradeJobSnapshot{
		State:       j.State,
		Current:     j.Current,
		Latest:      j.Latest,
		Asset:       j.Asset,
		DownloadURL: j.DownloadURL,
		Progress:    j.Progress,
		BytesDone:   j.BytesDone,
		BytesTotal:  j.BytesTotal,
		Error:       j.Error,
	}
}

// broadcast fans out a snapshot to every SSE subscriber. Holds subsMu only;
// callers should not hold j.mu when invoking it.
func (j *upgradeJob) broadcast(snap upgradeJobSnapshot) {
	j.subsMu.Lock()
	chs := make([]chan upgradeJobSnapshot, 0, len(j.subs))
	for _, ch := range j.subs {
		chs = append(chs, ch)
	}
	j.subsMu.Unlock()
	for _, ch := range chs {
		select {
		case ch <- snap:
		default:
		}
	}
}

// expectedAsset returns the GitHub release asset filename for the running
// platform — must match the tar-naming convention in
// .github/workflows/release.yml ("hy2scale-{platform}.tar.gz", e.g.
// linux-amd64, linux-armv7, linux-mipsle-softfloat).
func expectedAsset() string {
	return fmt.Sprintf("hy2scale-%s.tar.gz", buildsig.Platform())
}

// semverGreater compares two versions by SemVer precedence (see
// selfupdate.Newer) and returns true iff a > b. Used to gate the
// "update available" flag — without this we'd happily offer a downgrade
// when a v1.3.1 release sits at /releases/latest while we're already on
// v1.3.2 (the existing `latest != Version` check returns true for any
// difference, including older). Anything malformed → false (treat as
// "not greater"); the user can still see the version mismatch in the UI.
func semverGreater(a, b string) bool { return selfupdate.Newer(a, b) }

// --- Handlers ---

// checkUpdate queries the GitHub releases API for the latest stable release
// (excluding prereleases via /releases/latest, which already filters them
// out). Returns the parsed result and updates the singleton state so a
// subsequent download can use the same URL/version.
func (s *Server) checkUpdate(w http.ResponseWriter, r *http.Request) {
	j := s.upgrade
	j.mu.Lock()
	if j.State == upgradeStateDownloading || j.State == upgradeStateApplying {
		// Don't disturb an in-flight job — return its current state.
		snap := j.snapshotLocked()
		j.mu.Unlock()
		writeJSON(w, snap)
		return
	}
	j.State = upgradeStateChecking
	j.Error = ""
	snapBefore := j.snapshotLocked()
	j.mu.Unlock()
	j.broadcast(snapBefore)

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	rel, err := s.fetchLatestRelease(ctx)
	if err != nil {
		j.markError(err.Error())
		http.Error(w, err.Error(), 502)
		return
	}
	latest, wanted, size := rel.Version, rel.Asset, rel.Size
	url := ""
	if len(rel.URLs) > 0 {
		url = rel.URLs[0].URL
	}

	j.mu.Lock()
	j.Latest = latest
	j.Asset = wanted
	j.DownloadURL = url
	j.urls = rel.URLs
	j.BytesTotal = size
	j.State = upgradeStateIdle
	snap := j.snapshotLocked()
	j.mu.Unlock()
	j.broadcast(snap)

	writeJSON(w, map[string]any{
		"current":      Version,
		"latest":       latest,
		"asset":        wanted,
		"download_url": url,
		"size":         size,
		// Only flag as available when the published release is STRICTLY newer.
		// `latest != Version` would happily offer a downgrade when GitHub's
		// /releases/latest still points at an older tag than what we ship
		// (e.g. running 1.3.2 with the v1.3.1 release still flagged as
		// "latest"). Asset URL also has to exist for the local platform.
		"update_available": url != "" && latest != "" && semverGreater(latest, Version),
	})
}

// latestRelease: the latest stable release and this platform's asset of it
// (URLs empty when it has none): one URL per GitHub address, in order.
type latestRelease struct {
	Version, Asset string
	URLs           []release
	Size           int64
}

// release is one place to download the asset from.
type release struct{ Address, URL string }

var releaseVersion = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)

// publicList: the public-services list keeper (a bare one before Run).
func (s *Server) publicList() *publist.Updater {
	if u := s.app.PublicList(); u != nil {
		return u
	}
	return &publist.Updater{UserAgent: "hy2scale/" + Version}
}

// fetchLatestRelease finds the latest stable release: its version from the
// version file on the public-services branch through the raw addresses, its
// download through the release addresses (the official origin and mirrors,
// from the public-services list). Without a version file it asks the GitHub
// API.
func (s *Server) fetchLatestRelease(ctx context.Context) (latestRelease, error) {
	u := s.publicList()
	if s.app.PublicList() != nil && u.Stale(24*time.Hour) {
		rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		u.Refresh(rctx)
		cancel()
	}
	out := latestRelease{Asset: expectedAsset()}
	var errs []error
	for _, a := range u.Ranked("raw", u.RawAddresses()) {
		start := time.Now()
		b, err := u.FetchRaw(ctx, a, publist.VersionFile, 64)
		v := strings.TrimPrefix(strings.TrimSpace(string(b)), "v")
		if err == nil && !releaseVersion.MatchString(v) {
			err = fmt.Errorf("bad version file")
		}
		u.Report("raw", a, time.Since(start), err)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %v", a, err))
			continue
		}
		out.Version = v
		for _, r := range u.ReleaseAddresses() {
			if target, err := publist.ReleaseURL(r, publist.ReleaseAsset("v"+v, out.Asset)); err == nil {
				out.URLs = append(out.URLs, release{r, target})
			}
		}
		return out, nil
	}
	rel, err := fetchLatestReleaseAPI(ctx)
	if err != nil {
		errs = append(errs, err)
		return out, errors.Join(errs...)
	}
	return rel, nil
}

// probeSize is what each release address delivers to be ranked.
const probeSize = 256 << 10

// rankReleases orders the download addresses by how fast each delivers the
// first probeSize bytes here (measured now, all at once); those that fail
// keep their order at the end. Only worth it before a download.
func (s *Server) rankReleases(ctx context.Context, urls []release) []release {
	if len(urls) < 2 {
		return urls
	}
	u := s.publicList()
	took := make([]time.Duration, len(urls))
	ok := make([]bool, len(urls))
	pctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	for i, r := range urls {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d, err := u.Probe(pctx, "release", r.Address, r.URL, probeSize)
			took[i], ok[i] = d, err == nil
		}()
	}
	wg.Wait()
	idx := make([]int, len(urls))
	for i := range idx {
		idx[i] = i
	}
	slices.SortStableFunc(idx, func(a, b int) int {
		switch {
		case ok[a] != ok[b]:
			if ok[a] {
				return -1
			}
			return 1
		case ok[a] && took[a] != took[b]:
			if took[a] < took[b] {
				return -1
			}
			return 1
		}
		return a - b
	})
	out := make([]release, len(urls))
	for i, j := range idx {
		out[i] = urls[j]
	}
	log.Printf("[upgrade] download order: %v", out)
	return out
}

// fetchLatestReleaseAPI asks the GitHub API (origin only) for the latest
// stable release (/releases/latest leaves prereleases out).
func fetchLatestReleaseAPI(ctx context.Context) (latestRelease, error) {
	var out latestRelease
	req, _ := http.NewRequestWithContext(ctx, "GET", githubLatestURL, nil)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "hy2scale/"+Version)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return out, fmt.Errorf("check failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return out, fmt.Errorf("github status %d: %s", resp.StatusCode, string(body))
	}
	var rel struct {
		TagName string `json:"tag_name"`
		Assets  []struct {
			Name               string `json:"name"`
			BrowserDownloadURL string `json:"browser_download_url"`
			Size               int64  `json:"size"`
		} `json:"assets"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&rel); err != nil {
		return out, fmt.Errorf("parse: %v", err)
	}
	// release tags are vX.Y.Z, Version is bare X.Y.Z
	out.Version = strings.TrimPrefix(rel.TagName, "v")
	out.Asset = expectedAsset()
	for _, a := range rel.Assets {
		if a.Name == out.Asset {
			out.URLs, out.Size = []release{{publist.Origin, a.BrowserDownloadURL}}, a.Size
			break
		}
	}
	return out, nil
}

// startDownload kicks off a background download of the asset URL recorded by
// the most recent checkUpdate call. Idempotent: a second POST while a
// download is already running returns the current snapshot without
// starting a duplicate.
func (s *Server) startDownload(w http.ResponseWriter, r *http.Request) {
	if !canSelfUpgrade() {
		http.Error(w, "online update needs a supervisor (Docker or a systemd service)", 403)
		return
	}
	j := s.upgrade
	j.mu.Lock()
	if j.State == upgradeStateDownloading || j.State == upgradeStateApplying {
		snap := j.snapshotLocked()
		j.mu.Unlock()
		writeJSON(w, snap)
		return
	}
	if j.DownloadURL == "" {
		j.mu.Unlock()
		http.Error(w, "no update available — call /api/upgrade/check first", 400)
		return
	}
	// If a previously downloaded file is sitting in state=ready and the
	// caller hits /download again, treat it as "redownload": clear the
	// stale file before starting fresh.
	if j.filePath != "" {
		os.Remove(j.filePath)
		j.filePath = ""
	}
	j.State = upgradeStateDownloading
	j.Progress = 0
	j.BytesDone = 0
	j.Error = ""
	urls := j.urls
	expected := j.BytesTotal
	ctx, cancel := context.WithCancel(context.Background())
	j.cancel = cancel
	snapStart := j.snapshotLocked()
	j.mu.Unlock()
	j.broadcast(snapStart)

	go func() {
		j.runDownload(ctx, s.app.PublicList(), s.rankReleases(ctx, urls), expected)
	}()

	writeJSON(w, snapStart)
}

// runDownload tries the GitHub addresses in order until one delivers the
// asset. What comes through a mirror must still be an official build: apply
// refuses anything else, whichever address it came from.
func (j *upgradeJob) runDownload(ctx context.Context, pl *publist.Updater, urls []release, expected int64) {
	var msgs []string
	for _, r := range urls {
		start := time.Now()
		msg := j.downloadOne(ctx, r.URL, expected)
		if pl != nil {
			var err error
			if msg != "" {
				err = errors.New(msg)
			}
			pl.Report("release", r.Address, time.Since(start), err)
		}
		if msg == "" {
			return
		}
		msgs = append(msgs, r.Address+": "+msg)
		if ctx.Err() != nil {
			break
		}
	}
	if len(msgs) == 0 {
		msgs = append(msgs, "no download address")
	}
	j.markError(strings.Join(msgs, "; "))
}

// downloadOne streams the asset to a temp file, broadcasting progress
// snapshots roughly every ~500ms or every 1MB, whichever comes first; ""
// on success, else why it failed.
func (j *upgradeJob) downloadOne(ctx context.Context, url string, expected int64) string {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return "request: " + err.Error()
	}
	req.Header.Set("User-Agent", "hy2scale/"+Version)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "download: " + err.Error()
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Sprintf("download status %d", resp.StatusCode)
	}
	// Trust the response Content-Length over the GitHub API "size" if
	// they disagree (CDN compressed transfers, etc.).
	if resp.ContentLength > 0 {
		expected = resp.ContentLength
	}

	tmp, err := os.CreateTemp("", "hy2scale-update-*.tar.gz")
	if err != nil {
		return "temp file: " + err.Error()
	}

	buf := make([]byte, 64*1024)
	var done int64
	lastBroadcast := time.Now()
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := tmp.Write(buf[:n]); werr != nil {
				tmp.Close()
				os.Remove(tmp.Name())
				return "write: " + werr.Error()
			}
			done += int64(n)
			if expected > 0 {
				j.mu.Lock()
				j.BytesDone = done
				j.BytesTotal = expected
				j.Progress = float64(done) / float64(expected) * 100
				if j.Progress > 100 {
					j.Progress = 100
				}
				j.mu.Unlock()
			}
			// Throttle SSE: every 500ms OR every 4MB.
			if time.Since(lastBroadcast) > 500*time.Millisecond || done%(4<<20) == 0 {
				j.mu.Lock()
				snap := j.snapshotLocked()
				j.mu.Unlock()
				j.broadcast(snap)
				lastBroadcast = time.Now()
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			tmp.Close()
			os.Remove(tmp.Name())
			return "read: " + rerr.Error()
		}
		if ctx.Err() != nil {
			tmp.Close()
			os.Remove(tmp.Name())
			return "cancelled"
		}
	}
	tmp.Close()

	j.mu.Lock()
	j.State = upgradeStateReady
	j.Progress = 100
	j.BytesDone = done
	if expected > 0 {
		j.BytesTotal = expected
	}
	j.filePath = tmp.Name()
	snap := j.snapshotLocked()
	j.mu.Unlock()
	j.broadcast(snap)
	log.Printf("[upgrade] downloaded %s (%d bytes) → %s", j.Asset, done, j.filePath)
	return ""
}

// markError clears any partial state and broadcasts the failure.
func (j *upgradeJob) markError(msg string) {
	j.mu.Lock()
	j.State = upgradeStateError
	j.Error = msg
	if j.filePath != "" {
		os.Remove(j.filePath)
		j.filePath = ""
	}
	snap := j.snapshotLocked()
	j.mu.Unlock()
	j.broadcast(snap)
}

// getUpgradeStatus returns the current snapshot — primarily used by frontend
// mounts to populate state before subscribing to the SSE stream.
func (s *Server) getUpgradeStatus(w http.ResponseWriter, r *http.Request) {
	j := s.upgrade
	j.mu.Lock()
	snap := j.snapshotLocked()
	j.mu.Unlock()
	writeJSON(w, snap)
}

// streamUpgradeEvents pushes upgrade snapshots over SSE. The first frame
// after connect carries the current state so the client doesn't need a
// separate GET on mount.
func (s *Server) streamUpgradeEvents(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	j := s.upgrade
	ch := make(chan upgradeJobSnapshot, 8)
	j.subsMu.Lock()
	j.subSeq++
	id := j.subSeq
	j.subs[id] = ch
	j.subsMu.Unlock()
	defer func() {
		j.subsMu.Lock()
		delete(j.subs, id)
		j.subsMu.Unlock()
	}()

	writeEvent := func(snap upgradeJobSnapshot) bool {
		payload, err := json.Marshal(snap)
		if err != nil {
			return false
		}
		if _, err := fmt.Fprintf(w, "data: %s\n\n", payload); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}

	// Initial snapshot.
	j.mu.Lock()
	initial := j.snapshotLocked()
	j.mu.Unlock()
	if !writeEvent(initial) {
		return
	}

	for {
		select {
		case <-r.Context().Done():
			return
		case snap := <-ch:
			if !writeEvent(snap) {
				return
			}
		}
	}
}

// applyDownloadedUpgrade applies a tarball previously fetched into the job's
// filePath. Reuses the same in-place swap logic as the manual uploadUpgrade
// handler — the heavy lifting (extract, verify, rename, restart) lives in
// readUpgradeArchive / installUpgrade so both code paths stay in lock-step.
func (s *Server) applyDownloadedUpgrade(w http.ResponseWriter, r *http.Request) {
	if !canSelfUpgrade() {
		http.Error(w, "upgrade via web needs a supervisor (Docker or a systemd service)", 403)
		return
	}
	j := s.upgrade
	j.mu.Lock()
	if j.State != upgradeStateReady || j.filePath == "" {
		j.mu.Unlock()
		http.Error(w, "no downloaded update ready to apply", 400)
		return
	}
	path := j.filePath
	j.State = upgradeStateApplying
	snap := j.snapshotLocked()
	j.mu.Unlock()
	j.broadcast(snap)

	// A release from the project's own repository must be an official
	// build: anything else means the download was tampered with.
	a, err := readUpgradeArchive(path)
	if err == nil && a.check.Status != buildsig.Official {
		a.remove()
		err = fmt.Errorf("the downloaded release is not an official build (%s %s)", a.check.Status, a.check.Reason)
	}
	if err == nil {
		err = installUpgrade(a, s.app.DataDir(), false)
	}
	if err != nil {
		j.markError("apply: " + err.Error())
		http.Error(w, err.Error(), 500)
		return
	}

	// Successful apply schedules os.Exit; reply before the process dies so
	// the client gets a clean ack.
	writeJSON(w, map[string]string{"status": "ok", "message": "upgrade applied — restarting"})
	go func() {
		time.Sleep(500 * time.Millisecond)
		os.Exit(0)
	}()
}
