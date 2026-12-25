// Package selfupdate keeps an in-app upgrade across container recreation.
//
// In a container, the image's binary comes back whenever the container is
// recreated (a router app-package upgrade, compose down/up, docker rm). An
// in-app upgrade therefore stores the new binary in the data directory, the
// only place that persists, and every start hands over to it while it is
// newer than the image's own binary. Once the image catches up (a package
// upgrade to the same or a newer version), the stored binary is dropped.
package selfupdate

import (
	"context"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	envHandoff = "HY2SCALE_PERSISTED" // set on the handed-over process
	envImage   = "HY2SCALE_IMAGE"     // the image's version, on a handed-over process
	binName    = "hy2scale"
	maxTries   = 3 // starts in a row that ended abnormally before Healthy
)

func binDir(dataDir string) string { return filepath.Join(dataDir, "bin") }

// Path is where an in-app upgrade stores the new binary.
func Path(dataDir string) string { return filepath.Join(binDir(dataDir), binName) }

func triesPath(dataDir string) string { return filepath.Join(binDir(dataDir), "starts") }

// cleanPath: left by a stored binary that stopped normally (a restart, a
// stop): its start does not count towards a fall-back.
func cleanPath(dataDir string) string { return filepath.Join(binDir(dataDir), "clean-exit") }

// RollbackPrefix: the config kept before falling back to the image's binary
// is "<config>.rollback-<version>".
const RollbackPrefix = "config.yaml.rollback-"

// ImageVersion: the image's version when this process was handed over to
// ("" = this is the image's binary, or none).
func ImageVersion() string { return os.Getenv(envImage) }

// Persisted reports whether this process is the stored binary.
func Persisted() bool { return os.Getenv(envHandoff) != "" }

// Handoff runs first thing at start. In the image's binary it execs the
// stored binary when that one is newer, and removes it when it is not. It
// returns when this process should simply continue.
func Handoff(dataDir, selfVersion string) {
	if Persisted() {
		return
	}
	p := Path(dataDir)
	if _, err := os.Stat(p); err != nil {
		return
	}
	v := versionOf(p)
	if !Newer(v, selfVersion) {
		log.Printf("[upgrade] stored binary %q is not newer than %s, removing it", v, selfVersion)
		os.RemoveAll(binDir(dataDir))
		return
	}
	tries, _ := strconv.Atoi(strings.TrimSpace(readFile(triesPath(dataDir))))
	if _, err := os.Stat(cleanPath(dataDir)); err == nil {
		tries = 0 // the last run stopped normally: not a crash
		os.Remove(cleanPath(dataDir))
	}
	if tries >= maxTries {
		log.Printf("[upgrade] stored binary %s failed to start %d times, keeping %s", v, tries, selfVersion)
		// this binary rewrites the config in its own (older) form: keep the
		// newer one first
		keep := filepath.Join(dataDir, RollbackPrefix+v)
		if err := copyFile(filepath.Join(dataDir, "config.yaml"), keep); err == nil {
			log.Printf("[upgrade] the config of %s is kept at %s", v, keep)
		}
		os.Rename(p, p+".failed")
		os.Remove(triesPath(dataDir))
		return
	}
	os.WriteFile(triesPath(dataDir), []byte(strconv.Itoa(tries+1)), 0644)
	log.Printf("[upgrade] handing over to stored binary %s (image has %s)", v, selfVersion)
	err := syscall.Exec(p, os.Args, append(os.Environ(), envHandoff+"=1", envImage+"="+selfVersion))
	log.Printf("[upgrade] exec %s: %v — continuing with %s", p, err, selfVersion)
}

// Delegate hands a tool run of the image's binary (ctl, --version …) over to
// the stored binary while that one is newer, so the newer binary is the one
// in use wherever it is called. No start is counted. It returns when this
// process should simply continue.
func Delegate(dataDir, selfVersion string) {
	if Persisted() {
		return
	}
	p := Path(dataDir)
	if _, err := os.Stat(p); err != nil {
		return
	}
	if !Newer(versionOf(p), selfVersion) {
		return
	}
	syscall.Exec(p, os.Args, append(os.Environ(), envHandoff+"=1", envImage+"="+selfVersion))
}

// CleanExit marks a normal stop of the stored binary (Handoff then does not
// count its start as a failed one).
func CleanExit(dataDir string) {
	if Persisted() {
		os.WriteFile(cleanPath(dataDir), nil, 0644)
	}
}

// Healthy marks the stored binary's start as good (called once it has run
// for a while), so later restarts keep handing over to it.
func Healthy(dataDir string) {
	if Persisted() {
		os.Remove(triesPath(dataDir))
	}
}

// Install stores the binary at src as the in-app upgrade, atomically. It
// must be newer than current (the running version): anything else would be
// dropped again at the next start. sig: its release signature file, stored
// next to it (nil: none); want: the version that signature names ("" when
// unsigned), which the binary must report.
func Install(dataDir, src, current string, sig []byte, want string) error {
	if err := os.MkdirAll(binDir(dataDir), 0755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := Path(dataDir) + ".new"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	v := versionOf(tmp)
	if v == "" {
		os.Remove(tmp)
		return fmt.Errorf("the uploaded binary does not run here")
	}
	if want != "" && v != want {
		os.Remove(tmp)
		return fmt.Errorf("the binary reports version %s, its signature %s", v, want)
	}
	if !Newer(v, current) {
		os.Remove(tmp)
		return fmt.Errorf("version %s is not newer than the running %s", v, current)
	}
	os.Remove(Path(dataDir) + ".failed")
	os.Remove(triesPath(dataDir))
	if err := os.Rename(tmp, Path(dataDir)); err != nil {
		return err
	}
	if sig != nil {
		return os.WriteFile(Path(dataDir)+".sig", sig, 0o644)
	}
	os.Remove(Path(dataDir) + ".sig")
	return nil
}

// versionOf runs "<p> --version" ("hy2scale X.Y.Z") and returns X.Y.Z, or
// "" when the binary does not run here.
func versionOf(p string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, p, "--version")
	cmd.Env = append(os.Environ(), envHandoff+"=1")
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	// "hy2scale X.Y.Z", or "hy2scale X.Y.Z (image A.B.C)" when run from a
	// handed-over process, whose environment names its image
	f := strings.Fields(string(out))
	if len(f) < 2 || f[0] != binName {
		return ""
	}
	return f[1]
}

func copyFile(src, dst string) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, b, 0600)
}

func readFile(p string) string {
	b, _ := os.ReadFile(p)
	return string(b)
}

// Newer compares two versions MAJOR.MINOR.PATCH[-PRERELEASE][+BUILD] by
// SemVer precedence and returns true iff a > b: a release is newer than its
// own pre-releases (1.4.1 > 1.4.1-dev.x), pre-releases compare field by
// field (rc.2 > rc.1), build metadata is ignored. Anything malformed is
// "not newer".
func Newer(a, b string) bool {
	type ver struct {
		core [3]int
		pre  []string
	}
	parse := func(s string) (ver, bool) {
		var v ver
		s = strings.TrimPrefix(s, "v")
		if i := strings.IndexByte(s, '+'); i != -1 {
			s = s[:i]
		}
		if i := strings.IndexByte(s, '-'); i != -1 {
			if i == len(s)-1 {
				return v, false
			}
			v.pre = strings.Split(s[i+1:], ".")
			s = s[:i]
		}
		parts := strings.Split(s, ".")
		if len(parts) != 3 {
			return v, false
		}
		for i, p := range parts {
			n, err := strconv.Atoi(p)
			if err != nil || n < 0 {
				return v, false
			}
			v.core[i] = n
		}
		return v, true
	}
	x, ok1 := parse(a)
	y, ok2 := parse(b)
	if !ok1 || !ok2 {
		return false
	}
	for i := range x.core {
		if x.core[i] != y.core[i] {
			return x.core[i] > y.core[i]
		}
	}
	switch {
	case len(x.pre) == 0:
		return len(y.pre) > 0
	case len(y.pre) == 0:
		return false
	}
	for i := 0; i < len(x.pre) && i < len(y.pre); i++ {
		p, q := x.pre[i], y.pre[i]
		if p == q {
			continue
		}
		pn, perr := strconv.Atoi(p)
		qn, qerr := strconv.Atoi(q)
		switch {
		case perr == nil && qerr == nil:
			return pn > qn
		case perr == nil:
			return false // numeric identifiers sort first
		case qerr == nil:
			return true
		default:
			return p > q
		}
	}
	return len(x.pre) > len(y.pre)
}
