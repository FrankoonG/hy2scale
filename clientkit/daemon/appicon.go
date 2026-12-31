package daemon

import (
	"errors"
	"log"
	"net/http"
	"strconv"
	"sync"

	"github.com/FrankoonG/hy2scale/clientkit/client"
	"github.com/FrankoonG/hy2scale/clientkit/platform"
)

const appIconCacheMax = 512

// appIcons caches program icons by executable path; a nil entry records a
// program without an icon (or whose icon could not be read).
type appIcons struct {
	mu sync.Mutex
	m  map[string][]byte
}

// appIcon serves GET /v1/apps/icon?path=: the PNG icon of a program seen
// as the owner of a live or recent flow. Other paths are refused, so the
// route cannot read arbitrary files.
func (k *Control) appIcon(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Query().Get("path")
	if path == "" {
		writeErr(w, http.StatusBadRequest, errors.New("no path"))
		return
	}
	// only programs this device has seen or a rule names: never any file
	if !k.flowProcessPath(path) && !k.c.Engine().Config().UsesApp(path) {
		writeErr(w, http.StatusNotFound, errors.New("no flow from this program"))
		return
	}
	icon := k.lookupAppIcon(path)
	if icon == nil {
		writeErr(w, http.StatusNotFound, errors.New("no icon"))
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Content-Length", strconv.Itoa(len(icon)))
	w.Header().Set("Cache-Control", "private, max-age=86400")
	w.Write(icon)
}

func (k *Control) flowProcessPath(path string) bool {
	live, recent := k.c.Flows()
	for _, flows := range [][]client.FlowInfo{live, recent} {
		for _, f := range flows {
			if f.ProcessPath == path || f.AppPath == path {
				return true
			}
		}
	}
	return false
}

// lookupAppIcon returns the cached icon of path, extracting it on a miss.
// Extraction runs under the cache lock: it is quick, and concurrent
// requests for one program then extract it once.
func (k *Control) lookupAppIcon(path string) []byte {
	c := &k.icons
	c.mu.Lock()
	defer c.mu.Unlock()
	if icon, ok := c.m[path]; ok {
		return icon
	}
	var icon []byte
	if iconer, ok := k.c.Platform().(platform.AppIconer); ok {
		var err error
		if icon, err = iconer.AppIcon(path); err != nil {
			log.Printf("[apps] icon of %s: %v", path, err)
			icon = nil
		}
	}
	if c.m == nil || len(c.m) >= appIconCacheMax {
		c.m = make(map[string][]byte)
	}
	c.m[path] = icon
	return icon
}
