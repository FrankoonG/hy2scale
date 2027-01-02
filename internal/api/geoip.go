// Add-on GeoIP: local MaxMind-format databases, kept up to date from the
// official publishers or uploaded by the operator, and lookups against them
// (internal/geoip).

package api

import (
	"cmp"
	"encoding/json"
	"errors"
	"io"
	"log"
	"mime"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/FrankoonG/hy2scale/core/publist"
	"github.com/FrankoonG/hy2scale/internal/app"
	"github.com/FrankoonG/hy2scale/internal/geoip"
)

// geoStore: the node's GeoIP databases (<data>/geoip).
var geoStore *geoip.Store

// geoSetMu: one change of the automatic databases at a time.
var geoSetMu sync.Mutex

// maxLookupIPs: addresses one POST /api/geoip/lookup may ask about.
const maxLookupIPs = 512

// geoipRoutes: the routes of the GeoIP add-on.
func (s *Server) geoipRoutes(m *http.ServeMux) {
	if geoStore == nil {
		dir := "geoip"
		if d := s.app.DataDir(); d != "" {
			dir = filepath.Join(d, "geoip")
		}
		geoip.UserAgent = "hy2scale/" + Version
		geoStore = geoip.New(dir)
		if src, ok := geoip.SourcesFromEnv(); ok {
			geoStore.SetSources(src)
		} else {
			// the public-services list names the publishers
			s.app.OnPublicList(func(l *publist.List) { geoStore.SetSources(geoip.SourcesFromMap(l.GeoIP)) })
		}
		geoStore.Load()
		app.SetPolicyGeoIP(geoStore.PolicyGeoIP)
		app.SetPolicyGeoPlace(geoStore.PolicyPlace)
		geoStore.SetAuto(s.app.Store().Get().GeoIPAuto(geoip.AutoIDs()), geoip.BootDelay())
	}
	m.HandleFunc("GET /api/geoip/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, geoStore.Status())
	})
	m.HandleFunc("PUT /api/geoip/settings", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Mode string `json:"mode"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
			http.Error(w, "invalid request: "+err.Error(), http.StatusBadRequest)
			return
		}
		if body.Mode != geoip.ModeManual && body.Mode != geoip.ModeAuto {
			http.Error(w, `mode must be "manual" or "auto"`, http.StatusBadRequest)
			return
		}
		var ids []string
		if body.Mode == geoip.ModeAuto {
			ids = geoip.AutoIDs()
		}
		s.setGeoAuto(w, func([]string) []string { return ids })
	})
	// one automatic database on or off
	m.HandleFunc("PUT /api/geoip/entries/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		var body struct {
			Enabled *bool `json:"enabled"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil || body.Enabled == nil {
			http.Error(w, `invalid request: "enabled" must be true or false`, http.StatusBadRequest)
			return
		}
		if !geoip.ValidAuto(id) {
			http.Error(w, "unknown automatic database", http.StatusNotFound)
			return
		}
		s.setGeoAuto(w, func(on []string) []string {
			var ids []string
			for _, a := range geoip.AutoIDs() {
				if a == id && *body.Enabled || a != id && slices.Contains(on, a) {
					ids = append(ids, a)
				}
			}
			return ids
		})
	})
	// {"id": …}: of that automatic database only
	m.HandleFunc("POST /api/geoip/update", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			ID string `json:"id"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil && err != io.EOF {
			http.Error(w, "invalid request: "+err.Error(), http.StatusBadRequest)
			return
		}
		if geoStore.Mode() != geoip.ModeAuto {
			http.Error(w, "automatic updates are off", http.StatusConflict)
			return
		}
		var started bool
		if body.ID == "" {
			started = geoStore.TriggerCheck()
		} else if started = geoStore.TriggerCheck(body.ID); !started {
			http.Error(w, "this database is off", http.StatusConflict)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		json.NewEncoder(w).Encode(map[string]bool{"started": started})
	})
	m.HandleFunc("POST /api/geoip/upload", geoUpload)
	// an uploaded database (by its kind), or the file of an automatic one
	// that is off
	m.HandleFunc("DELETE /api/geoip/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !geoip.ValidKind(id) && !geoip.ValidAuto(id) {
			http.Error(w, "unknown database", http.StatusBadRequest)
			return
		}
		if geoStore.IsOn(id) {
			http.Error(w, "turn this database off first", http.StatusConflict)
			return
		}
		if err := geoStore.Remove(id); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		log.Printf("[geoip] %s database removed", id)
		writeJSON(w, map[string]any{"ok": true})
	})
	m.HandleFunc("POST /api/geoip/lookup", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			IPs  []string `json:"ips"`
			Lang string   `json:"lang"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&body); err != nil {
			http.Error(w, "invalid request: "+err.Error(), http.StatusBadRequest)
			return
		}
		if len(body.IPs) > maxLookupIPs {
			http.Error(w, "too many addresses (at most 512)", http.StatusBadRequest)
			return
		}
		writeJSON(w, geoResults(body.IPs, body.Lang))
	})
	// one level of the city database's places, for choosing a dst_geo value:
	// the countries, a country's regions, or a region's cities
	m.HandleFunc("GET /api/geoip/places", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		writeJSON(w, geoStore.Places(q.Get("country"), q.Get("region"), q.Get("lang")))
	})
	m.HandleFunc("GET /api/geoip/lookup", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		writeJSON(w, geoResults([]string{q.Get("ip")}, q.Get("lang")))
	})
}

// setGeoAuto stores and applies which automatic databases are on (given
// those that are), and answers with the status.
func (s *Server) setGeoAuto(w http.ResponseWriter, next func(on []string) []string) {
	geoSetMu.Lock()
	defer geoSetMu.Unlock()
	var ids []string
	if err := s.app.Store().Update(func(c *app.Config) {
		ids = next(c.GeoIPAuto(geoip.AutoIDs()))
		c.GeoIP = app.NewGeoIPConfig(ids)
	}); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	geoStore.SetAuto(ids, 0)
	log.Printf("[geoip] automatic databases: %s", cmp.Or(strings.Join(ids, ", "), "none"))
	writeJSON(w, geoStore.Status())
}

func geoResults(ips []string, lang string) map[string]any {
	res := make(map[string]geoip.Result, len(ips))
	for _, ip := range ips {
		res[ip] = geoStore.LookupString(ip, lang)
	}
	return map[string]any{"results": res}
}

// geoUpload: POST /api/geoip/upload — the raw file, or multipart field
// "file".
func geoUpload(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, geoip.MaxUpload)
	var src io.Reader = r.Body
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); strings.HasPrefix(mt, "multipart/") {
		mr, err := r.MultipartReader()
		if err != nil {
			http.Error(w, "invalid multipart body: "+err.Error(), http.StatusBadRequest)
			return
		}
		for src == r.Body {
			p, err := mr.NextPart()
			if err != nil {
				if !uploadTooLarge(w, err) {
					http.Error(w, `no "file" field in the upload`, http.StatusBadRequest)
				}
				return
			}
			if p.FormName() == "file" {
				src = p
			}
		}
	}
	info, err := geoStore.Install(src)
	if err != nil {
		if uploadTooLarge(w, err) {
			return
		}
		code := http.StatusInternalServerError
		if errors.Is(err, geoip.ErrInvalid) {
			code = http.StatusBadRequest
		}
		http.Error(w, err.Error(), code)
		return
	}
	writeJSON(w, map[string]any{"kind": info.Kind, "type": info.Type, "build": info.Build})
}

func uploadTooLarge(w http.ResponseWriter, err error) bool {
	var mbe *http.MaxBytesError
	if errors.As(err, &mbe) || errors.Is(err, geoip.ErrTooLarge) {
		http.Error(w, "file too large (at most 300 MB uploaded, 1 GB unpacked)", http.StatusRequestEntityTooLarge)
		return true
	}
	return false
}
