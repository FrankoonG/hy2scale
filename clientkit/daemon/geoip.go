package daemon

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"path/filepath"

	"github.com/FrankoonG/hy2scale/clientkit/geostore"
	"github.com/FrankoonG/hy2scale/core/geoip"
)

// GeoDir is the GeoIP databases' directory, next to the configuration.
const GeoDir = "geoip"

// openGeoStore opens the GeoIP store next to the configuration and hands
// its databases to the engine. Paths from an older configuration are
// installed into it once and dropped from the configuration.
func (k *Control) openGeoStore() {
	if k.path == "" {
		return
	}
	k.geo = geostore.New(filepath.Join(filepath.Dir(k.path), GeoDir))
	k.geo.UserAgent = k.userAgent()
	k.geo.Load()
	if k.c != nil {
		k.c.Engine().UseGeoSet(k.geo.Set())
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if len(k.file.Config.GeoIP) == 0 {
		return
	}
	k.installGeoPaths(k.file.Config.GeoIP)
	next := *k.file
	next.Config.GeoIP = nil
	if err := saveFile(k.path, &next); err != nil {
		log.Printf("[geoip] configuration not updated: %v", err)
		return
	}
	k.file = &next
}

// installGeoPaths installs the databases at paths (the files are read,
// not moved); one that is not a database is logged and skipped.
func (k *Control) installGeoPaths(paths []string) {
	for _, p := range paths {
		if _, err := k.geo.InstallFile(p); err != nil {
			log.Printf("[geoip] %s not installed: %v", p, err)
		}
	}
}

// startGeoStore begins the automatic updates when they are on.
func (k *Control) startGeoStore() {
	if k.geo != nil {
		k.geo.Start()
	}
}

func (k *Control) geoRoutes(mux *http.ServeMux) {
	store := func(w http.ResponseWriter) *geostore.Store {
		if k.geo == nil {
			writeErr(w, http.StatusServiceUnavailable, errors.New("no GeoIP store"))
		}
		return k.geo
	}
	mux.HandleFunc("GET /v1/geoip/status", func(w http.ResponseWriter, r *http.Request) {
		if s := store(w); s != nil {
			writeJSON(w, s.Status())
		}
	})
	// places for a rule: the countries, a country's regions, a region's
	// cities (?country=JP&region=Osaka&lang=en)
	mux.HandleFunc("GET /v1/geoip/places", func(w http.ResponseWriter, r *http.Request) {
		if s := store(w); s != nil {
			q := r.URL.Query()
			writeJSON(w, s.Places(q.Get("country"), q.Get("region"), q.Get("lang")))
		}
	})
	// every automatic database on ("auto") or off ("manual")
	mux.HandleFunc("PUT /v1/geoip/mode", func(w http.ResponseWriter, r *http.Request) {
		s := store(w)
		if s == nil {
			return
		}
		var req struct {
			Mode string `json:"mode"`
		}
		if !readOverlayJSON(w, r, &req) {
			return
		}
		if err := s.SetMode(req.Mode); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, s.Status())
	})
	// one automatic database on or off
	mux.HandleFunc("PUT /v1/geoip/entries/{id}", func(w http.ResponseWriter, r *http.Request) {
		s := store(w)
		if s == nil {
			return
		}
		var req struct {
			Enabled *bool `json:"enabled"`
		}
		if !readOverlayJSON(w, r, &req) {
			return
		}
		if req.Enabled == nil {
			writeErr(w, http.StatusBadRequest, errors.New(`"enabled" must be true or false`))
			return
		}
		if err := s.SetEntry(r.PathValue("id"), *req.Enabled); err != nil {
			writeErr(w, http.StatusNotFound, err)
			return
		}
		writeJSON(w, s.Status())
	})
	// {"id": …}: of that automatic database only
	mux.HandleFunc("POST /v1/geoip/update", func(w http.ResponseWriter, r *http.Request) {
		s := store(w)
		if s == nil {
			return
		}
		var req struct {
			ID string `json:"id"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil && err != io.EOF {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		switch {
		case s.Mode() != geostore.ModeAuto:
			writeErr(w, http.StatusConflict, errors.New("automatic updates are off"))
			return
		case req.ID == "":
			s.TriggerCheck()
		case !s.TriggerCheck(req.ID):
			writeErr(w, http.StatusConflict, errors.New("this database is off"))
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /v1/geoip/upload", func(w http.ResponseWriter, r *http.Request) {
		s := store(w)
		if s == nil {
			return
		}
		info, err := s.Install(http.MaxBytesReader(w, r.Body, geostore.MaxUpload))
		if err != nil {
			status := http.StatusInternalServerError
			var tooBig *http.MaxBytesError
			switch {
			case errors.As(err, &tooBig) || errors.Is(err, geostore.ErrTooLarge):
				status, err = http.StatusRequestEntityTooLarge, geostore.ErrTooLarge
			case errors.Is(err, geoip.ErrInvalid):
				status = http.StatusUnprocessableEntity
			}
			writeErr(w, status, err)
			return
		}
		writeJSON(w, info)
	})
	// an uploaded database (by its kind), or the file of an automatic one
	// that is off
	mux.HandleFunc("DELETE /v1/geoip/{id}", func(w http.ResponseWriter, r *http.Request) {
		s := store(w)
		if s == nil {
			return
		}
		id := r.PathValue("id")
		switch {
		case !geostore.ValidKind(id) && !geostore.ValidAuto(id):
			writeErr(w, http.StatusBadRequest, errors.New("unknown database"))
			return
		case s.IsOn(id):
			writeErr(w, http.StatusConflict, errors.New("turn this database off first"))
			return
		}
		if err := s.Remove(id); err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
}
