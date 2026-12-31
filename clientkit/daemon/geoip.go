package daemon

import (
	"errors"
	"log"
	"net/http"
	"path/filepath"

	"github.com/FrankoonG/hy2scale/clientkit/geostore"
	"github.com/FrankoonG/hy2scale/core/geoip"
)

// GeoDir is the GeoIP databases' directory, next to the configuration.
const GeoDir = "geoip"

var errGeoAuto = errors.New("databases are updated automatically; switch to manual to change them")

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
	// cities (?country=CN&region=Guangdong&lang=zh)
	mux.HandleFunc("GET /v1/geoip/places", func(w http.ResponseWriter, r *http.Request) {
		if s := store(w); s != nil {
			q := r.URL.Query()
			writeJSON(w, s.Places(q.Get("country"), q.Get("region"), q.Get("lang")))
		}
	})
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
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /v1/geoip/update", func(w http.ResponseWriter, r *http.Request) {
		s := store(w)
		if s == nil {
			return
		}
		if s.Mode() != geostore.ModeAuto {
			writeErr(w, http.StatusConflict, errors.New("automatic updates are off"))
			return
		}
		s.TriggerCheck()
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /v1/geoip/upload", func(w http.ResponseWriter, r *http.Request) {
		s := store(w)
		if s == nil {
			return
		}
		if s.Mode() == geostore.ModeAuto {
			writeErr(w, http.StatusConflict, errGeoAuto)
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
	mux.HandleFunc("DELETE /v1/geoip/{kind}", func(w http.ResponseWriter, r *http.Request) {
		s := store(w)
		if s == nil {
			return
		}
		if s.Mode() == geostore.ModeAuto {
			writeErr(w, http.StatusConflict, errGeoAuto)
			return
		}
		if err := s.Remove(r.PathValue("kind")); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
}
