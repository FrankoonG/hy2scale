package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/FrankoonG/hy2scale/core/mesh"
	"github.com/FrankoonG/hy2scale/core/publist"
	"github.com/FrankoonG/hy2scale/clientkit/geostore"
)

var errRendezvousUnavailable = errors.New("public rendezvous configuration unavailable")

type rendezvousControl struct {
	once        sync.Once
	catalog     *mesh.PublicCatalog
	unavailable bool
	// list keeps the signed public-services list (core/publist), which
	// supplies the catalog's services.
	list *publist.Updater
}

// RendezvousCatalog returns the shared device catalog. Call it during overlay
// startup before starting transports and without holding Control.mu.
func (k *Control) RendezvousCatalog() *mesh.PublicCatalog {
	k.rendezvous.once.Do(func() {
		k.mu.Lock()
		config := k.file.Rendezvous
		k.mu.Unlock()
		options := mesh.PublicCatalogOptions{Dev: RendezvousPermissionMode == "dev", Save: k.saveRendezvous}
		var err error
		k.rendezvous.catalog, err = mesh.NewPublicCatalog(config, options)
		if err != nil {
			log.Print("[rendezvous] invalid startup configuration; public rendezvous disabled")
			k.rendezvous.unavailable = true
			options.Save = func(mesh.PublicCatalogConfig) error { return errRendezvousUnavailable }
			k.rendezvous.catalog, _ = mesh.NewPublicCatalog(mesh.PublicCatalogConfig{NeverPublic: true}, options)
			return
		}
		k.rendezvous.list = k.newPublicList(k.rendezvous.catalog)
	})
	return k.rendezvous.catalog
}

// LocalListFile is the user's own public-services list (unsigned), next to
// the configuration file; when it parses, it is the list in use.
const LocalListFile = "public-services.local.txt"

// newPublicList keeps the last accepted signed list next to the
// configuration file and hands the list in use (the user's own, the newest
// signed one or the built-in one) to catalog; it applies at once.
func (k *Control) newPublicList(catalog *mesh.PublicCatalog) *publist.Updater {
	path, local := "", ""
	if k.path != "" {
		path = filepath.Join(filepath.Dir(k.path), publist.FileName)
		local = filepath.Join(filepath.Dir(k.path), LocalListFile)
	}
	u := &publist.Updater{
		UserAgent: k.userAgent(),
		Apply: func(l *publist.List) {
			catalog.SetList(meshPublicList(l))
			if k.geo != nil {
				k.geo.SetSources(geostore.SourcesFromList(l))
			}
		},
		Active: func() bool { return !catalog.Snapshot().NeverPublic },
		Local: func() ([]byte, error) {
			if local == "" {
				return nil, nil
			}
			return os.ReadFile(local)
		},
		Load: func() ([]byte, []byte, error) {
			if path == "" {
				return nil, nil, nil
			}
			text, err := os.ReadFile(path)
			if err != nil {
				return nil, nil, nil
			}
			sig, err := os.ReadFile(path + ".sig")
			return text, sig, err
		},
		Save: func(text, sig []byte) error {
			if path == "" {
				return nil
			}
			if err := writeFileAtomic(path+".sig", sig); err != nil {
				return err
			}
			return writeFileAtomic(path, text)
		},
	}
	u.Restore()
	return u
}

// runPublicList checks the public-services list on schedule until ctx ends.
func (k *Control) runPublicList(ctx context.Context) {
	k.RendezvousCatalog()
	if u := k.rendezvous.list; u != nil {
		u.Run(ctx)
	}
}

// meshPublicList converts the public-services list for the catalog.
func meshPublicList(l *publist.List) mesh.PublicList {
	var out mesh.PublicList
	if l == nil {
		return out
	}
	out.DHTRouters = slices.Clone(l.DHT)
	out.DenyHosts = slices.Clone(l.Deny)
	add := func(kind mesh.PublicKind, entries []publist.Entry) {
		for _, e := range entries {
			out.Entries = append(out.Entries, mesh.PublicListEntry{Kind: kind, Address: e.Address, NeedsPermission: e.NeedsPermission})
		}
	}
	add(mesh.PublicNostr, l.Nostr)
	add(mesh.PublicMQTT, l.MQTT)
	add(mesh.PublicSTUN, l.STUN)
	return out
}

func writeFileAtomic(path string, b []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// rendezvousGitHub: the GitHub addresses in use (repository files, release
// downloads), which list is in use, and the newest signed list.
type rendezvousGitHub struct {
	Raw     []rendezvousAddress `json:"raw"`
	Release []rendezvousAddress `json:"release"`
	// Source of the list in use: local, signed or builtin; LocalError when
	// the local file cannot be used.
	Source     string `json:"source"`
	LocalError string `json:"local_error"`
	// Sequence and Expires describe the newest accepted signed list (0: none).
	Sequence  uint64     `json:"sequence"`
	Expires   *time.Time `json:"expires"`
	LastCheck *time.Time `json:"last_check"`
	Error     string     `json:"error"`
}

type rendezvousAddress struct {
	Address string          `json:"address"`
	Origin  bool            `json:"origin"`
	Health  *publist.Health `json:"health"`
}

func (k *Control) rendezvousGitHub() rendezvousGitHub {
	out := rendezvousGitHub{Raw: []rendezvousAddress{}, Release: []rendezvousAddress{}, Source: publist.SourceBuiltin}
	u := k.rendezvous.list
	if u == nil {
		return out
	}
	u.ReloadLocal() // a local file edited by hand shows (and applies) at once
	st := u.Status()
	for _, a := range st.Raw {
		out.Raw = append(out.Raw, rendezvousAddress{Address: a, Origin: publist.IsOrigin(a), Health: st.Health[publist.HealthKey("raw", a)]})
	}
	for _, a := range st.Release {
		out.Release = append(out.Release, rendezvousAddress{Address: a, Origin: publist.IsOrigin(a), Health: st.Health[publist.HealthKey("release", a)]})
	}
	out.Source, out.LocalError = st.Source, st.LocalError
	if st.Signed != nil {
		e := st.Signed.Expires
		out.Sequence, out.Expires = st.Signed.Sequence, &e
	}
	out.LastCheck, out.Error = st.LastCheck, st.Error
	return out
}

func (k *Control) saveRendezvous(config mesh.PublicCatalogConfig) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	next := *k.file
	next.Rendezvous = config
	if err := saveFile(k.path, &next); err != nil {
		return err
	}
	k.file = &next
	return nil
}

func (k *Control) dhtOptions() mesh.DHTOptions {
	return mesh.DHTOptions{
		LoadRoutingTable: func() ([]mesh.DHTNode, error) {
			k.mu.Lock()
			defer k.mu.Unlock()
			return slices.Clone(k.file.RendezvousRouting), nil
		},
		SaveRoutingTable: k.saveDHTRouting,
	}
}

func (k *Control) saveDHTRouting(observed []mesh.DHTNode) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	cutoff := time.Now().Add(-24 * time.Hour)
	contacts := make(map[netip.AddrPort]mesh.DHTNode)
	for _, nodes := range [][]mesh.DHTNode{k.file.RendezvousRouting, observed} {
		for _, node := range nodes {
			if node.Seen.After(cutoff) && node.Seen.After(contacts[node.Addr].Seen) {
				contacts[node.Addr] = node
			}
		}
	}
	table := make([]mesh.DHTNode, 0, len(contacts))
	for _, contact := range contacts {
		table = append(table, contact)
	}
	slices.SortFunc(table, func(left, right mesh.DHTNode) int {
		if byTime := right.Seen.Compare(left.Seen); byTime != 0 {
			return byTime
		}
		return left.Addr.Compare(right.Addr)
	})
	table = table[:min(256, len(table))]
	if slices.EqualFunc(table, k.file.RendezvousRouting, func(left, right mesh.DHTNode) bool {
		return left.ID == right.ID && left.Addr == right.Addr && left.Seen.Equal(right.Seen)
	}) {
		return nil
	}
	next := *k.file
	next.RendezvousRouting = table
	if err := saveFile(k.path, &next); err != nil {
		return err
	}
	k.file = &next
	return nil
}

func (k *Control) rendezvousRoutes(mux *http.ServeMux) {
	register := func(pattern string, handle func(http.ResponseWriter, *http.Request, *mesh.PublicCatalog)) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			catalog := k.RendezvousCatalog()
			if k.rendezvous.unavailable {
				writeErr(w, http.StatusServiceUnavailable, errRendezvousUnavailable)
				return
			}
			handle(w, r, catalog)
		})
	}
	register("GET /v1/rendezvous", func(w http.ResponseWriter, r *http.Request, catalog *mesh.PublicCatalog) {
		github := k.rendezvousGitHub() // first: it may apply an edited local list
		writeJSON(w, struct {
			mesh.PublicCatalogView
			GitHub rendezvousGitHub `json:"github"`
		}{PublicCatalogView: catalog.Snapshot(), GitHub: github})
	})
	register("PATCH /v1/rendezvous", func(w http.ResponseWriter, r *http.Request, catalog *mesh.PublicCatalog) {
		var request struct {
			NeverPublic *bool `json:"never_public"`
		}
		if !decodeRendezvous(w, r, &request) || request.NeverPublic == nil {
			writeRendezvousInvalid(w)
			return
		}
		writeRendezvousMutation(w, catalog.SetNeverPublic(*request.NeverPublic))
	})
	register("POST /v1/rendezvous/refresh", func(w http.ResponseWriter, r *http.Request, _ *mesh.PublicCatalog) {
		u := k.rendezvous.list
		if u == nil {
			writeErr(w, http.StatusServiceUnavailable, errRendezvousUnavailable)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		if err := u.CheckAll(ctx); err != nil {
			writeErr(w, http.StatusBadGateway, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	register("PATCH /v1/rendezvous/kinds/{kind}", func(w http.ResponseWriter, r *http.Request, catalog *mesh.PublicCatalog) {
		var request struct {
			Enabled *bool `json:"enabled"`
		}
		if !decodeRendezvous(w, r, &request) || request.Enabled == nil {
			writeRendezvousInvalid(w)
			return
		}
		writeRendezvousMutation(w, catalog.SetKindEnabled(mesh.PublicKind(r.PathValue("kind")), *request.Enabled))
	})
	register("POST /v1/rendezvous/endpoints", func(w http.ResponseWriter, r *http.Request, catalog *mesh.PublicCatalog) {
		var request struct {
			Kind    mesh.PublicKind `json:"kind"`
			Address string          `json:"address"`
		}
		if !decodeRendezvous(w, r, &request) {
			writeRendezvousInvalid(w)
			return
		}
		endpoint, err := catalog.AddEndpoint(request.Kind, request.Address)
		if err != nil {
			writeRendezvousError(w, err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		writeJSON(w, endpoint)
	})
	register("PATCH /v1/rendezvous/endpoints/{id}", func(w http.ResponseWriter, r *http.Request, catalog *mesh.PublicCatalog) {
		var request struct {
			Enabled *bool `json:"enabled"`
		}
		if !decodeRendezvous(w, r, &request) || request.Enabled == nil {
			writeRendezvousInvalid(w)
			return
		}
		writeRendezvousMutation(w, catalog.SetEndpointEnabled(r.PathValue("id"), *request.Enabled))
	})
	register("DELETE /v1/rendezvous/endpoints/{id}", func(w http.ResponseWriter, r *http.Request, catalog *mesh.PublicCatalog) {
		writeRendezvousMutation(w, catalog.RemoveEndpoint(r.PathValue("id")))
	})
}

func decodeRendezvous(w http.ResponseWriter, r *http.Request, dst any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10))
	dec.DisallowUnknownFields()
	return dec.Decode(dst) == nil && dec.Decode(new(any)) == io.EOF
}

func writeRendezvousInvalid(w http.ResponseWriter) {
	writeErr(w, http.StatusBadRequest, errors.New("invalid rendezvous request"))
}

func writeRendezvousMutation(w http.ResponseWriter, err error) {
	if err != nil {
		writeRendezvousError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func writeRendezvousError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, mesh.ErrPublicInvalid):
		writeErr(w, http.StatusBadRequest, err)
	case errors.Is(err, mesh.ErrPublicMissing):
		writeErr(w, http.StatusNotFound, err)
	case errors.Is(err, mesh.ErrPublicLocked):
		writeErr(w, http.StatusForbidden, err)
	case errors.Is(err, mesh.ErrPublicDuplicate), errors.Is(err, mesh.ErrPublicLimit):
		writeErr(w, http.StatusConflict, err)
	default:
		log.Printf("[rendezvous] %v", err)
		writeErr(w, http.StatusInternalServerError, errors.New("cannot save rendezvous settings"))
	}
}
