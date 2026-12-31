package daemon

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"unicode/utf8"
)

// Custom canvases of the Nodes topology (after hy2scale's): node positions,
// edge bends and label positions the user arranged. The automatic layouts
// are computed in the UI and never stored. They are kept in a file of
// their own next to the configuration.

// GraphCanvasFile is the canvases' file, next to the configuration.
const GraphCanvasFile = "graph-canvases.json"

// Limits of the stored canvases.
const (
	MaxGraphCanvases    = 32
	MaxGraphCanvasNodes = 2000
	MaxGraphCanvasEdges = 4000
	MaxGraphWaypoints   = 8
	MaxGraphCanvasName  = 64 // runes
	maxGraphKeyLen      = 512
	maxGraphCoord       = 1e6
	maxGraphWaypointRel = 100
	maxGraphCanvasBody  = 2 << 20
)

var graphCanvasIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,40}$`)

// GraphPos is a node's place on a canvas.
type GraphPos struct {
	X float64 `json:"x"`
	Y float64 `json:"y"`
}

// GraphWaypoint is a bend of an edge, relative to the chord between the
// two node centres: U along it, V across it, in chord lengths.
type GraphWaypoint struct {
	U float64 `json:"u"`
	V float64 `json:"v"`
}

// GraphCanvasEdge is the custom shape of one connection.
type GraphCanvasEdge struct {
	Waypoints []GraphWaypoint `json:"waypoints,omitempty"`
	// LabelT places the label along the line (0..1); nil = automatic.
	LabelT *float64 `json:"label_t,omitempty"`
}

// GraphCanvas is one named custom layout.
type GraphCanvas struct {
	ID    string                     `json:"id"`
	Name  string                     `json:"name"`
	Nodes map[string]GraphPos        `json:"nodes"`
	Edges map[string]GraphCanvasEdge `json:"edges"`
}

var errGraphCanvasLimit = fmt.Errorf("at most %d canvases", MaxGraphCanvases)

func finite(v float64) bool { return !math.IsNaN(v) && !math.IsInf(v, 0) }

// validateGraphCanvas checks a canvas for storage: id format, name length,
// bounded counts and finite, bounded numbers.
func validateGraphCanvas(c GraphCanvas) error {
	if !graphCanvasIDRe.MatchString(c.ID) {
		return errors.New("invalid canvas id")
	}
	if !utf8.ValidString(c.Name) || utf8.RuneCountInString(c.Name) > MaxGraphCanvasName {
		return fmt.Errorf("canvas name longer than %d characters", MaxGraphCanvasName)
	}
	if len(c.Nodes) > MaxGraphCanvasNodes {
		return fmt.Errorf("more than %d nodes", MaxGraphCanvasNodes)
	}
	if len(c.Edges) > MaxGraphCanvasEdges {
		return fmt.Errorf("more than %d edges", MaxGraphCanvasEdges)
	}
	for k, p := range c.Nodes {
		if k == "" || len(k) > maxGraphKeyLen {
			return errors.New("invalid node key")
		}
		if !finite(p.X) || !finite(p.Y) || math.Abs(p.X) > maxGraphCoord || math.Abs(p.Y) > maxGraphCoord {
			return fmt.Errorf("invalid position for node %q", k)
		}
	}
	for k, e := range c.Edges {
		if k == "" || len(k) > maxGraphKeyLen*2+8 {
			return errors.New("invalid edge key")
		}
		if len(e.Waypoints) > MaxGraphWaypoints {
			return fmt.Errorf("edge %q has more than %d waypoints", k, MaxGraphWaypoints)
		}
		for _, w := range e.Waypoints {
			if !finite(w.U) || !finite(w.V) || math.Abs(w.U) > maxGraphWaypointRel || math.Abs(w.V) > maxGraphWaypointRel {
				return fmt.Errorf("invalid waypoint on edge %q", k)
			}
		}
		if e.LabelT != nil && (!finite(*e.LabelT) || *e.LabelT < 0 || *e.LabelT > 1) {
			return fmt.Errorf("invalid label position on edge %q", k)
		}
	}
	return nil
}

// graphCanvases keeps the canvases' file.
type graphCanvases struct {
	mu   sync.Mutex
	path string // "" = memory only
	list []GraphCanvas
	read bool
}

func (g *graphCanvases) loadLocked() {
	if g.read {
		return
	}
	g.read = true
	if g.path == "" {
		return
	}
	b, err := os.ReadFile(g.path)
	if err != nil {
		return
	}
	var list []GraphCanvas
	if json.Unmarshal(b, &list) != nil {
		return
	}
	for _, c := range list {
		if validateGraphCanvas(c) == nil && len(g.list) < MaxGraphCanvases {
			g.list = append(g.list, c)
		}
	}
}

func (g *graphCanvases) saveLocked(list []GraphCanvas) error {
	if g.path != "" {
		b, err := json.Marshal(list)
		if err != nil {
			return err
		}
		if err := writeFileAtomic(g.path, b); err != nil {
			return err
		}
	}
	g.list = list
	return nil
}

func (g *graphCanvases) all() []GraphCanvas {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.loadLocked()
	return append([]GraphCanvas{}, g.list...)
}

func (g *graphCanvases) put(c GraphCanvas) error {
	if err := validateGraphCanvas(c); err != nil {
		return err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.loadLocked()
	next := make([]GraphCanvas, 0, len(g.list)+1)
	found := false
	for _, old := range g.list {
		if old.ID == c.ID {
			next, found = append(next, c), true
		} else {
			next = append(next, old)
		}
	}
	if !found {
		if len(g.list) >= MaxGraphCanvases {
			return errGraphCanvasLimit
		}
		next = append(next, c)
	}
	return g.saveLocked(next)
}

func (g *graphCanvases) remove(id string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.loadLocked()
	next := make([]GraphCanvas, 0, len(g.list))
	for _, c := range g.list {
		if c.ID != id {
			next = append(next, c)
		}
	}
	return g.saveLocked(next)
}

func (k *Control) canvasStore() *graphCanvases {
	k.canvasOnce.Do(func() {
		k.canvases = &graphCanvases{}
		if k.path != "" {
			k.canvases.path = filepath.Join(filepath.Dir(k.path), GraphCanvasFile)
		}
	})
	return k.canvases
}

func (k *Control) graphCanvasRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/graph-canvases", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"canvases": k.canvasStore().all()})
	})
	mux.HandleFunc("PUT /v1/graph-canvases/{id}", func(w http.ResponseWriter, r *http.Request) {
		var c GraphCanvas
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxGraphCanvasBody)).Decode(&c); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		c.ID = r.PathValue("id")
		if err := k.canvasStore().put(c); err != nil {
			code := http.StatusBadRequest
			if errors.Is(err, errGraphCanvasLimit) {
				code = http.StatusConflict
			}
			writeErr(w, code, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("DELETE /v1/graph-canvases/{id}", func(w http.ResponseWriter, r *http.Request) {
		if err := k.canvasStore().remove(r.PathValue("id")); err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
}
