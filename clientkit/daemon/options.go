package daemon

import (
	"context"
	"net/http"

	"github.com/FrankoonG/hy2scale/core/publist"
	"go.yaml.in/yaml/v3"
)

// Option is something the program that starts the daemon gives it.
type Option func(*Control)

// WithProduct says which program and version this is: in the status and in
// the User-Agent of HTTP requests.
func WithProduct(name, version string) Option {
	return func(k *Control) { k.product, k.version = name, version }
}

// Extension is a part of the control API that belongs to the program, not
// to the client (updating itself).
type Extension interface {
	// Run works until ctx ends (while Sample runs).
	Run(ctx context.Context)
	// Routes adds the extension's paths to the control API.
	Routes(mux *http.ServeMux)
}

// WithExtension adds an extension; attach is called once the control is
// complete.
func WithExtension(attach func(*Control) Extension) Option {
	return func(k *Control) { k.attach = append(k.attach, attach) }
}

func (k *Control) userAgent() string { return k.product + "/" + k.version }

// PublicList is the list of public services in use and what is known of
// them.
func (k *Control) PublicList() *publist.Updater { return k.rendezvous.list }

// UpdateSettings reads the settings of the program's updates, which the
// configuration file keeps for it, into v; without any, v stays as it is.
func (k *Control) UpdateSettings(v any) error {
	k.mu.Lock()
	node := k.file.Update
	k.mu.Unlock()
	if node.Kind == 0 {
		return nil
	}
	return node.Decode(v)
}

// SaveUpdateSettings keeps v in the configuration file.
func (k *Control) SaveUpdateSettings(v any) error {
	var node yaml.Node
	if err := node.Encode(v); err != nil {
		return err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	next := *k.file
	next.Update = node
	if err := saveFile(k.path, &next); err != nil {
		return err
	}
	k.file = &next
	return nil
}

// WriteJSON, WriteError and ReadJSON answer and read a request as the
// control API does.
func WriteJSON(w http.ResponseWriter, v any) { writeJSON(w, v) }

func WriteError(w http.ResponseWriter, code int, err error) { writeErr(w, code, err) }

func ReadJSON[T any](w http.ResponseWriter, r *http.Request, dst *T) bool {
	return readOverlayJSON(w, r, dst)
}
