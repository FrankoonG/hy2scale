package api

import (
	"bufio"
	"errors"
	"net"
	"net/http"
	"strconv"

	"github.com/FrankoonG/hy2scale/internal/app"
)

// rerouteAfter: a change made through the API reaches the live connections
// before the API answers it (app.RerouteNow, applied when the response
// starts); the response tells how many connections were moved and closed
// (X-Reroute-Moved, X-Reroute-Closed) so the UI can say so.
func (s *Server) rerouteAfter(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
			next.ServeHTTP(&rerouteWriter{ResponseWriter: w, app: s.app}, r)
		default:
			next.ServeHTTP(w, r)
		}
	})
}

type rerouteWriter struct {
	http.ResponseWriter
	app  *app.App
	done bool
}

func (w *rerouteWriter) apply(code int) {
	if w.done {
		return
	}
	w.done = true
	if code >= 300 || w.app == nil {
		return
	}
	res := w.app.RerouteNow()
	if res.Moved > 0 {
		w.Header().Set("X-Reroute-Moved", strconv.Itoa(res.Moved))
	}
	if res.Closed > 0 {
		w.Header().Set("X-Reroute-Closed", strconv.Itoa(res.Closed))
	}
}

func (w *rerouteWriter) WriteHeader(code int) {
	w.apply(code)
	w.ResponseWriter.WriteHeader(code)
}

func (w *rerouteWriter) Write(b []byte) (int, error) {
	w.apply(http.StatusOK)
	return w.ResponseWriter.Write(b)
}

func (w *rerouteWriter) Flush() {
	w.apply(http.StatusOK)
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *rerouteWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h, ok := w.ResponseWriter.(http.Hijacker); ok {
		return h.Hijack()
	}
	return nil, nil, errors.New("hijack not supported")
}

func (w *rerouteWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
