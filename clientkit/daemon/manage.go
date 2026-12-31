package daemon

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/FrankoonG/hy2scale/clientkit/engine"
)

// ManageUpgrade is the Upgrade token of GET /v1/manage.
const ManageUpgrade = "hy2scale-manage"

// manage turns the request into the management stream of the node at
// ?path= (a raw two-way connection after 101): the app's panel proxy
// speaks HTTP to the node's own web API over it, one stream per request.
func (k *Control) manage(w http.ResponseWriter, r *http.Request) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), ManageUpgrade) {
		http.Error(w, "upgrade to "+ManageUpgrade+" required", http.StatusUpgradeRequired)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "connection cannot be taken over", http.StatusInternalServerError)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	up, err := k.c.Engine().DialManagement(ctx, r.URL.Query().Get("path"))
	if err != nil {
		code := http.StatusBadGateway
		if errors.Is(err, engine.ErrManageRestricted) {
			code = http.StatusForbidden
		}
		http.Error(w, err.Error(), code)
		return
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		up.Close()
		return
	}
	conn.SetDeadline(time.Time{})
	rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: " + ManageUpgrade + "\r\n\r\n")
	if err := rw.Flush(); err != nil {
		conn.Close()
		up.Close()
		return
	}
	go func() {
		defer up.Close()
		defer conn.Close()
		// bytes the server read ahead of the switch belong to the stream
		if n := rw.Reader.Buffered(); n > 0 {
			b, _ := rw.Reader.Peek(n)
			if _, err := up.Write(b); err != nil {
				return
			}
		}
		done := make(chan struct{})
		go func() { io.Copy(conn, up); conn.Close(); close(done) }()
		io.Copy(up, conn)
		up.Close()
		<-done
	}()
}
