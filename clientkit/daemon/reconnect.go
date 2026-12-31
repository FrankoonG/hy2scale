package daemon

import (
	"context"
	"log"
	"time"

	"github.com/FrankoonG/hy2scale/clientkit/client"
)

const (
	retryFirst = 2 * time.Second
	retryMax   = time.Minute
)

// keepConnected retries capture while the configuration has it on and the
// last attempt failed. A start can fail on what clears by itself (state a
// previous instance left behind, an uplink not up yet); without a retry
// the service would stay in error until the switch is toggled.
func (k *Control) keepConnected(ctx context.Context) {
	delay := retryFirst
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		state, tried := k.retryConnect()
		switch {
		case !tried:
			delay = retryFirst
		case state.State == client.StateError:
			delay = min(delay*2, retryMax)
		default:
			log.Printf("connect: recovered")
			delay = retryFirst
		}
	}
}

// retryConnect connects when the switch is on and the client is in error,
// deciding under the same locks as the switch itself.
func (k *Control) retryConnect() (client.State, bool) {
	k.overlay.mu.Lock()
	defer k.overlay.mu.Unlock()
	k.mu.Lock()
	want := k.file.Connect
	k.mu.Unlock()
	if !want || k.c.State().State != client.StateError {
		return client.State{}, false
	}
	state, _ := k.setCapture(true)
	if state.State == client.StateOn || state.State == client.StateConnecting {
		k.setOverlayOnline(true)
	}
	return state, true
}
