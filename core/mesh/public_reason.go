package mesh

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"time"
)

// reasonSpacing: reasons that keep changing are logged this far apart.
const reasonSpacing = 5 * time.Minute

type laneTold struct {
	reason string
	at     time.Time
}

// laneReason names why a relay connection failed. Before the relay accepted
// it, that is the network's error (addresses, TLS, the HTTP status); after
// that only the kind of it: a relay's own words may repeat what this device
// asked for.
func laneReason(err error, connected bool) string {
	for _, known := range []error{ErrNostrRateLimited, ErrNostrAuthRequired, ErrNostrRejected, ErrNostrRelayClosed, errWSPingTimeout} {
		if errors.Is(err, known) {
			return known.Error()
		}
	}
	var network net.Error
	switch {
	case !connected:
		return err.Error()
	case errors.Is(err, context.DeadlineExceeded) || errors.As(err, &network) && network.Timeout():
		return "no answer to the subscription"
	}
	return "connection lost before the subscription"
}

// noteReason logs why a public service is not reached, once per reason, and
// that it is again ("").
func (public *publicTransport) noteReason(endpoint PublicEndpoint, reason string, now time.Time) {
	public.mu.Lock()
	told, known := public.told[endpoint.ID]
	if reason == "" {
		delete(public.told, endpoint.ID)
	} else if !known || told.reason != reason && now.Sub(told.at) >= reasonSpacing {
		if public.told == nil {
			public.told = make(map[string]laneTold)
		}
		public.told[endpoint.ID] = laneTold{reason, now}
	} else {
		known, reason = false, ""
	}
	public.mu.Unlock()
	service := string(endpoint.Kind)
	if host := publicEndpointHost(endpoint); host != "" {
		service += " " + host
	}
	switch {
	case reason != "":
		slog.Info("public service not reached", "service", service, "reason", reason[:min(len(reason), 300)])
	case known:
		slog.Info("public service reached again", "service", service)
	}
}

// inUseAtAll: this device uses some relay or the DHT now.
func (public *publicTransport) inUseAtAll() bool {
	public.mu.Lock()
	defer public.mu.Unlock()
	return len(public.hubs) != 0 || public.directory.Load() != nil
}
