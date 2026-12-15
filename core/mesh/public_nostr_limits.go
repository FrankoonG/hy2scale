package mesh

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"
)

const (
	nostrInfoLimit   = 64 << 10
	nostrInfoTimeout = 2 * time.Second
	nostrInfoTTL     = 12 * time.Hour // relay limits change rarely: not probed before every connection
)

var ErrNostrRelayLimit = errors.New("nostr relay advertised a limit")

type nostrLimits struct {
	Message          *int `json:"max_message_length"`
	Subscriptions    *int `json:"max_subscriptions"`
	SubID            *int `json:"max_subid_length"`
	Tags             *int `json:"max_event_tags"`
	Content          *int `json:"max_content_length"`
	PoW              int  `json:"min_pow_difficulty"`
	Auth             bool `json:"auth_required"`
	Payment          bool `json:"payment_required"`
	RestrictedWrites bool `json:"restricted_writes"`
}

func nostrExceeds(size int, bound *int) bool {
	return bound != nil && *bound >= 0 && size > *bound
}

func nostrLimitError(field string) error {
	return fmt.Errorf("%w: %s", ErrNostrRelayLimit, field)
}

func (limits nostrLimits) subscribe() (string, error) {
	switch {
	case limits.Auth:
		return "", nostrLimitError("auth_required")
	case limits.Payment:
		return "", nostrLimitError("payment_required")
	case nostrExceeds(1, limits.Subscriptions):
		return "", nostrLimitError("max_subscriptions")
	case nostrExceeds(1, limits.SubID):
		return "", nostrLimitError("max_subid_length")
	}
	id := nostrSubID()
	if nostrExceeds(len(id), limits.SubID) {
		id = id[:*limits.SubID]
	}
	return id, nil
}

func (limits nostrLimits) publish(tags, content int) error {
	switch {
	case nostrExceeds(tags, limits.Tags):
		return nostrLimitError("max_event_tags")
	case nostrExceeds(content, limits.Content):
		return nostrLimitError("max_content_length")
	case limits.PoW > 0:
		return nostrLimitError("min_pow_difficulty")
	case limits.RestrictedWrites:
		return nostrLimitError("restricted_writes")
	default:
		return nil
	}
}

type nostrInfo struct {
	url     url.URL
	gate    chan struct{}
	limits  nostrLimits
	expires time.Time
}

func newNostrInfo(endpoint url.URL) *nostrInfo {
	if endpoint.Scheme == "wss" {
		endpoint.Scheme = "https"
	} else {
		endpoint.Scheme = "http"
	}
	return &nostrInfo{url: endpoint, gate: make(chan struct{}, 1)}
}

func (lane *NostrLane) relayLimits(ctx context.Context) (nostrLimits, error) {
	info := lane.info
	if info == nil {
		return nostrLimits{}, nil
	}
	select {
	case info.gate <- struct{}{}:
		defer func() { <-info.gate }()
	case <-ctx.Done():
		return nostrLimits{}, ctx.Err()
	}
	if err := lane.cooldown(); err != nil {
		return nostrLimits{}, err
	}
	if time.Now().Before(info.expires) {
		return info.limits, ctx.Err()
	}
	limits, fetchErr := info.fetch(ctx)
	if errors.Is(fetchErr, ErrNostrRateLimited) {
		return nostrLimits{}, lane.rateLimited()
	}
	if err := ctx.Err(); err != nil {
		return nostrLimits{}, err
	}
	if fetchErr != nil {
		limits = nostrLimits{}
	}
	info.limits, info.expires = limits, time.Now().Add(nostrInfoTTL)
	return limits, nil
}

var nostrInfoClient = &http.Client{
	Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			return dialPublicTCP(ctx, host, port)
		},
		MaxResponseHeaderBytes: nostrInfoLimit,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
	},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func (info *nostrInfo) fetch(ctx context.Context) (nostrLimits, error) {
	ctx, cancel := context.WithTimeout(ctx, nostrInfoTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, info.url.String(), nil)
	if err != nil {
		return nostrLimits{}, err
	}
	request.Header.Set("Accept", "application/nostr+json")
	response, err := nostrInfoClient.Do(request)
	if err != nil {
		return nostrLimits{}, err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusTooManyRequests {
		return nostrLimits{}, ErrNostrRateLimited
	}
	if response.StatusCode != http.StatusOK {
		return nostrLimits{}, nil
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, nostrInfoLimit+1))
	if err != nil {
		return nostrLimits{}, err
	}
	if len(body) > nostrInfoLimit {
		return nostrLimits{}, errors.New("nostr relay information exceeds limit")
	}
	var document struct {
		Limits nostrLimits `json:"limitation"`
	}
	if err := json.Unmarshal(body, &document); err != nil {
		return nostrLimits{}, err
	}
	return document.Limits, nil
}
