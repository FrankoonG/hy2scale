# hysteria core v2.14.0, as used by hy2scale

Source: `github.com/apernet/hysteria/core/v2` v2.14.0 (MIT, see LICENSE.md),
unchanged except for the changes below. Each is marked `hy2scale` in the
source; on an upstream bump, diff the new release against this tree and
carry each one over as described.

- `internal/congestion/bbr/bbr_sender.go`: quiche's
  `probe_rtt_skipped_if_similar_rtt`. When min_rtt expires on a connection
  that was app-limited since min_rtt was last set and whose RTT stayed within
  12.5% of it, min_rtt is extended instead of entering PROBE_RTT. Without it
  an interactive connection (low, steady traffic) enters PROBE_RTT every 10 s
  and sends at the minimum window for at least 200 ms, which shows as latency
  spikes on bursts. Saturating senders are not app-limited and still probe.
  Re-applying: the two `bbrSender` fields `minRttSinceLastProbeRtt` and
  `appLimitedSinceLastProbeRtt` (updated on every RTT sample, cleared whenever
  min_rtt's timestamp is reset: a new or extended min_rtt, or the end of
  PROBE_RTT), `shouldExtendMinRttExpiry`, and its
  check where min_rtt expiry decides on PROBE_RTT. Drop it if upstream adopts
  the same behaviour.

- `client/client.go`: a flow past the server's concurrent stream limit waits
  for a free stream instead of failing. `openStream` falls back to
  `OpenStreamSync` with a 10 s timeout when `OpenStream` reports the limit, and
  `streamLimitReached` replaces stock `nonPermanentErrors` /
  `wrapIfConnectionClosed`'s match: quic-go returns `*StreamLimitReachedError`
  (a pointer) while stock hysteria matched the value, so its "not permanent"
  case never applied. hy2scale's servers allow 1024 concurrent incoming
  streams (stock hysteria's, so a client cannot count a node's limit), and a
  peer link carries all of a peer's relay flows: without the wait, a busy
  link would fail new flows at that limit. Re-applying: the fallback in
  `openStream` and the `streamLimitReached` helper, used by
  `wrapIfConnectionClosed`; check first whether upstream fixed the
  pointer/value match, and keep only the wait if so.

Modules using `github.com/FrankoonG/hy2scale/core` get these only with the
same `replace github.com/apernet/hysteria/core/v2 => …` in their own go.mod.

`core/congestion` holds a second copy of `internal/congestion` (bbr, brutal,
common) with the same BBR change, for the QUIC connections core opens itself
(member links). Apply any congestion change to both.
