# hysteria core v2.14.0, as used by hy2scale

Source: `github.com/apernet/hysteria/core/v2` v2.14.0 (MIT, see LICENSE.md),
unchanged except for:

- `internal/congestion/bbr/bbr_sender.go`: quiche's
  `probe_rtt_skipped_if_similar_rtt`. When min_rtt expires on a connection
  that was app-limited since min_rtt was last set and whose RTT stayed within
  12.5% of it, min_rtt is extended instead of entering PROBE_RTT. Without it
  an interactive connection (low, steady traffic) enters PROBE_RTT every 10 s
  and sends at the minimum window for at least 200 ms, which shows as latency
  spikes on bursts. Saturating senders are not app-limited and still probe.
  Marked `hy2scale` in the source.

Modules using `github.com/FrankoonG/hy2scale/core` get this only with the same
`replace github.com/apernet/hysteria/core/v2 => …` in their own go.mod.

`core/congestion` holds a second copy of `internal/congestion` (bbr, brutal,
common) with the same change, for the QUIC connections core opens itself
(member links). Apply any change to both.
