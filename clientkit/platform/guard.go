package platform

import "net/netip"

// CaptureGuard restricts egress to the destinations routed into a Tun.
// SyncCaptureGuard reconciles the complete set, including an empty set. A
// failed update must not voluntarily discard protection for the previous set.
// RemoveCaptureGuard is idempotent and may follow a failed first sync.
type CaptureGuard interface {
	SyncCaptureGuard(Tun, []netip.Prefix) error
	RemoveCaptureGuard(Tun) error
}
