//go:build !linux

package mesh

// readHostRoutes: elsewhere the interfaces' prefixes stand for the host's
// networks (a gateway sits inside one of them).
func readHostRoutes(*ExitHost) error { return nil }
