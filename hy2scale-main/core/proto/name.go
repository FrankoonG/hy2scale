package proto

import (
	"fmt"
	"strings"
)

// Node names. A name appears as one segment of a path ("a/b"), in via
// addresses (ParseVia splits at the first "_") and before target tags
// ("#"); "name@N" is a connection hint (SplitConnHint). A leading "@" is
// left to clients for segments of their own (never a node).

// ClientSegmentPrefix starts path segments that name no node: clients use
// them for their own destinations.
const ClientSegmentPrefix = "@"

// CheckNodeName reports why name cannot be a node's name (nil = it can).
func CheckNodeName(name string) error {
	switch {
	case strings.TrimSpace(name) == "":
		return fmt.Errorf("node name is empty")
	case strings.HasPrefix(name, ClientSegmentPrefix):
		return fmt.Errorf("node name %q starts with %q", name, ClientSegmentPrefix)
	case strings.ContainsAny(name, "/_#"):
		return fmt.Errorf("node name %q contains one of / _ #", name)
	}
	return nil
}
