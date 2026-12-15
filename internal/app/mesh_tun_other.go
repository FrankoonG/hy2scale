//go:build !linux

package app

import (
	"errors"
	"net/netip"
	"os"

	"github.com/FrankoonG/hy2scale/core/mesh"
)

func openMeshTUN(string, int, mesh.NetworkView, []netip.Prefix) (*os.File, error) {
	return nil, errors.New("not supported on this platform")
}

func checkMeshHost(string, mesh.NetworkView, []netip.Prefix) error { return nil }
