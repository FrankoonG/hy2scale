//go:build !linux

package app

import (
	"errors"
	"os"

	"github.com/FrankoonG/hy2scale/core/mesh"
)

func openMeshTUN(string, int, mesh.NetworkView) (*os.File, error) {
	return nil, errors.New("not supported on this platform")
}
