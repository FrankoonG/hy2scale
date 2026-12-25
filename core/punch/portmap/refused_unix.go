//go:build !windows

package portmap

import (
	"errors"
	"syscall"
)

func isRefusedErrno(err error) bool { return errors.Is(err, syscall.ECONNREFUSED) }
