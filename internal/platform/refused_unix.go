//go:build !windows

package platform

import (
	"errors"
	"syscall"
)

// TimedRefusal reports that a connection was refused at once by the far host,
// so the time it took is a real round trip.
func TimedRefusal(err error) bool { return errors.Is(err, syscall.ECONNREFUSED) }
