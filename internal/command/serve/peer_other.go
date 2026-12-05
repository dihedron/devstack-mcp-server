//go:build !linux

package serve

import (
	"errors"
	"os"
)

func peerUID(*os.File) (uint32, error) {
	return 0, errors.New("running as a service is supported on Linux only")
}
