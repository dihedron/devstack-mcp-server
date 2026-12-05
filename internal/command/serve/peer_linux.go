package serve

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// peerUID is the user at the other end of f, which must be a Unix socket: the
// kernel says it, so the caller cannot choose it.
func peerUID(f *os.File) (uint32, error) {
	fd := int(f.Fd()) //nolint:gosec // G115: a file descriptor fits an int
	address, err := syscall.Getsockname(fd)
	if err != nil {
		return 0, fmt.Errorf("standard input is not a socket: %w", err)
	}
	if _, unix := address.(*syscall.SockaddrUnix); !unix {
		return 0, errors.New("standard input is not a Unix socket")
	}
	credentials, err := syscall.GetsockoptUcred(fd, syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	if err != nil {
		return 0, fmt.Errorf("reading the caller's credentials: %w", err)
	}
	return credentials.Uid, nil
}
