//go:build linux

package serve

import (
	"net"
	"os"
	"syscall"
	"testing"
)

// SV-2 and SV-4: the caller is whoever is at the other end of a Unix socket.
func TestPeerUID(t *testing.T) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	a, b := os.NewFile(uintptr(fds[0]), "a"), os.NewFile(uintptr(fds[1]), "b")
	defer func() { _ = a.Close() }()
	defer func() { _ = b.Close() }()
	if uid, err := peerUID(a); err != nil || int(uid) != os.Getuid() {
		t.Errorf("got %d %v", uid, err)
	}

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	defer func() { _ = w.Close() }()
	if _, err := peerUID(r); err == nil {
		t.Error("a pipe was accepted")
	}

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	conn, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	file, err := conn.(*net.TCPConn).File()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	if _, err := peerUID(file); err == nil {
		t.Error("a TCP socket was accepted")
	}
}
