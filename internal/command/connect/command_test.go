package connect

import (
	"bytes"
	"io"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// SV-1: what goes in comes out of the socket and back, for two callers at once,
// and the answers still arrive after the input has ended.
func TestBridge(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				data, _ := io.ReadAll(conn) // answers only after the end of the input
				_, _ = conn.Write(bytes.ToUpper(data))
				_ = conn.Close()
			}()
		}
	}()

	var callers sync.WaitGroup
	for _, said := range []string{"one\n", "two\n"} {
		callers.Go(func() {
			var out bytes.Buffer
			if err := bridge(path, strings.NewReader(said), &out); err != nil || out.String() != strings.ToUpper(said) {
				t.Errorf("got %q %v", out.String(), err)
			}
		})
	}
	callers.Wait()

	if err := bridge(path+".absent", strings.NewReader(""), io.Discard); err == nil {
		t.Error("no error without a server")
	}
}
