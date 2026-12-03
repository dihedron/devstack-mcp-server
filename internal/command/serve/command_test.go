package serve

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/dihedron/devstack-mcp-server/internal/config"
)

// serve must refuse to start on a configuration that does not validate: the
// failure is at start-up, not at the first tool call.
func TestExecuteRejectsBadConfiguration(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(bad, []byte("cloud: mycloud\nbogus: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tests := map[string]config.Options{
		"no configuration file": {Config: filepath.Join(dir, "missing.yaml")},
		"bad configuration":     {Config: bad},
	}
	for name, opts := range tests {
		t.Run(name, func(t *testing.T) {
			if err := (&Serve{Options: opts}).Execute(nil); err == nil {
				t.Error("expected an error")
			}
		})
	}
}
