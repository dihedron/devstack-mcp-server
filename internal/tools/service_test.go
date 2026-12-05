package tools

import (
	"strings"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
)

// SV-3 and SV-4: as a service.
func TestService(t *testing.T) {
	uid := uint32(0) // root's uid is a caller like any other: it must be written
	e := newServiceEnv(t, nil, &uid)

	listed, err := e.mcp.ListTools(t.Context(), mcp.ListToolsRequest{})
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range listed.Tools {
		if tool.Name == "create_keypair" {
			t.Error("create_keypair is offered")
		}
	}
	for name, call := range map[string]result{
		"key.generate":    e.call("create_server", map[string]any{"name": "mcp-a", "key": map[string]any{"generate": map[string]any{"name": "k"}}}),
		"public_key_path": e.call("import_keypair", map[string]any{"name": "k", "public_key_path": "/etc/passwd"}),
	} {
		if call.errorCode() != "invalid_argument" || !strings.Contains(call.Text, "service") {
			t.Errorf("%s: %s", name, call)
		}
	}

	e.ok("import_keypair", map[string]any{"name": "mine", "public_key": publicKeyLine(t, "ed25519", 0)})
	lines := auditLines(t, e.auditPath)
	if len(lines) != 1 || lines[0]["caller_uid"] != float64(0) {
		t.Errorf("audit: %v", lines)
	}
}
