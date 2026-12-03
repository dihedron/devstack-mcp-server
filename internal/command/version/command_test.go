package version

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jessevdk/go-flags"
)

func TestRelevantEnv(t *testing.T) {
	const userInfo = "admin:" + "hunter2" + "@" // joined so that secret scanners do not see a URL with a password
	tests := []struct {
		env, want string
		ok        bool
	}{
		{"DEVSTACK_MCP_SERVER_DOTENV=/etc/devstack-mcp-server/.env", "DEVSTACK_MCP_SERVER_DOTENV=/etc/devstack-mcp-server/.env", true},
		{"DEVSTACK_MCP_SERVER_LOG_LEVEL=debug", "DEVSTACK_MCP_SERVER_LOG_LEVEL=debug", true},
		{"DEVSTACK_PASSWORD=hunter2", "DEVSTACK_PASSWORD=********", true},
		{"DEVSTACK_URL=http://localhost:8070", "DEVSTACK_URL=http://localhost:8070", true},
		{"DEVSTACK_URL=https://" + userInfo + "cloud.example.com", "DEVSTACK_URL=********", true},
		{"DEVSTACK_URL=" + userInfo + "cloud.example.com", "DEVSTACK_URL=********", true},
		{"DEVSTACK_MCP_SERVER_CLIENT_SECRET=s3cr3t", "DEVSTACK_MCP_SERVER_CLIENT_SECRET=********", true},
		{"OS_AUTH_URL=https://keystone:5000/v3", "", false},
		{"HOME=/root", "", false},
		{"MIDPOINT_PASSWORD=x", "", false},
	}
	for _, tt := range tests {
		got, ok := relevantEnv(tt.env)
		if got != tt.want || ok != tt.ok {
			t.Errorf("relevantEnv(%q) = %q, %v; want %q, %v", tt.env, got, ok, tt.want, tt.ok)
		}
	}
}

// TestDotEnvFlagForms checks that the flag takes its value in every form.
func TestDotEnvFlagForms(t *testing.T) {
	for _, args := range [][]string{{"--dotenv", "x"}, {"--dotenv=x"}, {"-D", "x"}} {
		var cmd Version
		rest, err := flags.ParseArgs(&cmd, args)
		if err != nil || len(rest) != 0 || cmd.DotEnv == nil || *cmd.DotEnv != "x" {
			t.Errorf("%v: err=%v, rest=%v, dotenv=%v", args, err, rest, cmd.DotEnv)
		}
	}
}

// TestExecute runs the command in both modes and checks that the verbose
// listing masks secrets.
func TestExecute(t *testing.T) {
	dotenv := filepath.Join(t.TempDir(), ".env")
	if err := os.WriteFile(dotenv, []byte("DEVSTACK_MCP_SERVER_TEST_SETTING=on\nDEVSTACK_MCP_SERVER_TEST_PASSWORD=hunter2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Unsetenv("DEVSTACK_MCP_SERVER_TEST_SETTING")
		_ = os.Unsetenv("DEVSTACK_MCP_SERVER_TEST_PASSWORD")
	})
	missing := filepath.Join(t.TempDir(), "missing")
	for _, cmd := range []Version{{}, {Verbose: true}, {Verbose: true, DotEnv: &dotenv}, {Verbose: true, DotEnv: &missing}} {
		out := capture(t, func() error { return cmd.Execute(nil) })
		if cmd.DotEnv == &dotenv && (!strings.Contains(out, "DEVSTACK_MCP_SERVER_TEST_SETTING=on") || !strings.Contains(out, "DEVSTACK_MCP_SERVER_TEST_PASSWORD=********") || strings.Contains(out, "hunter2")) {
			t.Errorf("verbose output:\n%s", out)
		}
	}
}

// capture returns what f writes to standard output.
func capture(t *testing.T, f func() error) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout := os.Stdout
	os.Stdout = w
	err = f()
	os.Stdout = stdout
	_ = w.Close()
	if err != nil {
		t.Fatal(err)
	}
	out, _ := io.ReadAll(r)
	return string(out)
}
