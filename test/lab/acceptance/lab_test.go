//go:build lab

// Package acceptance runs the real server binary, over MCP on stdio, against
// the DevStack of test/lab (.specs/devstack-mcp-server-lab.md). Run it with
// "test/lab/lab.sh test".
package acceptance

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/client/transport"
	"github.com/mark3labs/mcp-go/mcp"
)

// lab is what the tests know about the lab, from its state directory only:
// they never read the user's clouds.yaml.
var lab struct {
	state, binary, config string
	env                   struct {
		Devstack  struct{ IP string }
		SSH       struct{ User, Key string }
		Openstack struct {
			Cirros string `json:"cirros_image"`
			Ubuntu string `json:"ubuntu_image"`
		}
	}
}

// transcript is every answer and every log line of the server, searched for
// secrets at the end.
var transcript struct {
	sync.Mutex
	strings.Builder
}

func record(text string) {
	transcript.Lock()
	defer transcript.Unlock()
	transcript.WriteString(text + "\n")
}

type recorder struct{}

func (recorder) Write(p []byte) (int, error) { record(string(p)); return len(p), nil }

var _ io.Writer = recorder{}

func TestMain(m *testing.M) {
	lab.state = os.Getenv("LAB_STATE_DIR")
	data, err := os.ReadFile(filepath.Join(lab.state, "env.json"))
	if err == nil {
		err = json.Unmarshal(data, &lab.env)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "no lab (run test/lab/lab.sh test):", err)
		os.Exit(2)
	}
	lab.binary = filepath.Join(lab.state, "devstack-mcp-server")
	lab.config = filepath.Join(lab.state, "devstack-mcp-server.yaml")
	os.Exit(m.Run())
}

// ---- the server -------------------------------------------------------------

type session struct {
	t   *testing.T
	mcp *client.Client
}

func start(t *testing.T) *session {
	t.Helper()
	c, err := client.NewStdioMCPClientWithOptions(lab.binary,
		[]string{"DEVSTACK_MCP_SERVER_LOG_LEVEL=debug"},
		[]string{"serve", "--config", lab.config},
		transport.WithCommandStderrWriter(recorder{}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if _, err := c.Initialize(t.Context(), mcp.InitializeRequest{}); err != nil {
		t.Fatal(err)
	}
	return &session{t, c}
}

// call calls a tool; code is empty on success.
func (s *session) call(name string, args map[string]any) (answer map[string]any, code string) {
	s.t.Helper()
	req := mcp.CallToolRequest{}
	req.Params.Name, req.Params.Arguments = name, args
	// not t.Context: cleanups call tools after it is cancelled
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()
	res, err := s.mcp.CallTool(ctx, req)
	if err != nil {
		s.t.Fatalf("%s: %v", name, err)
	}
	var text string
	for _, c := range res.Content {
		if content, ok := c.(mcp.TextContent); ok {
			text += content.Text
		}
	}
	record(text)
	if err := json.Unmarshal([]byte(text), &answer); err != nil {
		s.t.Fatalf("%s: not a JSON object: %q", name, text)
	}
	if res.IsError {
		failure, _ := answer["error"].(map[string]any)
		code, _ = failure["code"].(string)
		s.t.Logf("%s: %s", name, text)
	}
	return answer, code
}

func (s *session) ok(name string, args map[string]any) map[string]any {
	s.t.Helper()
	answer, code := s.call(name, args)
	if code != "" {
		s.t.Fatalf("%s failed: %v", name, answer["error"])
	}
	return answer
}

func (s *session) refused(want, name string, args map[string]any) {
	s.t.Helper()
	if answer, code := s.call(name, args); code != want {
		s.t.Errorf("%s %v: code %q, want %q: %v", name, args, code, want, answer)
	}
}

// create creates a server and removes it, its address and its key at the end.
func (s *session) create(args map[string]any) map[string]any {
	s.t.Helper()
	name := "mcp-" + args["name"].(string)
	s.t.Cleanup(func() {
		s.call("delete_server", map[string]any{"server": name, "confirm_name": name, "delete_keypair": true})
		eventually(s.t, 3*time.Minute, name+" to be gone", func() error {
			if _, code := s.call("get_server", map[string]any{"server": name}); code != "not_found" {
				return fmt.Errorf("code %q", code)
			}
			return nil
		})
	})
	answer := s.ok("create_server", args)
	if answer["status"] != "ACTIVE" {
		s.t.Fatalf("%s is %v, want ACTIVE: %v", name, answer["status"], answer)
	}
	return answer
}

func generate(name string) map[string]any {
	return map[string]any{"generate": map[string]any{"name": name}}
}

// ---- the lab host, the VM and the cloud -------------------------------------

func eventually(t *testing.T, limit time.Duration, what string, check func() error) {
	t.Helper()
	deadline := time.Now().Add(limit)
	for {
		err := check()
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Errorf("waiting for %s: %v", what, err)
			return
		}
		time.Sleep(3 * time.Second)
	}
}

func run(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return string(out), fmt.Errorf("%s: %w: %s%s", name, err, out, stderr.String())
	}
	return strings.TrimSpace(string(out)), nil
}

func quote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func vmSSHArgs() []string {
	return []string{"-i", lab.env.SSH.Key, "-o", "UserKnownHostsFile=" + filepath.Join(lab.state, "known_hosts"),
		"-o", "StrictHostKeyChecking=accept-new", "-o", "BatchMode=yes", "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=10"}
}

// jump is the ProxyCommand through the DevStack VM, where the floating network
// lives.
func jump() string {
	return "ssh " + strings.Join(vmSSHArgs(), " ") + " -W %h:%p " + lab.env.SSH.User + "@" + lab.env.Devstack.IP
}

func guestSSHOptions() []string {
	return []string{"-o", "ProxyCommand=" + jump(), "-o", "StrictHostKeyChecking=no",
		"-o", "UserKnownHostsFile=/dev/null", "-o", "BatchMode=yes", "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=10"}
}

// login runs the ssh command the server returned, adding only the jump options
// (and extra, such as an identity the server does not hold).
func login(t *testing.T, answer map[string]any, extra ...string) {
	t.Helper()
	command, _ := answer["ssh_command"].(string)
	fields := strings.Fields(command)
	if len(fields) < 2 || fields[0] != "ssh" {
		t.Fatalf("no ssh_command: %v", answer)
	}
	args := slices.Concat(guestSSHOptions(), extra, fields[1:], []string{"echo", "logged-in"})
	eventually(t, 5*time.Minute, command, func() error {
		out, err := run("ssh", args...)
		if err == nil && out != "logged-in" {
			err = fmt.Errorf("unexpected output %q", out)
		}
		return err
	})
}

// openstack runs the CLI on the VM as the tenant user, or as admin.
func openstack(t *testing.T, admin bool, args ...string) (string, error) {
	t.Helper()
	script := "set +u; source /opt/stack/devstack/openrc admin admin >/dev/null 2>&1; "
	if !admin {
		password, err := os.ReadFile(filepath.Join(lab.state, "mcp-password"))
		if err != nil {
			t.Fatal(err)
		}
		script += "export OS_USERNAME=mcp OS_PASSWORD=" + quote(strings.TrimSpace(string(password))) +
			" OS_PROJECT_NAME=mcp-lab OS_TENANT_NAME=mcp-lab; unset OS_PROJECT_ID OS_TENANT_ID OS_USER_ID; "
	}
	script += "openstack"
	for _, a := range args {
		script += " " + quote(a)
	}
	return run("ssh", append(vmSSHArgs(), lab.env.SSH.User+"@"+lab.env.Devstack.IP,
		"cd /opt/stack && sudo -u stack bash -c "+quote(script))...)
}

func cloud(t *testing.T, args ...string) string {
	t.Helper()
	out, err := openstack(t, false, args...)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// inventory is what the project holds, by kind. The ports of routers, DHCP and
// metadata are the network's own.
func inventory(t *testing.T) map[string]string {
	t.Helper()
	held := map[string]string{}
	for kind, args := range map[string][]string{
		"servers":      {"server", "list", "-c", "ID"},
		"keypairs":     {"keypair", "list", "-c", "Name"},
		"floating ips": {"floating", "ip", "list", "-c", "ID"},
		"volumes":      {"volume", "list", "-c", "ID"},
		"ports":        {"port", "list", "-c", "ID", "-c", "device_owner", "--long"},
	} {
		lines := strings.Split(cloud(t, append(args, "-f", "value")...), "\n")
		if kind == "ports" {
			lines = slices.DeleteFunc(lines, func(l string) bool { return strings.Contains(l, "network:") })
		}
		slices.Sort(lines)
		held[kind] = strings.TrimSpace(strings.Join(lines, "\n"))
	}
	return held
}

// unchanged fails the test if it leaves anything behind (L-10). Call it first:
// cleanups run last in, first out.
func unchanged(t *testing.T) {
	t.Helper()
	before := inventory(t)
	t.Cleanup(func() {
		eventually(t, 2*time.Minute, "the project to be as before", func() error {
			if after := inventory(t); !maps.Equal(before, after) {
				return fmt.Errorf("before %q, after %q", before, after)
			}
			return nil
		})
	})
}

func auditLines(t *testing.T) int {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(lab.state, "audit", "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	return strings.Count(string(data), "\n")
}
