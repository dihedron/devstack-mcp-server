package main

import (
	"bufio"
	"bytes"
	"context"
	json "encoding/json/v2"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/dihedron/devstack-mcp-server/test/fakecloud"
)

// TestMain lets the test binary act as the real program when it re-runs itself.
func TestMain(m *testing.M) {
	if os.Getenv("DEVSTACK_MCP_SERVER_TEST_RUN_MAIN") == "1" {
		os.Args = []string{"devstack-mcp-server", "serve"}
		os.Exit(run())
	}
	os.Exit(m.Run())
}

// TestServeOverStdio runs the program as an MCP client does: the handshake and
// the tool list over stdio, only JSON on stdout, and a clean stop on SIGTERM.
func TestServeOverStdio(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	fake := fakecloud.New(t)
	fake.AddImage(fakecloud.Image{ID: "img-1", Name: "ubuntu-24.04", Status: "active"})
	fake.AddFlavor(fakecloud.Flavor{ID: "f-1", Name: "m1.small", VCPUs: 1, RAMMB: 2048, DiskGB: 20})
	fake.AddNetwork(fakecloud.Network{ID: "net-1", Name: "private", CIDRs: []string{"10.0.0.0/24"}})

	dir := t.TempDir()
	cloudsPath := filepath.Join(dir, "clouds.yaml")
	configPath := filepath.Join(dir, "config.yaml")
	auditPath := filepath.Join(dir, "state", "audit.jsonl")
	if err := os.WriteFile(cloudsPath, []byte("clouds:\n  test:\n    auth:\n      auth_url: "+fake.AuthURL()+"\n      username: "+fakecloud.DefaultUser+"\n      password: "+fakecloud.DefaultPassword+"\n      user_domain_name: "+fakecloud.DefaultDomain+"\n      project_name: "+fakecloud.DefaultProject+"\n    region_name: "+fakecloud.DefaultRegion+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	policy := "cloud: test\nallow_insecure_tls: true\nclouds_file: " + cloudsPath + "\n" +
		"defaults:\n  image: ubuntu-24.04\n  flavor: m1.small\n  network: private\n  security_group: mcp-ssh\n  key_directory: " + filepath.Join(dir, "keys") + "\n" +
		"images:\n  ubuntu-24.04: {ssh_user: ubuntu}\n" +
		"features:\n  server.create: true\n  server.delete: true\n  keypair.create: true\n  keypair.delete: true\n" +
		"policy:\n  ssh_source_cidrs: [\"10.0.0.0/8\"]\n" +
		"audit:\n  file: " + auditPath + "\n"
	if err := os.WriteFile(configPath, []byte(policy), 0o600); err != nil {
		t.Fatal(err)
	}

	cmd := exec.CommandContext(ctx, os.Args[0])
	cmd.Env = append(os.Environ(),
		"DEVSTACK_MCP_SERVER_TEST_RUN_MAIN=1",
		"DEVSTACK_MCP_CONFIG="+configPath,
	)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	responses := bufio.NewScanner(stdout)
	responses.Buffer(nil, 1024*1024)

	call := func(request string) string {
		t.Helper()
		if _, err := io.WriteString(stdin, request+"\n"); err != nil {
			t.Fatal(err)
		}
		if !responses.Scan() {
			t.Fatalf("no response to %s: %v; stderr: %s", request, responses.Err(), stderr.String())
		}
		var message map[string]any
		if err := json.Unmarshal(responses.Bytes(), &message); err != nil {
			t.Fatalf("stdout is not JSON: %q: %v", responses.Text(), err)
		}
		return responses.Text()
	}

	call(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"0"}}}`)
	tools := call(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	if !strings.Contains(tools, fmt.Sprintf("%q", "tools")) {
		t.Errorf("tools/list did not return a tool list: %s", tools)
	}

	for _, name := range []string{"list_images", "list_servers", "get_quota", "get_ansible_inventory"} {
		if !strings.Contains(tools, fmt.Sprintf("%q", name)) {
			t.Errorf("tools/list does not offer %s: %s", name, tools)
		}
	}
	// a real call, through the whole stack, to the fake cloud
	images := call(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_images","arguments":{}}}`)
	if !strings.Contains(images, "ubuntu-24.04") {
		t.Errorf("list_images did not return the seeded image: %s", images)
	}

	// a whole life of a VM through the real binary: create, look, delete
	created := call(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"create_server","arguments":{"name":"web","key":{"generate":{"name":"web-key"}}}}}`)
	if !strings.Contains(created, `ACTIVE`) || !strings.Contains(created, "ubuntu@10.0.0.") || strings.Contains(created, "isError\":true") {
		t.Errorf("create_server: %s", created)
	}
	deleted := call(`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"delete_server","arguments":{"server":"web","confirm_name":"mcp-web","delete_keypair":true}}}`)
	if !strings.Contains(deleted, `deleted`) || strings.Contains(deleted, "isError\":true") {
		t.Errorf("delete_server: %s", deleted)
	}
	audit, err := os.ReadFile(auditPath)
	if err != nil || strings.Count(string(audit), "\n") != 2 {
		t.Errorf("the audit log should hold the two mutations: %v %q", err, audit)
	}

	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Errorf("SIGTERM is a normal stop, got: %v; stderr: %s", err, stderr.String())
	}
}
