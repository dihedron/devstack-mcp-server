package config

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dihedron/devstack-mcp-server/internal/config"
)

const (
	canary = "canary-password-0e5d"
	clouds = `
clouds:
  mycloud:
    auth:
      auth_url: https://keystone.example.com:5000/v3
      username: alice
      password: ` + canary + `
      project_name: demo
`
)

func files(t *testing.T, policy string) config.Options {
	t.Helper()
	dir := t.TempDir()
	cloudsPath := filepath.Join(dir, "clouds.yaml")
	if err := os.WriteFile(cloudsPath, []byte(clouds), 0o600); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(configPath, []byte("clouds_file: "+cloudsPath+"\n"+policy), 0o600); err != nil {
		t.Fatal(err)
	}
	return config.Options{Config: configPath}
}

func TestCheckReportsAGoodConfiguration(t *testing.T) {
	var out bytes.Buffer
	cmd := &Check{Options: files(t, "cloud: mycloud\n"), out: &out}
	if err := cmd.Execute(nil); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"mycloud", "https://keystone.example.com:5000/v3", "ok"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output does not mention %q:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), canary) {
		t.Error("check leaks a credential")
	}
}

func TestCheckListsEveryProblem(t *testing.T) {
	var out bytes.Buffer
	cmd := &Check{Options: files(t, "cloud: mycloud\nbogus: 1\npolicy:\n  max_servers: -1\n"), out: &out}
	err := cmd.Execute(nil)
	if err == nil {
		t.Fatal("expected an error")
	}
	for _, want := range []string{"bogus", "max_servers"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not mention %q: %v", want, err)
		}
	}
}

func TestCheckRefusesReadableCredentials(t *testing.T) {
	opts := files(t, "cloud: mycloud\n")
	cloudsPath := filepath.Join(filepath.Dir(opts.Config), "clouds.yaml")
	if err := os.Chmod(cloudsPath, 0o644); err != nil {
		t.Fatal(err)
	}
	err := (&Check{Options: opts, out: &bytes.Buffer{}}).Execute(nil)
	if err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Errorf("expected the chmod hint, got %v", err)
	}
}

func TestShowMasksSecrets(t *testing.T) {
	var out bytes.Buffer
	if err := (&Show{Options: files(t, "cloud: mycloud\n"), out: &out}).Execute(nil); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), canary) {
		t.Errorf("show leaks a credential:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "********") || !strings.Contains(out.String(), "alice") {
		t.Errorf("show should print the settings and mask the secrets:\n%s", out.String())
	}
}
