package cloud

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dihedron/devstack-mcp-server/internal/config"
	"github.com/dihedron/devstack-mcp-server/test/fakecloud"
)

// options writes a policy file and a clouds.yaml that point to the fake cloud.
func options(t *testing.T, fake *fakecloud.Cloud, password string) config.Options {
	t.Helper()
	dir := t.TempDir()
	clouds := fmt.Sprintf(`
clouds:
  fake:
    auth:
      auth_url: %s
      username: %s
      password: %s
      user_domain_name: %s
      project_name: %s
    region_name: %s
`, fake.AuthURL(), fakecloud.DefaultUser, password, fakecloud.DefaultDomain, fakecloud.DefaultProject, fakecloud.DefaultRegion)
	cloudsPath := filepath.Join(dir, "clouds.yaml")
	if err := os.WriteFile(cloudsPath, []byte(clouds), 0o600); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "config.yaml")
	// the fake speaks plain http, which the policy file must allow explicitly
	policy := "cloud: fake\nclouds_file: " + cloudsPath + "\nallow_insecure_tls: true\n"
	if err := os.WriteFile(configPath, []byte(policy), 0o600); err != nil {
		t.Fatal(err)
	}
	return config.Options{Config: configPath}
}

func TestCheckReportsTheCloud(t *testing.T) {
	fake := fakecloud.New(t)
	var out bytes.Buffer
	if err := (&Check{Options: options(t, fake, fakecloud.DefaultPassword), out: &out}).Execute(nil); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"alice", "demo", "compute", "network", "image", "instances", "3/10", "cores", "6/20", "RAM", "12288/51200"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output does not mention %q:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), fakecloud.DefaultPassword) || strings.Contains(out.String(), "fake-token") {
		t.Errorf("check leaks a credential or a token:\n%s", out.String())
	}
	if fake.MutatingCalls() != 0 {
		t.Error("check must not change anything")
	}
}

func TestCheckFailsWhenAServiceFails(t *testing.T) {
	fake := fakecloud.New(t)
	fake.FailPath("/image/", 503)
	var out bytes.Buffer
	err := (&Check{Options: options(t, fake, fakecloud.DefaultPassword), out: &out}).Execute(nil)
	if err == nil {
		t.Fatal("a failing service must fail the check")
	}
	if !strings.Contains(out.String(), "image") || !strings.Contains(out.String(), "compute") {
		t.Errorf("the report must still list every service:\n%s", out.String())
	}
}

func TestCheckFailsOnBadCredentials(t *testing.T) {
	fake := fakecloud.New(t)
	err := (&Check{Options: options(t, fake, "not-the-password"), out: &bytes.Buffer{}}).Execute(nil)
	if err == nil || !strings.Contains(err.Error(), "cloud_auth_failed") {
		t.Fatalf("expected cloud_auth_failed, got %v", err)
	}
	if strings.Contains(err.Error(), "not-the-password") {
		t.Error("the error leaks the password")
	}
}

func TestCheckFailsWhenTheCloudIsDown(t *testing.T) {
	fake := fakecloud.New(t)
	opts := options(t, fake, fakecloud.DefaultPassword)
	fake.Server.Close()
	err := (&Check{Options: opts, out: &bytes.Buffer{}}).Execute(nil)
	if err == nil || !strings.Contains(err.Error(), "cloud_unavailable") {
		t.Fatalf("expected cloud_unavailable, got %v", err)
	}
}

func TestCheckRejectsBadConfiguration(t *testing.T) {
	err := (&Check{Options: config.Options{Config: filepath.Join(t.TempDir(), "missing.yaml")}, out: &bytes.Buffer{}}).Execute(nil)
	if err == nil {
		t.Fatal("expected an error")
	}
}
