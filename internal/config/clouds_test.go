package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// C-1: group- or world-accessible credential files are refused.
func TestCloudsFilePermissions(t *testing.T) {
	for _, mode := range []os.FileMode{0o644, 0o640, 0o604, 0o660, 0o666} {
		t.Run(mode.String(), func(t *testing.T) {
			dir := t.TempDir()
			path := writeFile(t, dir, "clouds.yaml", validCloudsYAML, mode)
			_, err := LoadCloud(path, "mycloud", false)
			if err == nil {
				t.Fatal("expected an error")
			}
			if !strings.Contains(err.Error(), "chmod 600") || !strings.Contains(err.Error(), path) {
				t.Errorf("the error must name the file and give the chmod: %v", err)
			}
			if strings.Contains(err.Error(), canaryPassword) {
				t.Error("the error leaks a credential")
			}
		})
	}
	for _, mode := range []os.FileMode{0o600, 0o400} {
		dir := t.TempDir()
		path := writeFile(t, dir, "clouds.yaml", validCloudsYAML, mode)
		if _, err := LoadCloud(path, "mycloud", false); err != nil {
			t.Errorf("mode %v must pass: %v", mode, err)
		}
	}
}

func TestSecureYAMLPermissionsAndMerge(t *testing.T) {
	dir := t.TempDir()
	clouds := writeFile(t, dir, "clouds.yaml", `
clouds:
  mycloud:
    auth:
      auth_url: https://keystone.example.com:5000/v3
      username: alice
      project_name: demo
`, 0o600)
	secure := writeFile(t, dir, "secure.yaml", "clouds:\n  mycloud:\n    auth:\n      password: "+canaryPassword+"\n", 0o644)
	if _, err := LoadCloud(clouds, "mycloud", false); err == nil || !strings.Contains(err.Error(), secure) {
		t.Fatalf("a readable secure.yaml must be refused, got %v", err)
	}
	if err := os.Chmod(secure, 0o600); err != nil {
		t.Fatal(err)
	}
	cloud, err := LoadCloud(clouds, "mycloud", false)
	if err != nil {
		t.Fatal(err)
	}
	if cloud.Auth.Username != "alice" || string(cloud.Auth.Password) != canaryPassword {
		t.Errorf("secure.yaml was not merged over clouds.yaml: %+v", cloud.Auth)
	}
}

// C-2: TLS verification can be switched off only by the operator's flag.
func TestInsecureTLS(t *testing.T) {
	yaml := func(extra string) string {
		return "clouds:\n  mycloud:\n    auth:\n      auth_url: https://k.example.com/v3\n      username: a\n      password: p\n    " + extra + "\n"
	}
	dir := t.TempDir()
	path := writeFile(t, dir, "clouds.yaml", yaml("verify: false"), 0o600)
	if _, err := LoadCloud(path, "mycloud", false); err == nil || !strings.Contains(err.Error(), "allow_insecure_tls") {
		t.Errorf("verify: false must be refused without the flag, got %v", err)
	}
	cloud, err := LoadCloud(path, "mycloud", true)
	if err != nil || cloud.TLSVerify() {
		t.Errorf("verify: false must pass with the flag: %v", err)
	}
	path = writeFile(t, dir, "clouds.yaml", yaml("verify: true\n    cacert: /etc/ssl/ca.pem"), 0o600)
	cloud, err = LoadCloud(path, "mycloud", false)
	if err != nil || !cloud.TLSVerify() || cloud.CACert != "/etc/ssl/ca.pem" {
		t.Errorf("cacert must be honoured: %+v, %v", cloud, err)
	}
	path = writeFile(t, dir, "clouds.yaml", yaml(""), 0o600)
	if cloud, err = LoadCloud(path, "mycloud", false); err != nil || !cloud.TLSVerify() {
		t.Errorf("verification is on by default: %v", err)
	}
	if _, err := LoadCloud(path, "mycloud", true); err != nil {
		t.Errorf("the flag alone is not an error: %v", err)
	}
}

func TestCloudSelection(t *testing.T) {
	dir := t.TempDir()
	path := writeFile(t, dir, "clouds.yaml", validCloudsYAML, 0o600)
	if _, err := LoadCloud(path, "nope", false); err == nil || !strings.Contains(err.Error(), "mycloud") {
		t.Errorf("an unknown cloud must list the known ones, got %v", err)
	}
	cloud, err := LoadCloud(path, "other", false)
	if err != nil {
		t.Fatal(err)
	}
	if cloud.AuthType != "v3applicationcredential" || string(cloud.Auth.ApplicationCredentialSecret) != canarySecret {
		t.Errorf("unexpected cloud: %+v", cloud)
	}
}

func TestCloudsYAMLProblems(t *testing.T) {
	dir := t.TempDir()
	tests := map[string]string{
		"no auth_url":       "clouds:\n  mycloud:\n    auth:\n      username: a\n      password: p\n",
		"plain http":        "clouds:\n  mycloud:\n    auth:\n      auth_url: http://k.example.com/v3\n      username: a\n      password: p\n",
		"unknown key":       "clouds:\n  mycloud:\n    auth:\n      auth_url: https://k/v3\n      usrname: a\n",
		"no password":       "clouds:\n  mycloud:\n    auth:\n      auth_url: https://k/v3\n      username: a\n",
		"appcred no secret": "clouds:\n  mycloud:\n    auth_type: v3applicationcredential\n    auth:\n      auth_url: https://k/v3\n      application_credential_id: x\n",
		"unsupported type":  "clouds:\n  mycloud:\n    auth_type: v3oidcpassword\n    auth:\n      auth_url: https://k/v3\n",
	}
	for name, content := range tests {
		t.Run(name, func(t *testing.T) {
			path := writeFile(t, dir, "clouds.yaml", content, 0o600)
			_, err := LoadCloud(path, "mycloud", false)
			if err == nil {
				t.Fatal("expected an error")
			}
			if strings.Contains(err.Error(), canaryPassword) {
				t.Error("the error leaks a credential")
			}
		})
	}
}

func TestFindCloudsFile(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Chdir(dir)
	explicit := writeFile(t, dir, "explicit.yaml", validCloudsYAML, 0o600)
	fromEnv := writeFile(t, dir, "env.yaml", validCloudsYAML, 0o600)
	t.Setenv("OS_CLIENT_CONFIG_FILE", fromEnv)
	if got, err := FindCloudsFile(explicit); err != nil || got != explicit {
		t.Errorf("explicit wins: %q %v", got, err)
	}
	if got, err := FindCloudsFile(""); err != nil || got != fromEnv {
		t.Errorf("then OS_CLIENT_CONFIG_FILE: %q %v", got, err)
	}
	t.Setenv("OS_CLIENT_CONFIG_FILE", "")
	local := writeFile(t, dir, "clouds.yaml", validCloudsYAML, 0o600)
	if got, err := FindCloudsFile(""); err != nil || got != local {
		t.Errorf("then ./clouds.yaml: %q %v", got, err)
	}
	if err := os.Remove(local); err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(dir, ".config", "openstack")
	if err := os.MkdirAll(conf, 0o700); err != nil {
		t.Fatal(err)
	}
	inHome := writeFile(t, conf, "clouds.yaml", validCloudsYAML, 0o600)
	if got, err := FindCloudsFile(""); err != nil || got != inHome {
		t.Errorf("then ~/.config/openstack: %q %v", got, err)
	}
}
