package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// SV-2 and SV-5: the credentials systemd gives the unit.
func TestServiceCredentials(t *testing.T) {
	root := t.TempDir()
	saved := credentialsRoot
	credentialsRoot = root
	t.Cleanup(func() { credentialsRoot = saved })

	dir := filepath.Join(root, "devstack-mcp@1.service")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	clouds := "clouds:\n  lab:\n    auth: {auth_url: 'https://keystone/v3', username: u, password: p, user_domain_name: Default, project_name: p}\n"
	// as systemd 255 makes it: group-readable through its ACL
	writeSystem(t, filepath.Join(dir, "clouds.yaml"), clouds, 0o440)

	path := useSystem(t)
	writeSystem(t, path, "cloud: lab\nclouds_file: $CREDENTIALS_DIRECTORY/clouds.yaml\n", 0o640)
	t.Setenv(EnvConfig, "")
	t.Setenv("CREDENTIALS_DIRECTORY", dir)

	resolved, err := Resolve(Options{Service: true})
	if err != nil || resolved.CloudsPath != filepath.Join(dir, "clouds.yaml") {
		t.Fatalf("got %+v %v", resolved, err)
	}
	if _, err := Resolve(Options{}); err == nil || !strings.Contains(err.Error(), "--service") {
		t.Errorf("without --service: %v", err)
	}
	for name, bad := range map[string]string{"outside": t.TempDir(), "unset": "", "the root itself": root, "dot dot": dir + "/../.."} {
		t.Setenv("CREDENTIALS_DIRECTORY", bad)
		if _, err := Resolve(Options{Service: true}); err == nil || !strings.Contains(err.Error(), "CREDENTIALS_DIRECTORY") {
			t.Errorf("%s: %v", name, err)
		}
	}
	t.Setenv("CREDENTIALS_DIRECTORY", dir)
	writeSystem(t, path, "cloud: lab\nclouds_file: $CREDENTIALS_DIRECTORY/../../x\n", 0o640)
	if _, err := Resolve(Options{Service: true}); err == nil {
		t.Error("a file name that leaves the directory was accepted")
	}

	// the relaxed permission check is for the credential directory only
	elsewhere := filepath.Join(t.TempDir(), "clouds.yaml")
	writeSystem(t, elsewhere, clouds, 0o440)
	if err := checkPrivateFile(elsewhere); err == nil {
		t.Error("a group-readable file elsewhere was accepted")
	}
	_ = os.Chmod(filepath.Join(dir, "clouds.yaml"), 0o644)
	_ = os.Chmod(filepath.Join(dir, "clouds.yaml"), 0o444)
	if err := checkPrivateFile(filepath.Join(dir, "clouds.yaml")); err == nil {
		t.Error("a world-readable credential was accepted")
	}
}

// SV-2: no service without the system configuration.
func TestServiceNeedsTheSystemConfiguration(t *testing.T) {
	path := useSystem(t) // not written: absent
	if _, err := Resolve(Options{Service: true}); err == nil || !strings.Contains(err.Error(), path) {
		t.Errorf("got %v", err)
	}
}
