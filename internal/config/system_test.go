package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// useSystem makes dir/etc/config.yaml the system configuration for a test,
// owned by whoever runs it, with the ownership checks stopping at dir.
func useSystem(t *testing.T) (path string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil { // whatever the umask
		t.Fatal(err)
	}
	path = filepath.Join(dir, "etc", "config.yaml")
	if err := os.Mkdir(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	saved, savedRoot, savedOwner := systemPath, systemRoot, systemOwner
	systemPath, systemRoot, systemOwner = path, dir, uint32(os.Getuid())
	t.Cleanup(func() { systemPath, systemRoot, systemOwner = saved, savedRoot, savedOwner })
	return path
}

func writeSystem(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

// CR-4: with a system configuration there is no other.
func TestSystemConfiguration(t *testing.T) {
	user := filepath.Join(t.TempDir(), "mine.yaml")
	writeSystem(t, user, "cloud: mine\n", 0o600)

	t.Run("absent", func(t *testing.T) {
		useSystem(t)
		if SystemMode() {
			t.Error("system mode without the file")
		}
		if path, err := ResolvePath(user); err != nil || path != user {
			t.Errorf("got %q %v", path, err)
		}
	})
	t.Run("present", func(t *testing.T) {
		path := useSystem(t)
		writeSystem(t, path, "cloud: lab\n", 0o640)
		t.Setenv(EnvConfig, "")
		if !SystemMode() {
			t.Fatal("not in system mode")
		}
		if got, err := configPath(Options{}); err != nil || got != path {
			t.Errorf("got %q %v", got, err)
		}
		for name, opts := range map[string]Options{"--config": {Config: user}, "--cloud": {Cloud: "other"}} {
			if _, err := configPath(opts); err == nil || !strings.Contains(err.Error(), name) {
				t.Errorf("%s: %v", name, err)
			}
		}
		t.Setenv(EnvConfig, user)
		if _, err := configPath(Options{}); err == nil || !strings.Contains(err.Error(), EnvConfig) {
			t.Errorf("the variable: %v", err)
		}
	})
	t.Run("not safe", func(t *testing.T) {
		for name, spoil := range map[string]func(path string){
			"group-writable file":      func(p string) { _ = os.Chmod(p, 0o660) },
			"others-writable file":     func(p string) { _ = os.Chmod(p, 0o646) },
			"writable directory":       func(p string) { _ = os.Chmod(filepath.Dir(p), 0o775) },
			"writable parent":          func(p string) { _ = os.Chmod(filepath.Dir(filepath.Dir(p)), 0o777) },
			"owned by somebody else":   func(string) { systemOwner++ },
			"a link to a file of mine": func(p string) { _ = os.Remove(p); _ = os.Symlink(user, p) },
		} {
			t.Run(name, func(t *testing.T) {
				path := useSystem(t)
				writeSystem(t, path, "cloud: lab\n", 0o640)
				t.Setenv(EnvConfig, "")
				if name == "a link to a file of mine" {
					_ = os.Chmod(filepath.Dir(user), 0o777)
				}
				spoil(path)
				if _, err := configPath(Options{}); err == nil {
					t.Error("accepted")
				}
			})
		}
	})
	t.Run("relative paths", func(t *testing.T) {
		path := useSystem(t)
		writeSystem(t, path, "cloud: lab\nclouds_file: clouds.yaml\n", 0o640)
		t.Setenv(EnvConfig, "")
		if _, err := Resolve(Options{}); err == nil || !strings.Contains(err.Error(), "clouds_file") {
			t.Errorf("got %v", err)
		}
	})
}

// CR-5: nothing from the caller's environment.
func TestHarden(t *testing.T) {
	saved := os.Environ()
	t.Cleanup(func() {
		os.Clearenv()
		for _, kv := range saved {
			k, v, _ := strings.Cut(kv, "=")
			_ = os.Setenv(k, v)
		}
	})
	for _, k := range []string{"HOME", "HTTPS_PROXY", "SPIFFE_ENDPOINT_SOCKET", "OS_CLIENT_CONFIG_FILE", "SSL_CERT_FILE",
		"DEVSTACK_MCP_SERVER_LOG_STREAM", "DEVSTACK_MCP_SERVER_MEM_PROFILE", "DEVSTACK_MCP_SERVER_DOTENV"} {
		_ = os.Setenv(k, "/tmp/mine")
	}
	_ = os.Setenv("DEVSTACK_MCP_SERVER_LOG_LEVEL", "debug")
	_ = os.Setenv(EnvConfig, "mine.yaml")
	if err := Harden(); err != nil {
		t.Fatal(err)
	}
	var left []string
	for _, kv := range os.Environ() {
		k, v, _ := strings.Cut(kv, "=")
		if k == "HOME" && v == "/tmp/mine" {
			t.Error("HOME is still the caller's")
		}
		left = append(left, k)
	}
	want := map[string]bool{"HOME": true, "DEVSTACK_MCP_SERVER_LOG_LEVEL": true, EnvConfig: true}
	for _, k := range left {
		if !want[k] {
			t.Errorf("left: %s", k)
		}
	}
}

const vaultConfig = "cloud: lab\ncredentials:\n  source: vault\n  vault:\n    address: https://bao:8200\n    ca_file: /etc/ca.pem\n    role: mcp\n"

// CR-4: a vault is accepted from the system configuration only.
func TestVaultOnlyFromTheSystemConfiguration(t *testing.T) {
	path := useSystem(t)
	t.Setenv(EnvConfig, "")
	mine := filepath.Join(t.TempDir(), "mine.yaml")
	writeSystem(t, mine, vaultConfig, 0o600)
	saved := systemPath
	systemPath = path + ".absent"
	if _, err := Resolve(Options{Config: mine}); err == nil || !strings.Contains(err.Error(), "system configuration") {
		t.Errorf("a user's file: %v", err)
	}
	systemPath = saved
	writeSystem(t, path, vaultConfig, 0o640)
	resolved, err := Resolve(Options{})
	if err != nil || resolved.Cloud.Name != "lab" || resolved.CloudsPath != "" {
		t.Errorf("got %+v %v", resolved, err)
	}
}

func TestVaultSettings(t *testing.T) {
	for name, bad := range map[string]string{
		"plain http": strings.Replace(vaultConfig, "https://", "http://", 1),
		"no CA":      strings.Replace(vaultConfig, "    ca_file: /etc/ca.pem\n", "", 1),
		"no role":    strings.Replace(vaultConfig, "    role: mcp\n", "", 1),
		"dot dot":    vaultConfig + "    secret: a/../b\n",
		"source":     "cloud: lab\ncredentials:\n  source: env\n",
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := Parse([]byte(vaultConfig)); err != nil {
		t.Error(err)
	}
}

func FuzzVaultSecret(f *testing.F) {
	f.Add([]byte(`{"auth":{"auth_url":"https://k/v3","username":"u","password":"canary-pass","user_domain_name":"Default","project_name":"p"}}`))
	f.Add([]byte(`{"auth":{"auth_url":"http://k","password":"canary-pass"},"verify":false}`))
	f.Add([]byte(`{"cacert":"/etc/passwd"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		cloud, err := ParseCloudSecret("lab", data, "")
		if err != nil {
			if strings.Contains(err.Error(), "canary-pass") {
				t.Errorf("the error quotes the secret: %v", err)
			}
			return
		}
		if !cloud.TLSVerify() || !strings.HasPrefix(cloud.Auth.AuthURL, "https://") || cloud.CACert != "" {
			t.Errorf("accepted %q", data)
		}
	})
}
