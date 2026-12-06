package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadValid(t *testing.T) {
	_, path := fixture(t, validConfigYAML)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Cloud != "mycloud" || cfg.Policy.MaxServers != 5 || cfg.Images["ubuntu-24.04"].SSHUser != "ubuntu" {
		t.Errorf("unexpected configuration: %+v", cfg)
	}
	// defaults the file does not set
	if len(cfg.Features) != 0 || cfg.Policy.MaxWaitSeconds != 600 || cfg.Policy.MaxMutationsPerMinute != 30 {
		t.Errorf("defaults not applied: %+v", cfg.Policy)
	}
}

// C-3: strict parsing and validation, each error naming its line.
func TestLoadRejects(t *testing.T) {
	tests := []struct {
		name   string
		config string
		want   string // substring of an issue
		line   int    // 0: not checked
	}{
		{"unknown key", "cloud: mycloud\nbogus: 1\n", "bogus", 3},
		{"unknown nested key", "cloud: mycloud\npolicy:\n  max_servrs: 3\n", "max_servrs", 4},
		{"no cloud", "defaults: {}\n", "cloud is required", 0},
		{"default image outside allow-list", "cloud: mycloud\ndefaults:\n  image: rocky-9\npolicy:\n  allowed_images: [ubuntu-24.04]\n", "defaults.image", 4},
		{"default flavor outside allow-list", "cloud: mycloud\ndefaults:\n  flavor: huge\npolicy:\n  allowed_flavors: [m1.small]\n", "defaults.flavor", 4},
		{"default network outside allow-list", "cloud: mycloud\ndefaults:\n  network: dmz\npolicy:\n  allowed_networks: [private]\n", "defaults.network", 4},
		{"bad CIDR", "cloud: mycloud\npolicy:\n  ssh_source_cidrs: [\"10.0.0.0/8\", \"not-a-cidr\"]\n", "policy.ssh_source_cidrs", 4},
		{"world-open CIDR without the flag", "cloud: mycloud\npolicy:\n  ssh_source_cidrs: [\"0.0.0.0/0\"]\n", "ssh.world_open", 4},
		{"world-open IPv6 without the flag", "cloud: mycloud\npolicy:\n  ssh_source_cidrs: [\"::/0\"]\n", "ssh.world_open", 4},
		{"bad fixed IP range", "cloud: mycloud\npolicy:\n  allowed_fixed_ip_ranges: [\"nope\"]\n", "policy.allowed_fixed_ip_ranges", 4},
		{"bad ingress CIDR", "cloud: mycloud\npolicy:\n  ingress_source_cidrs: [\"nope\"]\n", "policy.ingress_source_cidrs", 4},
		{"bad ingress port", "cloud: mycloud\npolicy:\n  allowed_ingress_ports: [\"8080\", \"sctp/1\"]\n", "policy.allowed_ingress_ports", 4},
		{"world-open ingress without the flag", "cloud: mycloud\npolicy:\n  ingress_source_cidrs: [\"0.0.0.0/0\"]\n", "ingress.world_open", 4},
		{"bad name prefix", "cloud: mycloud\npolicy:\n  name_prefix: \"Bad Prefix\"\n", "policy.name_prefix", 4},
		{"negative limit", "cloud: mycloud\npolicy:\n  max_servers: -1\n", "policy.max_servers", 4},
		{"negative rate", "cloud: mycloud\npolicy:\n  max_mutations_per_minute: -1\n", "policy.max_mutations_per_minute", 4},
		{"negative nics", "cloud: mycloud\npolicy:\n  max_nics_per_server: -1\n", "policy.max_nics_per_server", 4},
		{"negative volumes", "cloud: mycloud\npolicy:\n  max_volumes_per_server: -2\n", "policy.max_volumes_per_server", 4},
		{"empty allowed port", "cloud: mycloud\npolicy:\n  allowed_ports: [\"\"]\n", "policy.allowed_ports", 4},
		{"control character in allowed volume", "cloud: mycloud\npolicy:\n  allowed_volumes: [\"data\\u0007\"]\n", "policy.allowed_volumes", 4},
		{"relative public key directory", "cloud: mycloud\npolicy:\n  allowed_public_key_dirs: [\"keys/pub\"]\n", "policy.allowed_public_key_dirs", 4},
		{"zero wait", "cloud: mycloud\npolicy:\n  max_wait_seconds: 0\n", "policy.max_wait_seconds", 4},
		{"image without ssh user", "cloud: mycloud\nimages:\n  ubuntu-24.04: {}\n", "images.ubuntu-24.04.ssh_user", 4},
		{"image with a bad ssh user", "cloud: mycloud\nimages:\n  ubuntu-24.04: { ssh_user: \"a b;c\" }\n", "images.ubuntu-24.04.ssh_user", 4},
		{"not YAML", "cloud: [unterminated\n", "", 0},
		{"two documents", "cloud: mycloud\n---\ncloud: other\n", "document", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, path := fixture(t, tt.config)
			_, err := Load(path)
			if err == nil {
				t.Fatal("expected an error")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %q does not mention %q", err, tt.want)
			}
			var verr *ValidationError
			if tt.line > 0 {
				if !errors.As(err, &verr) {
					t.Fatalf("expected a ValidationError, got %T", err)
				}
				found := false
				for _, issue := range verr.Issues {
					if strings.Contains(issue.Message+issue.Path, tt.want) && issue.Line == tt.line {
						found = true
					}
				}
				if !found {
					t.Errorf("no issue about %q at line %d: %+v", tt.want, tt.line, verr.Issues)
				}
			}
		})
	}
}

func TestWorldOpenAllowedWithTheFlag(t *testing.T) {
	_, path := fixture(t, "cloud: mycloud\nfeatures:\n  ssh.world_open: true\npolicy:\n  ssh_source_cidrs: [\"0.0.0.0/0\"]\n")
	if _, err := Load(path); err != nil {
		t.Fatal(err)
	}
}

// C-3: the key directory must be 0700 when it exists.
func TestKeyDirectoryPermissions(t *testing.T) {
	dir := t.TempDir()
	keys := filepath.Join(dir, "keys")
	if err := os.Mkdir(keys, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(keys, 0o755); err != nil {
		t.Fatal(err)
	}
	_, path := fixture(t, "cloud: mycloud\ndefaults:\n  key_directory: "+keys+"\n")
	_, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "0700") || !strings.Contains(err.Error(), "chmod 700") {
		t.Fatalf("expected a 0700 error with the chmod hint, got %v", err)
	}
	if err := os.Chmod(keys, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err != nil {
		t.Fatalf("a 0700 directory must pass: %v", err)
	}
	// a directory that does not exist yet is created later, with the right mode
	_, path = fixture(t, "cloud: mycloud\ndefaults:\n  key_directory: "+filepath.Join(dir, "missing")+"\n")
	if _, err := Load(path); err != nil {
		t.Fatalf("a missing directory must pass: %v", err)
	}
}

func TestLoadMissingFile(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "nope.yaml")); err == nil {
		t.Fatal("expected an error")
	}
}

func TestResolvePath(t *testing.T) {
	dir := t.TempDir()
	explicit := writeFile(t, dir, "explicit.yaml", "cloud: x\n", 0o600)
	fromEnv := writeFile(t, dir, "env.yaml", "cloud: x\n", 0o600)
	t.Setenv("HOME", dir)

	t.Setenv(EnvConfig, fromEnv)
	if got, err := ResolvePath(explicit); err != nil || got != explicit {
		t.Errorf("the explicit path wins: got %q, %v", got, err)
	}
	if got, err := ResolvePath(""); err != nil || got != fromEnv {
		t.Errorf("then the environment: got %q, %v", got, err)
	}
	t.Setenv(EnvConfig, "")
	if _, err := ResolvePath(""); err == nil || !strings.Contains(err.Error(), "devstack-mcp-server.yaml") {
		t.Errorf("nothing found must list the places searched, got %v", err)
	}
	if _, err := ResolvePath(filepath.Join(dir, "missing.yaml")); err == nil {
		t.Error("an explicit path that does not exist is an error")
	}
	home := filepath.Join(dir, ".config", "devstack-mcp-server")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	inHome := writeFile(t, home, "config.yaml", "cloud: x\n", 0o600)
	if got, err := ResolvePath(""); err != nil || got != inHome {
		t.Errorf("then the home directory: got %q, %v", got, err)
	}
}

func FuzzConfigYAML(f *testing.F) {
	f.Add([]byte(validConfigYAML))
	f.Add([]byte("cloud: x\npolicy:\n  ssh_source_cidrs: [\"::/0\"]\n"))
	f.Add([]byte("{{{"))
	f.Add([]byte("cloud: &a x\nimages: *a\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		cfg, err := Parse(data)
		if err != nil {
			return
		}
		// what parses is valid: a second validation finds nothing
		if issues := cfg.validate(nil); len(issues) != 0 {
			t.Errorf("parsed but invalid: %+v", issues)
		}
	})
}
