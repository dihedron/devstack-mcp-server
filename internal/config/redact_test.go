package config

import (
	"fmt"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// C-4: a credential never leaves the package in clear: not through a format
// verb, not through YAML, not through the redacted view.
func TestSecretNeverPrinted(t *testing.T) {
	s := Secret(canaryPassword)
	for _, out := range []string{
		fmt.Sprint(s), fmt.Sprintf("%v", s), fmt.Sprintf("%+v", s), fmt.Sprintf("%#v", s), fmt.Sprintf("[%s]", s), fmt.Sprintf("%q", s),
	} {
		if strings.Contains(out, canaryPassword) {
			t.Errorf("a format verb leaks the secret: %q", out)
		}
	}
	data, err := yaml.Marshal(struct{ P Secret }{s})
	if err != nil || strings.Contains(string(data), canaryPassword) {
		t.Errorf("YAML leaks the secret: %q, %v", data, err)
	}
	if s.Reveal() != canaryPassword {
		t.Error("Reveal must return the value for the client")
	}
	if Secret("").String() != "" {
		t.Error("an empty secret prints as empty, so that a missing one is visible")
	}
}

func TestShowMasksEverySecret(t *testing.T) {
	dir := t.TempDir()
	cloudsPath := writeFile(t, dir, "clouds.yaml", validCloudsYAML, 0o600)
	writeFile(t, dir, "secure.yaml", "clouds:\n  other:\n    auth:\n      password: "+canaryPassword+"x\n", 0o600)
	configPath := writeFile(t, dir, "devstack-mcp-server.yaml", "clouds_file: "+cloudsPath+"\n"+validConfigYAML, 0o600)

	for _, name := range []string{"mycloud", "other"} {
		resolved, err := Resolve(Options{Config: configPath, Cloud: name})
		if err != nil {
			t.Fatal(err)
		}
		out, err := resolved.Show()
		if err != nil {
			t.Fatal(err)
		}
		for _, canary := range []string{canaryPassword, canarySecret} {
			if strings.Contains(out, canary) {
				t.Errorf("config show leaks %q:\n%s", canary, out)
			}
		}
		if !strings.Contains(out, "********") || !strings.Contains(out, name) {
			t.Errorf("config show should show masked secrets and the cloud:\n%s", out)
		}
	}
}

func TestErrorsNeverContainSecrets(t *testing.T) {
	dir := t.TempDir()
	// a malformed file that quotes a credential on the bad line
	path := writeFile(t, dir, "clouds.yaml", "clouds:\n  mycloud:\n    auth: {password: "+canaryPassword+"\n", 0o600)
	_, err := LoadCloud(path, "mycloud", false)
	if err == nil {
		t.Fatal("expected an error")
	}
	if strings.Contains(err.Error(), canaryPassword) {
		t.Errorf("a parse error quotes the file: %v", err)
	}
}
