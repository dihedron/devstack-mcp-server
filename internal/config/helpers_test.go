package config

import (
	"os"
	"path/filepath"
	"testing"
)

// canary values planted in credentials: no output of the package may contain them.
const (
	canaryPassword = "canary-password-7f3a"
	canarySecret   = "canary-appcred-secret-91bc"
)

const validCloudsYAML = `
clouds:
  mycloud:
    auth:
      auth_url: https://keystone.example.com:5000/v3
      username: alice
      password: ` + canaryPassword + `
      project_name: demo
      user_domain_name: Default
      project_domain_name: Default
    region_name: RegionOne
    interface: public
  other:
    auth_type: v3applicationcredential
    auth:
      auth_url: https://keystone.example.com:5000/v3
      application_credential_id: abc123
      application_credential_secret: ` + canarySecret + `
`

const validConfigYAML = `
cloud: mycloud
defaults:
  image: ubuntu-24.04
  flavor: m1.small
  network: private
images:
  ubuntu-24.04: { ssh_user: ubuntu }
policy:
  allowed_flavors: [m1.small, m1.medium]
  allowed_images: [ubuntu-24.04]
  allowed_networks: [private]
  max_servers: 5
  name_prefix: "mcp-"
  ssh_source_cidrs: ["10.0.0.0/8"]
`

// writeFile writes content with the given mode and returns its path.
func writeFile(t *testing.T, dir, name, content string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	// WriteFile is subject to the umask: set the mode explicitly
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

// fixture writes a clouds.yaml (0600) and a policy file naming it, and returns
// the directory and the policy file's path.
func fixture(t *testing.T, config string) (dir, configPath string) {
	t.Helper()
	dir = t.TempDir()
	cloudsPath := writeFile(t, dir, "clouds.yaml", validCloudsYAML, 0o600)
	configPath = writeFile(t, dir, "devstack-mcp-server.yaml", "clouds_file: "+cloudsPath+"\n"+config, 0o600)
	return dir, configPath
}
