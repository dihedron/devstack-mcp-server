package config

// Where the cloud's credentials come from.

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"
)

// The sources of the credentials.
const (
	SourceFile  = "file"
	SourceVault = "vault"
)

// SPIFFEPathPlaceholder stands, in the path of the secret, for the path of the
// server's SPIFFE ID.
const SPIFFEPathPlaceholder = "{spiffe_id_path}"

// Credentials says where the cloud entry is read from.
type Credentials struct {
	// Source is "file" (clouds.yaml, the default) or "vault".
	Source string `yaml:"source"`
	Vault  Vault  `yaml:"vault"`
}

// Vault is how the secret is read from OpenBao with a SPIFFE identity.
type Vault struct {
	Address string `yaml:"address"`
	// CAFile signs OpenBao's certificate; the system roots are not used.
	CAFile       string `yaml:"ca_file"`
	SPIFFESocket string `yaml:"spiffe_socket"`
	Audience     string `yaml:"audience"`
	AuthMount    string `yaml:"auth_mount"`
	Role         string `yaml:"role"`
	KVMount      string `yaml:"kv_mount"`
	Secret       string `yaml:"secret"`
	// CloudCAFile signs the cloud's certificates, in addition to the system
	// roots: the secret cannot say so.
	CloudCAFile string `yaml:"cloud_ca_file"`
}

func defaultCredentials() Credentials {
	return Credentials{Source: SourceFile, Vault: Vault{
		SPIFFESocket: "unix:///run/spire/agent/public/api.sock", Audience: "openbao",
		AuthMount: "jwt", KVMount: "secret", Secret: "devstack-mcp/" + SPIFFEPathPlaceholder,
	}}
}

var vaultSegment = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// vaultPath reports whether a text is a path of plain segments.
func vaultPath(path string) bool {
	for _, segment := range strings.Split(path, "/") {
		if segment == SPIFFEPathPlaceholder {
			continue
		}
		if !vaultSegment.MatchString(segment) || segment == "." || segment == ".." {
			return false
		}
	}
	return true
}

func (c Credentials) validate(add func(path, format string, args ...any)) {
	switch c.Source {
	case SourceFile:
		return
	case SourceVault:
	default:
		add("credentials.source", "must be %q or %q", SourceFile, SourceVault)
		return
	}
	v := c.Vault
	u, err := url.Parse(v.Address)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Trim(u.Path, "/") != "" {
		add("credentials.vault.address", "must be https://host[:port]")
	}
	if v.CAFile == "" {
		add("credentials.vault.ca_file", "is required: the system roots are not used")
	}
	if !strings.HasPrefix(v.SPIFFESocket, "unix:///") {
		add("credentials.vault.spiffe_socket", "must be unix:///path/to/socket")
	}
	if v.Audience == "" {
		add("credentials.vault.audience", "is required")
	}
	for _, f := range []struct{ key, value string }{{"auth_mount", v.AuthMount}, {"role", v.Role}, {"kv_mount", v.KVMount}, {"secret", v.Secret}} {
		if !vaultPath(f.value) || (f.key != "secret" && strings.Contains(f.value, "{")) {
			add("credentials.vault."+f.key, "must be a path of letters, digits, '.', '_' and '-'")
		}
	}
}

// ParseCloudSecret reads the cloud entry held in a secret: the fields of one
// cloud of clouds.yaml, under the same rules, none of which can be relaxed.
// Nothing of the secret is quoted in an error.
func ParseCloudSecret(name string, data []byte, caCert string) (*Cloud, error) {
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil || len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("the secret is not a cloud entry")
	}
	entry := document.Content[0]
	for i := 0; i < len(entry.Content); i += 2 {
		switch entry.Content[i].Value {
		case "auth_type", "auth", "region_name", "interface", "verify":
		default:
			return nil, errors.New("the secret holds a key a cloud entry from a vault cannot have (allowed: auth_type, auth, region_name, interface)")
		}
	}
	if err := checkAuthKeys("secret", name, entry); err != nil {
		return nil, errors.New("the secret holds an unknown key in auth")
	}
	cloud := &Cloud{Name: name}
	if err := entry.Decode(cloud); err != nil {
		return nil, errors.New("the secret does not have the structure of a cloud entry (details withheld)")
	}
	cloud.CACert = caCert
	if err := cloud.validate(false); err != nil {
		return nil, fmt.Errorf("the cloud entry of the secret: %w", err)
	}
	return cloud, nil
}
