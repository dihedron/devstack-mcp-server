package config

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Cloud is the entry of one cloud in clouds.yaml, merged with secure.yaml.
type Cloud struct {
	// Name is the key of the entry.
	Name string `yaml:"-"`
	// AuthType is "password" (the default) or "v3applicationcredential".
	AuthType string `yaml:"auth_type"`
	// Auth holds the credentials.
	Auth Auth `yaml:"auth"`
	// RegionName is the region to use.
	RegionName string `yaml:"region_name"`
	// Interface is the endpoint interface (public, internal, admin).
	Interface string `yaml:"interface"`
	// Verify is whether to verify the cloud's certificates; absent means yes.
	Verify *bool `yaml:"verify"`
	// CACert is the path of the CA bundle that signs the cloud's certificates.
	CACert string `yaml:"cacert"`
}

// Auth holds the credentials of a cloud.
type Auth struct {
	AuthURL                     string `yaml:"auth_url"`
	Username                    string `yaml:"username"`
	UserID                      string `yaml:"user_id"`
	Password                    Secret `yaml:"password"`
	ProjectName                 string `yaml:"project_name"`
	ProjectID                   string `yaml:"project_id"`
	UserDomainName              string `yaml:"user_domain_name"`
	UserDomainID                string `yaml:"user_domain_id"`
	ProjectDomainName           string `yaml:"project_domain_name"`
	ProjectDomainID             string `yaml:"project_domain_id"`
	DomainName                  string `yaml:"domain_name"`
	DomainID                    string `yaml:"domain_id"`
	ApplicationCredentialID     string `yaml:"application_credential_id"`
	ApplicationCredentialName   string `yaml:"application_credential_name"`
	ApplicationCredentialSecret Secret `yaml:"application_credential_secret"`
}

// TLSVerify reports whether the cloud's certificates must be verified.
func (c *Cloud) TLSVerify() bool { return c.Verify == nil || *c.Verify }

// Credential file names beside clouds.yaml.
const secureFileName = "secure.yaml"

var lineInErrorPattern = regexp.MustCompile(`line (\d+)`)

// FindCloudsFile locates clouds.yaml: the explicit path, else
// $OS_CLIENT_CONFIG_FILE, else ./clouds.yaml, else ~/.config/openstack/clouds.yaml,
// else /etc/openstack/clouds.yaml.
func FindCloudsFile(explicit string) (string, error) {
	if explicit == "" {
		explicit = os.Getenv("OS_CLIENT_CONFIG_FILE")
	}
	if explicit != "" {
		path, err := filepath.Abs(ExpandPath(explicit))
		if err != nil {
			return "", fmt.Errorf("clouds.yaml: %w", err)
		}
		if _, err := os.Stat(filepath.Clean(path)); err != nil { //nolint:gosec // G703: the path is the operator's own configuration, which the threat model trusts
			return "", fmt.Errorf("clouds.yaml: %w", err)
		}
		return path, nil
	}
	candidates := []string{"clouds.yaml", ExpandPath("~/.config/openstack/clouds.yaml"), "/etc/openstack/clouds.yaml"}
	if SystemMode() {
		candidates = candidates[1:] // not the directory the caller started in
	}
	for _, candidate := range candidates {
		if _, err := os.Stat(candidate); err == nil {
			return filepath.Abs(candidate)
		}
	}
	return "", fmt.Errorf("no clouds.yaml found: set clouds_file, or create one of %s", strings.Join(candidates, ", "))
}

// checkPrivateFile refuses a credentials file that group or others can access,
// as ssh does with a private key.
func checkPrivateFile(path string) error {
	info, err := os.Stat(filepath.Clean(path)) //nolint:gosec // G703: the path is the operator's own configuration, which the threat model trusts
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if info.IsDir() {
		return fmt.Errorf("%s is a directory", path)
	}
	forbidden := os.FileMode(0o077)
	if inCredentials(path) {
		forbidden = 0o037 // systemd grants access with an ACL, which shows as group read
	}
	if info.Mode().Perm()&forbidden != 0 {
		return fmt.Errorf("%s holds credentials and is accessible by group or others (mode %04o): run chmod 600 %s", path, info.Mode().Perm(), path)
	}
	return nil
}

// cloudsDocument is the part of clouds.yaml and secure.yaml this server reads;
// the other clouds of the file are not parsed, so that a mistake in one that is
// not in use does not stop this one.
type cloudsDocument struct {
	Clouds map[string]yaml.Node `yaml:"clouds"`
}

// readCloudsDocument reads one credentials file. A syntax error is reported
// with its line only: the decoder may quote the file, credentials included.
func readCloudsDocument(path string) (*cloudsDocument, error) {
	data, err := os.ReadFile(filepath.Clean(path)) //nolint:gosec // G703: the path is the operator's own configuration, which the threat model trusts
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	var doc cloudsDocument
	if err := yaml.Unmarshal(data, &doc); err != nil {
		where := ""
		if m := lineInErrorPattern.FindStringSubmatch(err.Error()); m != nil {
			where = ", line " + m[1]
		}
		return nil, fmt.Errorf("%s%s: not valid YAML (details withheld: the file holds credentials)", path, where)
	}
	return &doc, nil
}

// knownAuthKeys are the keys of the auth section, from Auth's yaml tags.
var knownAuthKeys = func() map[string]bool {
	keys := map[string]bool{}
	t := reflect.TypeFor[Auth]()
	for i := range t.NumField() {
		keys[strings.Split(t.Field(i).Tag.Get("yaml"), ",")[0]] = true
	}
	return keys
}()

// checkAuthKeys refuses a key the auth section does not know: a mistyped
// "usrname" would otherwise fall back to some other way of logging in, or none.
// Only the key is quoted, never a value.
func checkAuthKeys(path, name string, entry *yaml.Node) error {
	if entry.Kind != yaml.MappingNode {
		return fmt.Errorf("%s: cloud %q is not a mapping", path, name)
	}
	for i := 0; i+1 < len(entry.Content); i += 2 {
		if entry.Content[i].Value != "auth" || entry.Content[i+1].Kind != yaml.MappingNode {
			continue
		}
		auth := entry.Content[i+1]
		for j := 0; j+1 < len(auth.Content); j += 2 {
			if key := auth.Content[j]; !knownAuthKeys[key.Value] {
				return fmt.Errorf("%s: line %d: cloud %q: unknown key %q in auth", path, key.Line, name, key.Value)
			}
		}
	}
	return nil
}

// LoadCloud reads the named cloud from clouds.yaml, merges secure.yaml over it
// and validates the result. allowInsecure is the operator's allow_insecure_tls.
func LoadCloud(path, name string, allowInsecure bool) (*Cloud, error) {
	cloud := &Cloud{Name: name}
	sources := []string{path, filepath.Join(filepath.Dir(path), secureFileName)}
	found := false
	var known []string

	for i, source := range sources {
		if i > 0 {
			if _, err := os.Stat(source); errors.Is(err, os.ErrNotExist) { //nolint:gosec // G703: the path is the operator's own configuration, which the threat model trusts
				continue
			}
		}
		if err := checkPrivateFile(source); err != nil {
			return nil, err
		}
		doc, err := readCloudsDocument(source)
		if err != nil {
			return nil, err
		}
		if i == 0 {
			known = slices.Sorted(maps.Keys(doc.Clouds))
		}
		entry, ok := doc.Clouds[name]
		if !ok {
			continue
		}
		found = true
		if err := checkAuthKeys(source, name, &entry); err != nil {
			return nil, err
		}
		// decoding into the same struct leaves the keys the file does not
		// mention as they were, which is how secure.yaml overrides clouds.yaml
		if err := entry.Decode(cloud); err != nil {
			return nil, fmt.Errorf("%s: cloud %q: the entry does not have the expected structure (details withheld)", source, name)
		}
	}
	if !found {
		return nil, fmt.Errorf("%s: no cloud named %q (found: %s)", path, name, strings.Join(known, ", "))
	}
	if err := cloud.validate(allowInsecure); err != nil {
		return nil, fmt.Errorf("%s: cloud %q: %w", path, name, err)
	}
	return cloud, nil
}

// validate checks that the cloud can be logged into, and that it is reached
// safely.
func (c *Cloud) validate(allowInsecure bool) error {
	var problems []string
	if problem := c.urlProblem(allowInsecure); problem != "" {
		problems = append(problems, problem)
	}
	problems = append(problems, c.authProblems()...)
	if !c.TLSVerify() && !allowInsecure {
		problems = append(problems, "verify: false switches off certificate verification: set allow_insecure_tls in the policy file to allow it")
	}
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

func (c *Cloud) urlProblem(allowInsecure bool) string {
	switch url := c.Auth.AuthURL; {
	case url == "":
		return "auth.auth_url is required"
	case strings.HasPrefix(url, "http://") && !allowInsecure:
		return "auth.auth_url is plain http: use https, or set allow_insecure_tls in the policy file"
	case !strings.HasPrefix(url, "https://") && !strings.HasPrefix(url, "http://"):
		return "auth.auth_url must be an http(s) URL"
	}
	return ""
}

// authProblems is what the auth type misses.
func (c *Cloud) authProblems() (problems []string) {
	a := c.Auth
	noUser := a.Username == "" && a.UserID == ""
	switch c.AuthType {
	case "", "password", "v3password":
		if noUser {
			problems = append(problems, "auth.username (or user_id) is required")
		}
		if a.Password == "" {
			problems = append(problems, "auth.password is required (it may be in secure.yaml)")
		}
	case "v3applicationcredential":
		if a.ApplicationCredentialID == "" && (a.ApplicationCredentialName == "" || noUser) {
			problems = append(problems, "auth.application_credential_id (or name with a user) is required")
		}
		if a.ApplicationCredentialSecret == "" {
			problems = append(problems, "auth.application_credential_secret is required (it may be in secure.yaml)")
		}
	default:
		problems = append(problems, fmt.Sprintf("auth_type %q is not supported (use password or v3applicationcredential)", c.AuthType))
	}
	return problems
}
