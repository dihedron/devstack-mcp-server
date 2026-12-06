// Package config reads and validates the two files that configure the server:
// the policy file (what the agent may do) and the standard OpenStack
// clouds.yaml (how to reach the cloud).
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"go.yaml.in/yaml/v3"
)

// EnvConfig names the environment variable that holds the path of the policy file.
const EnvConfig = "DEVSTACK_MCP_CONFIG"

// Options are the command-line switches shared by the commands that read the
// configuration.
type Options struct {
	// Config is the path of the policy file.
	Config string `short:"c" long:"config" description:"The path to the policy file (default: $DEVSTACK_MCP_CONFIG, ./devstack-mcp-server.yaml, ~/.config/devstack-mcp-server/config.yaml)."`
	// Cloud overrides the cloud named in the policy file.
	Cloud string `long:"cloud" description:"The name of the cloud in clouds.yaml (overrides the policy file)."`
	// Service is set by "serve --service": the process is a systemd service.
	Service bool
}

// Config is the policy file.
type Config struct {
	// Cloud is the name of the cloud in clouds.yaml.
	Cloud string `yaml:"cloud"`
	// CloudsFile is the path of clouds.yaml; empty means the standard search.
	CloudsFile string `yaml:"clouds_file"`
	// AllowInsecureTLS lets clouds.yaml switch off certificate verification.
	AllowInsecureTLS bool `yaml:"allow_insecure_tls"`
	// Defaults are used when the agent omits an argument.
	Defaults Defaults `yaml:"defaults"`
	// Images maps an image name to what is known about logging into it.
	Images map[string]Image `yaml:"images"`
	// Features switches each feature on or off; what is absent is off.
	Features map[string]bool `yaml:"features"`
	// Policy holds the allow-lists and limits of what the agent may do.
	Policy Policy `yaml:"policy"`
	// Audit says where mutations are recorded.
	Audit Audit `yaml:"audit"`
	// Credentials says where the cloud's credentials come from.
	Credentials Credentials `yaml:"credentials"`
}

// Defaults are the values used when the agent omits an argument.
type Defaults struct {
	Image             string `yaml:"image"`
	Flavor            string `yaml:"flavor"`
	Network           string `yaml:"network"`
	SecurityGroup     string `yaml:"security_group"`
	AvailabilityZone  string `yaml:"availability_zone"`
	FloatingIPNetwork string `yaml:"floating_ip_network"`
	// KeyDirectory holds the private keys the server generates (mode 0700).
	KeyDirectory string `yaml:"key_directory"`
}

// Image is what is known about logging into an image.
type Image struct {
	// SSHUser is the login name of the image.
	SSHUser string `yaml:"ssh_user"`
}

// Policy holds the allow-lists and limits. An allow-list that is empty allows
// everything; a limit of zero means no limit.
type Policy struct {
	AllowedFlavors  []string `yaml:"allowed_flavors"`
	AllowedImages   []string `yaml:"allowed_images"`
	AllowedNetworks []string `yaml:"allowed_networks"`
	MaxServers      int      `yaml:"max_servers"`
	MaxVCPUs        int      `yaml:"max_vcpus"`
	MaxRAMMB        int      `yaml:"max_ram_mb"`
	MaxVolumeGB     int      `yaml:"max_volume_gb"`
	NamePrefix      string   `yaml:"name_prefix"`
	SSHSourceCIDRs  []string `yaml:"ssh_source_cidrs"`
	MaxWaitSeconds  int      `yaml:"max_wait_seconds"`
	// MaxMutationsPerMinute limits the calls that change the cloud (0: no limit).
	MaxMutationsPerMinute int `yaml:"max_mutations_per_minute"`
	// AllowedPorts and AllowedVolumes (names or ids) narrow which existing ports
	// and volumes may be attached; empty means any free one of the project.
	AllowedPorts []string `yaml:"allowed_ports"`
	// MaxVolumes and MaxPorts bound the volumes and ports this server created.
	MaxVolumes int `yaml:"max_volumes"`
	MaxPorts   int `yaml:"max_ports"`
	// AllowedVolumeTypes are the types a new volume may have (empty: the
	// cloud's default only); AllowedSecurityGroups the existing groups a new
	// server or port may have besides the configured one; AllowedFixedIPRanges where a chosen address
	// must be (empty: none may be chosen).
	AllowedVolumeTypes    []string `yaml:"allowed_volume_types"`
	AllowedSecurityGroups []string `yaml:"allowed_security_groups"`
	AllowedFixedIPRanges  []string `yaml:"allowed_fixed_ip_ranges"`
	// AllowedMountPrefixes are the guest directories under which volumes may be
	// mounted.
	AllowedMountPrefixes []string `yaml:"allowed_mount_prefixes"`
	AllowedVolumes       []string `yaml:"allowed_volumes"`
	// AllowedIngressPorts are what a security group rule may open ("8080",
	// "8000-8999", "udp/53", "icmp"; empty: nothing); IngressSourceCIDRs the
	// CIDRs it may be opened to (empty: only other groups of this server).
	AllowedIngressPorts []string `yaml:"allowed_ingress_ports"`
	IngressSourceCIDRs  []string `yaml:"ingress_source_cidrs"`
	// MaxSecurityGroups and MaxRulesPerGroup bound the groups this server
	// created and their ingress rules (0: no limit).
	// Ownership says who may change a resource: "user" (the default) only the
	// user who created it, "shared" any user of the project.
	Ownership         string `yaml:"ownership"`
	MaxSecurityGroups int    `yaml:"max_security_groups"`
	MaxRulesPerGroup  int    `yaml:"max_rules_per_group"`
	// MaxNICsPerServer and MaxVolumesPerServer bound the ports (new and
	// existing) and the existing volumes of one server (0: no limit, though never
	// more than 6, which is what the server's metadata can record).
	MaxNICsPerServer    int `yaml:"max_nics_per_server"`
	MaxVolumesPerServer int `yaml:"max_volumes_per_server"`
	// AllowedPublicKeyDirs are the directories, besides the key directory, a
	// public key file may be read from.
	AllowedPublicKeyDirs []string `yaml:"allowed_public_key_dirs"`
}

// Audit says where mutations are recorded.
type Audit struct {
	// File is the append-only JSON Lines file of mutations.
	File string `yaml:"file"`
}

var (
	namePrefixPattern  = regexp.MustCompile(`^([a-z][a-z0-9-]{0,20})?$`)
	sshUserPattern     = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	mountPrefixPattern = regexp.MustCompile(`^(/[A-Za-z0-9_-]+)+$`)
	yamlLinePattern    = regexp.MustCompile(`^(?:yaml: )?line (\d+): (.*)$`)
)

// defaultConfig is what the file's absence of a key means.
func defaultConfig() *Config {
	return &Config{
		Defaults: Defaults{KeyDirectory: "~/.local/share/devstack-mcp-server/keys"},
		Policy: Policy{
			MaxServers:           5,
			MaxVolumes:           10,
			MaxPorts:             10,
			AllowedMountPrefixes: []string{"/data", "/mnt", "/srv"},
			MaxVCPUs:             8,
			MaxRAMMB:             16384,
			MaxVolumeGB:          200,
			NamePrefix:           "mcp-",
			MaxWaitSeconds:       600,

			MaxMutationsPerMinute: 30,
			MaxNICsPerServer:      4,
			MaxVolumesPerServer:   4,
			Ownership:             OwnershipUser,
			MaxSecurityGroups:     10,
			MaxRulesPerGroup:      20,
		},
		Audit:       Audit{File: "~/.local/state/devstack-mcp-server/audit.jsonl"},
		Credentials: defaultCredentials(),
	}
}

// Issue is one problem found in a file.
type Issue struct {
	// Path is the dotted path of the setting (empty for a syntax problem).
	Path string
	// Message says what is wrong.
	Message string
	// Line is the line of the setting in the file, or 0 if unknown.
	Line int
}

func (i Issue) String() string {
	var b strings.Builder
	if i.Line > 0 {
		fmt.Fprintf(&b, "line %d: ", i.Line)
	}
	if i.Path != "" {
		b.WriteString(i.Path + ": ")
	}
	b.WriteString(i.Message)
	return b.String()
}

// ValidationError lists every problem of a file, so that one run of
// "config check" shows them all.
type ValidationError struct {
	// File is the path of the file.
	File string
	// Issues are the problems found.
	Issues []Issue
}

// Error implements error.
func (e *ValidationError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s: %d problem(s)", e.File, len(e.Issues))
	for _, issue := range e.Issues {
		b.WriteString("\n  " + issue.String())
	}
	return b.String()
}

// Parse parses and validates the policy file's content. It does not touch the
// file system: Load adds the checks that need it.
func Parse(data []byte) (*Config, error) {
	cfg, _, issues := parse(data)
	if len(issues) > 0 {
		return nil, &ValidationError{File: "configuration", Issues: issues}
	}
	return cfg, nil
}

// parse decodes strictly and validates; the returned lines map the dotted
// paths to lines of the file.
func parse(data []byte) (*Config, lineMap, []Issue) {
	cfg := defaultConfig()
	lines := collectLines(data)

	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	var issues []Issue
	if err := decoder.Decode(cfg); err != nil && !errors.Is(err, io.EOF) {
		var typeErr *yaml.TypeError
		if !errors.As(err, &typeErr) {
			// a syntax error: nothing else can be said about the file
			return nil, lines, issuesFromYAMLError(err)
		}
		// the decoder went on past an unknown key or a wrong type, so the rest
		// of the file can be validated and every problem reported at once
		issues = issuesFromYAMLError(err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, lines, []Issue{{Message: "the file must hold a single YAML document"}}
	}
	issues = append(issues, cfg.validate(lines)...)
	if len(issues) > 0 {
		sort.SliceStable(issues, func(i, j int) bool { return issues[i].Line < issues[j].Line })
		return nil, lines, issues
	}
	return cfg, lines, nil
}

// issuesFromYAMLError turns a decoder's error into issues with their lines.
// The policy file holds no credentials, so the decoder's messages are safe.
func issuesFromYAMLError(err error) []Issue {
	var typeErr *yaml.TypeError
	var messages []string
	if errors.As(err, &typeErr) {
		messages = typeErr.Errors
	} else {
		messages = []string{err.Error()}
	}
	issues := make([]Issue, 0, len(messages))
	for _, message := range messages {
		issue := Issue{Message: message}
		if m := yamlLinePattern.FindStringSubmatch(message); m != nil {
			fmt.Sscanf(m[1], "%d", &issue.Line) //nolint:errcheck // the pattern guarantees digits
			issue.Message = m[2]
		}
		issues = append(issues, issue)
	}
	return issues
}

// addIssue records a problem with the value at path.
type addIssue func(path, format string, args ...any)

// validate checks the values that parsing cannot; it does no I/O.
func (c *Config) validate(lines lineMap) []Issue {
	var issues []Issue
	add := func(path, format string, args ...any) {
		issues = append(issues, Issue{Path: path, Message: fmt.Sprintf(format, args...), Line: lines.of(path)})
	}

	if strings.TrimSpace(c.Cloud) == "" {
		add("cloud", "cloud is required: the name of the cloud in clouds.yaml")
	}
	c.Credentials.validate(add)
	c.validateNames(add)
	c.validateLimits(add)
	c.validateLists(add)
	c.validateSSHSources(add)
	c.validateIngress(add)
	if c.Policy.Ownership != OwnershipUser && c.Policy.Ownership != OwnershipShared {
		add("policy.ownership", "must be %q or %q, got %q", OwnershipUser, OwnershipShared, c.Policy.Ownership)
	}
	return issues
}

// validateNames checks the defaults, the features and the images.
func (c *Config) validateNames(add addIssue) {
	checkDefault := func(path, value string, allowed []string, what string) {
		if value != "" && len(allowed) > 0 && !contains(allowed, value) {
			add(path, "%q is not in the allowed %s list %v", value, what, allowed)
		}
	}
	checkDefault("defaults.image", c.Defaults.Image, c.Policy.AllowedImages, "image")
	checkDefault("defaults.flavor", c.Defaults.Flavor, c.Policy.AllowedFlavors, "flavor")
	checkDefault("defaults.network", c.Defaults.Network, c.Policy.AllowedNetworks, "network")

	for name := range c.Features {
		if !knownFeature(name) {
			add("features."+name, "no such feature; the features are %s", strings.Join(FeatureNames, ", "))
		}
	}
	for name, image := range c.Images {
		if !sshUserPattern.MatchString(image.SSHUser) {
			add("images."+name+".ssh_user", "must be a login name (lower case letters, digits, '_' and '-'), got %q", image.SSHUser)
		}
	}
}

// validateLimits checks the numbers of the policy and the name prefix.
func (c *Config) validateLimits(add addIssue) {
	for _, limit := range []struct {
		path  string
		value int
	}{
		{"policy.max_servers", c.Policy.MaxServers},
		{"policy.max_vcpus", c.Policy.MaxVCPUs},
		{"policy.max_ram_mb", c.Policy.MaxRAMMB},
		{"policy.max_volume_gb", c.Policy.MaxVolumeGB},
		{"policy.max_mutations_per_minute", c.Policy.MaxMutationsPerMinute},
		{"policy.max_nics_per_server", c.Policy.MaxNICsPerServer},
		{"policy.max_volumes_per_server", c.Policy.MaxVolumesPerServer},
		{"policy.max_volumes", c.Policy.MaxVolumes},
		{"policy.max_ports", c.Policy.MaxPorts},
		{"policy.max_security_groups", c.Policy.MaxSecurityGroups},
		{"policy.max_rules_per_group", c.Policy.MaxRulesPerGroup},
	} {
		if limit.value < 0 {
			add(limit.path, "must not be negative (0 means no limit)")
		}
	}
	if c.Policy.MaxWaitSeconds <= 0 {
		add("policy.max_wait_seconds", "must be positive")
	}
	if !namePrefixPattern.MatchString(c.Policy.NamePrefix) {
		add("policy.name_prefix", "must be empty or start with a lower case letter and hold only lower case letters, digits and '-' (up to 21 characters), got %q", c.Policy.NamePrefix)
	}
}

// validateLists checks the entries of the allow lists.
func (c *Config) validateLists(add addIssue) {
	for _, cidr := range c.Policy.AllowedFixedIPRanges {
		if _, err := netip.ParsePrefix(cidr); err != nil {
			add("policy.allowed_fixed_ip_ranges", notCIDR, cidr)
		}
	}
	for _, dir := range c.Policy.AllowedMountPrefixes {
		if !mountPrefixPattern.MatchString(dir) || path.Clean(dir) != dir {
			add("policy.allowed_mount_prefixes", "%q must be a clean absolute directory other than /", dir)
		}
	}
	checkRefs(add, "policy.allowed_ports", c.Policy.AllowedPorts)
	checkRefs(add, "policy.allowed_volumes", c.Policy.AllowedVolumes)
	for _, dir := range c.Policy.AllowedPublicKeyDirs {
		if !filepath.IsAbs(ExpandPath(dir)) {
			add("policy.allowed_public_key_dirs", "%q must be an absolute path (or start with ~/)", dir)
		}
	}
}

// checkRefs checks an allow list of ports or volumes.
func checkRefs(add addIssue, path string, list []string) {
	for _, ref := range list {
		if strings.TrimSpace(ref) == "" || strings.IndexFunc(ref, unicode.IsControl) >= 0 {
			add(path, "an entry must be a port or volume name or id, without control characters")
		}
	}
}

// notCIDR is the complaint about an entry of a list of CIDRs.
const notCIDR = "%q is not a CIDR prefix"

func (c *Config) validateSSHSources(add addIssue) {
	for _, cidr := range c.Policy.SSHSourceCIDRs {
		prefix, err := netip.ParsePrefix(cidr)
		switch {
		case err != nil:
			add("policy.ssh_source_cidrs", notCIDR, cidr)
		case prefix.Bits() == 0 && !c.Features[FeatureSSHWorldOpen]:
			add("policy.ssh_source_cidrs", "%q opens SSH to the world: enable the feature ssh.world_open to allow it", cidr)
		}
	}
}

// The values of policy.ownership.
const (
	OwnershipUser   = "user"
	OwnershipShared = "shared"
)

// validateIngress checks the limits of the security group rules.
func (c *Config) validateIngress(add addIssue) {
	for _, entry := range c.Policy.AllowedIngressPorts {
		if _, err := ParseIngressPorts(entry); err != nil {
			add("policy.allowed_ingress_ports", "%q: %v", entry, err)
		}
	}
	for _, cidr := range c.Policy.IngressSourceCIDRs {
		prefix, err := netip.ParsePrefix(cidr)
		switch {
		case err != nil:
			add("policy.ingress_source_cidrs", notCIDR, cidr)
		case prefix.Bits() == 0 && !c.Features[FeatureIngressWorldOpen]:
			add("policy.ingress_source_cidrs", "%q opens ports to the world: enable the feature ingress.world_open to allow it", cidr)
		}
	}
}

func contains(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

// Load reads, parses and validates the policy file, expands the paths in it
// and checks the ones that already exist.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("reading the policy file: %w", err)
	}
	cfg, lines, issues := parse(data)
	if len(issues) > 0 {
		return nil, &ValidationError{File: path, Issues: issues}
	}
	cfg.CloudsFile = ExpandPath(cfg.CloudsFile)
	cfg.Defaults.KeyDirectory = ExpandPath(cfg.Defaults.KeyDirectory)
	cfg.Audit.File = ExpandPath(cfg.Audit.File)
	cfg.Credentials.Vault.CAFile = ExpandPath(cfg.Credentials.Vault.CAFile)
	cfg.Credentials.Vault.CloudCAFile = ExpandPath(cfg.Credentials.Vault.CloudCAFile)
	for i, dir := range cfg.Policy.AllowedPublicKeyDirs {
		cfg.Policy.AllowedPublicKeyDirs[i] = ExpandPath(dir)
	}

	if issue := checkPrivateDirectory(cfg.Defaults.KeyDirectory); issue != "" {
		issues = append(issues, Issue{Path: "defaults.key_directory", Message: issue, Line: lines.of("defaults.key_directory")})
	}
	if len(issues) > 0 {
		return nil, &ValidationError{File: path, Issues: issues}
	}
	return cfg, nil
}

// checkPrivateDirectory returns a problem with dir, or "" if it is fine; a
// directory that does not exist yet is created later with the right mode.
func checkPrivateDirectory(dir string) string {
	info, err := os.Stat(dir)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return ""
	case err != nil:
		return fmt.Sprintf("cannot be inspected: %v", err)
	case !info.IsDir():
		return fmt.Sprintf("%s is not a directory", dir)
	case info.Mode().Perm() != 0o700:
		return fmt.Sprintf("%s must be accessible by its owner only (mode 0700, found %04o): run chmod 700 %s", dir, info.Mode().Perm(), dir)
	}
	return ""
}

// ExpandPath expands a leading "~" to the user's home directory.
func ExpandPath(path string) string {
	if path != "~" && !strings.HasPrefix(path, "~/") {
		return path
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return path
	}
	return filepath.Join(home, strings.TrimPrefix(path, "~"))
}

// ResolvePath finds the policy file: the explicit path, else $DEVSTACK_MCP_CONFIG,
// else ./devstack-mcp-server.yaml, else ~/.config/devstack-mcp-server/config.yaml.
func ResolvePath(explicit string) (string, error) {
	if explicit == "" {
		explicit = os.Getenv(EnvConfig)
	}
	if explicit != "" {
		path := ExpandPath(explicit)
		if _, err := os.Stat(path); err != nil { //nolint:gosec // G703: the path is the operator's own configuration, which the threat model trusts
			return "", fmt.Errorf("the policy file: %w", err)
		}
		return path, nil
	}
	candidates := []string{"devstack-mcp-server.yaml", ExpandPath("~/.config/devstack-mcp-server/config.yaml")}
	for _, candidate := range candidates {
		if _, err := os.Stat(candidate); err == nil {
			return filepath.Abs(candidate)
		}
	}
	return "", fmt.Errorf("no policy file found: give --config or set %s, or create one of %s", EnvConfig, strings.Join(candidates, ", "))
}
