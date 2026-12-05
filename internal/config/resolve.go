package config

import (
	"fmt"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Resolved is the configuration the server runs with: the policy file and the
// cloud it points to, both validated.
type Resolved struct {
	// Config is the policy file.
	Config *Config
	// Cloud is the entry of clouds.yaml, merged with secure.yaml.
	Cloud *Cloud
	// ConfigPath and CloudsPath are the files they were read from.
	ConfigPath, CloudsPath string
}

// Resolve finds, reads and validates both files. It does no network I/O.
func Resolve(opts Options) (*Resolved, error) {
	if opts.Service && !SystemMode() {
		return nil, fmt.Errorf("serve --service needs the system configuration, %s", systemPath)
	}
	path, err := configPath(opts)
	if err != nil {
		return nil, err
	}
	cfg, err := Load(path)
	if err != nil {
		return nil, err
	}
	if SystemMode() {
		if name, ok := strings.CutPrefix(cfg.CloudsFile, "$"+envCredentials+"/"); ok {
			if cfg.CloudsFile, err = credentialFile(opts, name); err != nil {
				return nil, fmt.Errorf("%s: %w", path, err)
			}
		}
		if err := checkSystemPaths(cfg); err != nil {
			return nil, err
		}
	}
	if opts.Cloud != "" {
		cfg.Cloud = opts.Cloud
	}
	if cfg.Credentials.Source == SourceVault {
		// a vault of the caller's own would be handed the server's identity
		if !SystemMode() {
			return nil, fmt.Errorf("%s: credentials.source: %s is accepted from the system configuration (%s) only", path, SourceVault, systemPath)
		}
		// the credentials are read at the first call: until then the cloud is
		// a name and a CA bundle
		return &Resolved{Config: cfg, Cloud: &Cloud{Name: cfg.Cloud, CACert: cfg.Credentials.Vault.CloudCAFile}, ConfigPath: path}, nil
	}
	cloudsPath, err := FindCloudsFile(cfg.CloudsFile)
	if err != nil {
		return nil, err
	}
	cloud, err := LoadCloud(cloudsPath, cfg.Cloud, cfg.AllowInsecureTLS)
	if err != nil {
		return nil, err
	}
	return &Resolved{Config: cfg, Cloud: cloud, ConfigPath: path, CloudsPath: cloudsPath}, nil
}

// Show renders the effective configuration as YAML, every secret masked.
func (r *Resolved) Show() (string, error) {
	view := struct {
		ConfigFile string  `yaml:"config_file"`
		CloudsFile string  `yaml:"clouds_file"`
		CloudName  string  `yaml:"cloud_name"`
		Config     *Config `yaml:"config"`
		Cloud      *Cloud  `yaml:"cloud"`
	}{r.ConfigPath, r.CloudsPath, r.Cloud.Name, r.Config, r.Cloud}
	out, err := yaml.Marshal(view)
	if err != nil {
		return "", fmt.Errorf("rendering the configuration: %w", err)
	}
	return string(out), nil
}
