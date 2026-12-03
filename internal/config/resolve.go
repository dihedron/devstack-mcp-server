package config

import (
	"fmt"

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
	configPath, err := ResolvePath(opts.Config)
	if err != nil {
		return nil, err
	}
	cfg, err := Load(configPath)
	if err != nil {
		return nil, err
	}
	if opts.Cloud != "" {
		cfg.Cloud = opts.Cloud
	}
	cloudsPath, err := FindCloudsFile(cfg.CloudsFile)
	if err != nil {
		return nil, err
	}
	cloud, err := LoadCloud(cloudsPath, cfg.Cloud, cfg.AllowInsecureTLS)
	if err != nil {
		return nil, err
	}
	return &Resolved{Config: cfg, Cloud: cloud, ConfigPath: configPath, CloudsPath: cloudsPath}, nil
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
