package config

// The system configuration, for a machine shared with the agent: when it
// exists it is the only one, and the process takes nothing from its caller.

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"
)

// These are variables for tests only: nothing at run time can change them.
var (
	systemPath = "/etc/devstack-mcp-server/config.yaml"
	// the ownership checks walk up from the file to here
	systemRoot         = "/"
	systemOwner uint32 = 0
	// where systemd puts the credentials of system services; users cannot
	// create anything there
	credentialsRoot = "/run/credentials"
)

// keptEnv is what survives Harden: the log level, the configuration variable so
// that it can be refused rather than silently ignored, and the credential
// directory, which is believed only where systemd makes it.
var keptEnv = []string{"DEVSTACK_MCP_SERVER_LOG_LEVEL", EnvConfig, envCredentials}

// SystemMode reports whether there is a system configuration. A file that
// cannot be inspected counts as there: the server fails rather than falls back.
func SystemMode() bool {
	_, err := os.Lstat(systemPath)
	return err == nil || (!errors.Is(err, fs.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR))
}

// Harden drops the caller's environment and forbids core dumps and tracing. It
// must run before anything reads the environment.
func Harden() error {
	kept := map[string]string{}
	for _, name := range keptEnv {
		if value, set := os.LookupEnv(name); set {
			kept[name] = value
		}
	}
	os.Clearenv()
	for name, value := range kept {
		if err := os.Setenv(name, value); err != nil {
			return fmt.Errorf("setting %s: %w", name, err)
		}
	}
	// the home directory from the user database: with HOME unset there is
	// nothing else for it to come from
	account, err := user.Current()
	if err != nil || !filepath.IsAbs(account.HomeDir) {
		return fmt.Errorf("the user database has no home directory for uid %d", os.Getuid())
	}
	if err := os.Setenv("HOME", account.HomeDir); err != nil {
		return fmt.Errorf("setting HOME: %w", err)
	}
	return noDumps()
}

// configPath is the policy file to read.
func configPath(opts Options) (string, error) {
	if !SystemMode() {
		return ResolvePath(opts.Config)
	}
	var refused []string
	if opts.Config != "" {
		refused = append(refused, "--config")
	}
	if os.Getenv(EnvConfig) != "" {
		refused = append(refused, "$"+EnvConfig)
	}
	if opts.Cloud != "" {
		refused = append(refused, "--cloud")
	}
	if len(refused) > 0 {
		return "", fmt.Errorf("%s: not accepted, because %s exists and is the only configuration", strings.Join(refused, ", "), systemPath)
	}
	if err := checkSystemFile(systemPath); err != nil {
		return "", err
	}
	return systemPath, nil
}

// checkSystemFile refuses a system configuration that somebody but its owner
// could have changed or replaced: the file, where it really is, and every
// directory above it.
func checkSystemFile(path string) error {
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return fmt.Errorf("the system configuration: %w", err)
	}
	root, err := filepath.EvalSymlinks(systemRoot)
	if err != nil {
		return fmt.Errorf("the system configuration: %w", err)
	}
	for p := real; ; p = filepath.Dir(p) {
		info, err := os.Lstat(p)
		if err != nil {
			return fmt.Errorf("the system configuration: %w", err)
		}
		stat, known := info.Sys().(*syscall.Stat_t)
		if !known || stat.Uid != systemOwner {
			return fmt.Errorf("the system configuration is not safe: %s must be owned by uid %d", p, systemOwner)
		}
		if info.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("the system configuration is not safe: %s is writable by group or others (mode %04o)", p, info.Mode().Perm())
		}
		if p == root || p == filepath.Dir(p) {
			return nil
		}
	}
}

const envCredentials = "CREDENTIALS_DIRECTORY"

// inCredentials reports whether path is inside a directory of systemd's
// credentials.
func inCredentials(path string) bool {
	return strings.HasPrefix(filepath.Clean(path), filepath.Clean(credentialsRoot)+string(filepath.Separator))
}

// credentialFile is the file of this name among the credentials of the unit.
func credentialFile(opts Options, name string) (string, error) {
	if !opts.Service {
		return "", fmt.Errorf("$%s is accepted with serve --service only", envCredentials)
	}
	dir := os.Getenv(envCredentials)
	if !filepath.IsAbs(dir) || !inCredentials(dir) {
		return "", fmt.Errorf("$%s must be a directory under %s: is LoadCredential= set on the unit?", envCredentials, credentialsRoot)
	}
	if !filepath.IsLocal(name) {
		return "", fmt.Errorf("clouds_file: %q is not a file of $%s", name, envCredentials)
	}
	return filepath.Join(dir, name), nil
}

// checkSystemPaths refuses, in the system configuration, a path that would be
// read relative to the directory the caller chose to start in.
func checkSystemPaths(cfg *Config) error {
	for name, path := range map[string]string{
		"clouds_file": cfg.CloudsFile, "defaults.key_directory": cfg.Defaults.KeyDirectory, "audit.file": cfg.Audit.File,
		"credentials.vault.ca_file": cfg.Credentials.Vault.CAFile, "credentials.vault.cloud_ca_file": cfg.Credentials.Vault.CloudCAFile,
	} {
		if path != "" && !filepath.IsAbs(path) {
			return fmt.Errorf("%s: %s must be an absolute path (or start with ~/) in the system configuration", systemPath, name)
		}
	}
	return nil
}
