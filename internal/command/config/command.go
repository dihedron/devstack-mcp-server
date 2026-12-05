// Package config holds the "config" commands: check and show.
package config

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/dihedron/devstack-mcp-server/internal/config"
)

// Config is the group of commands on the configuration files.
type Config struct {
	// Check validates both files without touching the network.
	Check Check `command:"check" description:"Validate the policy file and clouds.yaml (no network access)."`
	// Show prints the effective configuration, secrets masked.
	Show Show `command:"show" description:"Print the effective configuration, with secrets masked."`
}

// Check is the command that validates the configuration.
type Check struct {
	config.Options
	out io.Writer // stdout unless a test says otherwise
}

// Execute is the real implementation of the Check command.
func (cmd *Check) Execute(args []string) error {
	resolved, err := config.Resolve(cmd.Options)
	if err != nil {
		return fmt.Errorf("configuration check failed: %w", err)
	}
	out := writer(cmd.out)
	if resolved.Config.Credentials.Source == config.SourceVault {
		v := resolved.Config.Credentials.Vault
		_, _ = fmt.Fprintf(out, "policy file : %s: ok\ncredentials : vault %s, role %s, secret %s/%s\n", resolved.ConfigPath, v.Address, v.Role, v.KVMount, v.Secret)
		return nil
	}
	cloud := resolved.Cloud
	authType := cloud.AuthType
	if authType == "" {
		authType = "password"
	}
	_, _ = fmt.Fprintf(out, "policy file : %s: ok\n", resolved.ConfigPath)
	_, _ = fmt.Fprintf(out, "clouds file : %s: ok\n", resolved.CloudsPath)
	_, _ = fmt.Fprintf(out, "cloud       : %s (%s, %s)\n", cloud.Name, authType, cloud.Auth.AuthURL)
	_, _ = fmt.Fprintf(out, "TLS verify  : %t\n", cloud.TLSVerify())
	return nil
}

// Show is the command that prints the effective configuration.
type Show struct {
	config.Options
	out io.Writer // stdout unless a test says otherwise
}

// Execute is the real implementation of the Show command.
func (cmd *Show) Execute(args []string) error {
	// the set-group-ID binary can read the system configuration; its caller,
	// and the caller's agent, must not see it through this command
	if config.SystemMode() && os.Getuid() != 0 {
		return errors.New("config show is for root only when there is a system configuration")
	}
	resolved, err := config.Resolve(cmd.Options)
	if err != nil {
		return fmt.Errorf("reading the configuration: %w", err)
	}
	text, err := resolved.Show()
	if err != nil {
		return err
	}
	_, err = io.WriteString(writer(cmd.out), text)
	return err
}

func writer(w io.Writer) io.Writer {
	if w == nil {
		return os.Stdout
	}
	return w
}
