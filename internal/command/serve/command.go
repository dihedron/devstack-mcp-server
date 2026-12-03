package serve

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/dihedron/devstack-mcp-server/internal/audit"
	"github.com/dihedron/devstack-mcp-server/internal/config"
	"github.com/dihedron/devstack-mcp-server/internal/devstack"
	"github.com/dihedron/devstack-mcp-server/internal/keys"
	"github.com/dihedron/devstack-mcp-server/internal/policy"
	"github.com/dihedron/devstack-mcp-server/internal/tools"
	"github.com/dihedron/devstack-mcp-server/pkg/metadata"
	"github.com/mark3labs/mcp-go/server"
)

// Serve is the command that runs the MCP server over stdio. The connection
// settings come from the configuration files, never from the command line: a
// password there would show in the process list.
type Serve struct {
	config.Options
}

// Execute is the real implementation of the Serve command.
func (cmd *Serve) Execute(args []string) error {
	// a configuration that does not validate stops the server here, not at the
	// first tool call
	resolved, err := config.Resolve(cmd.Options)
	if err != nil {
		return fmt.Errorf("invalid configuration: %w", err)
	}
	// the client authenticates at its first call; building it checks the way
	// to authenticate and the CA bundle now
	client, err := devstack.New(resolved.Cloud)
	if err != nil {
		return fmt.Errorf("preparing the cloud client: %w", err)
	}
	rules, err := policy.New(resolved.Config.Policy)
	if err != nil {
		return fmt.Errorf("preparing the policy: %w", err)
	}

	store, err := keys.NewStore(resolved.Config.Defaults.KeyDirectory)
	if err != nil {
		return fmt.Errorf("preparing the key directory: %w", err)
	}
	log, err := audit.Open(resolved.Config.Audit.File)
	if err != nil {
		return fmt.Errorf("preparing the audit log: %w", err)
	}
	defer func() {
		if err := log.Close(); err != nil {
			slog.Error("closing the audit log", "error", err)
		}
	}()

	mcpServer := server.NewMCPServer("DevStack", metadata.Version,
		server.WithToolCapabilities(false), server.WithRecovery())
	if err := tools.Register(mcpServer, tools.Deps{
		Client: client, Policy: rules, Config: resolved.Config, Cloud: resolved.Cloud.Name, Keys: store, Audit: log,
	}); err != nil {
		return fmt.Errorf("registering the tools: %w", err)
	}

	slog.Info("serving MCP over stdio", "cloud", resolved.Cloud.Name, "config", resolved.ConfigPath)
	// SIGTERM and SIGINT cancel the server's context: that is a normal stop
	if err := server.ServeStdio(mcpServer); err != nil && !errors.Is(err, context.Canceled) {
		return fmt.Errorf("server error: %w", err)
	}
	return nil
}
