package serve

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/dihedron/devstack-mcp-server/pkg/metadata"
	"github.com/mark3labs/mcp-go/server"
)

// Serve is the command that runs the MCP server over stdio. The connection
// settings come from the configuration files, never from the command line: a
// password there would show in the process list.
type Serve struct{}

// Execute is the real implementation of the Serve command.
func (cmd *Serve) Execute(args []string) error {
	mcpServer := server.NewMCPServer("DevStack", metadata.Version, server.WithToolCapabilities(false))

	slog.Info("serving MCP over stdio")
	// SIGTERM and SIGINT cancel the server's context: that is a normal stop
	if err := server.ServeStdio(mcpServer); err != nil && !errors.Is(err, context.Canceled) {
		return fmt.Errorf("server error: %w", err)
	}
	return nil
}
