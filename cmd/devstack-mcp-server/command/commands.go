package command

import (
	"github.com/dihedron/devstack-mcp-server/internal/command/cloud"
	"github.com/dihedron/devstack-mcp-server/internal/command/config"
	"github.com/dihedron/devstack-mcp-server/internal/command/connect"
	"github.com/dihedron/devstack-mcp-server/internal/command/serve"
	"github.com/dihedron/devstack-mcp-server/internal/command/version"
)

// Commands is the set of root commands.
type Commands struct {
	// Version prints the program version information.
	Version version.Version `command:"version" alias:"v" description:"Print program version information."`
	// Serve runs the MCP server over stdio.
	Serve serve.Serve `command:"serve" description:"Run the MCP server over stdio."`
	// Connect carries MCP between standard input and output and the service.
	Connect connect.Connect `command:"connect" description:"Connect to the server running as a service."`
	// Config groups the commands on the configuration files.
	Config config.Config `command:"config" description:"Check and show the configuration."`
	// Cloud groups the commands on the cloud itself.
	Cloud cloud.Cloud `command:"cloud" description:"Check the cloud."`
}
