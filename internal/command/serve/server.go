package serve

import (
	_ "embed"
	"encoding/base64"

	"github.com/dihedron/devstack-mcp-server/pkg/metadata"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

// icon is the logo (docs/common/artwork/logo.svg) at 128x128, which clients
// may show beside the server's name.
//
//go:embed icon.png
var icon []byte

// newMCPServer is the MCP server, before its tools are registered.
func newMCPServer() *server.MCPServer {
	return server.NewMCPServer("DevStack", metadata.Version,
		server.WithToolCapabilities(false), server.WithRecovery(),
		server.WithIcons(mcp.Icon{
			Src:      "data:image/png;base64," + base64.StdEncoding.EncodeToString(icon),
			MIMEType: "image/png",
			Sizes:    []string{"128x128"},
		}))
}
