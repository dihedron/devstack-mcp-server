package serve

import (
	"bytes"
	"context"
	"encoding/base64"
	"image/png"
	"strings"
	"testing"

	"github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/mcp"
)

func TestServerAnnouncesItsIcon(t *testing.T) {
	session, err := client.NewInProcessClient(newMCPServer())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = session.Close() }()
	request := mcp.InitializeRequest{}
	request.Params.ProtocolVersion = mcp.LATEST_PROTOCOL_VERSION
	result, err := session.Initialize(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	icons := result.ServerInfo.Icons
	if len(icons) != 1 {
		t.Fatalf("icons: %d", len(icons))
	}
	data, found := strings.CutPrefix(icons[0].Src, "data:image/png;base64,")
	raw, err := base64.StdEncoding.DecodeString(data)
	if !found || err != nil {
		t.Fatalf("not a PNG data URI: %v", err)
	}
	size, err := png.DecodeConfig(bytes.NewReader(raw))
	if err != nil || size.Width != 128 || size.Height != 128 {
		t.Fatalf("size %dx%d, %v", size.Width, size.Height, err)
	}
}
