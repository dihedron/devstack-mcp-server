package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dihedron/devstack-mcp-server/internal/config"
	"github.com/dihedron/devstack-mcp-server/internal/devstack"
	"github.com/dihedron/devstack-mcp-server/internal/policy"
	"github.com/dihedron/devstack-mcp-server/test/fakecloud"
	"github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

const (
	idBuild  = "11111111-1111-1111-1111-111111111111"
	idLegacy = "22222222-2222-2222-2222-222222222222"
)

// env is a fake cloud, the real client, and an MCP session on the tools.
type env struct {
	t      *testing.T
	fake   *fakecloud.Cloud
	cfg    *config.Config
	mcp    *client.Client
	keyDir string
}

// baseConfig is a policy in the spirit of the specification's example.
func baseConfig(keyDir string) *config.Config {
	return &config.Config{
		Cloud:    "test",
		Defaults: config.Defaults{KeyDirectory: keyDir, Image: "ubuntu-24.04", Flavor: "m1.small", Network: "private"},
		Images:   map[string]config.Image{"ubuntu-24.04": {SSHUser: "ubuntu"}},
		Policy: config.Policy{
			MaxServers: 5, MaxVCPUs: 8, MaxRAMMB: 16384, MaxVolumeGB: 200, NamePrefix: "mcp-",
			SSHSourceCIDRs: []string{"10.0.0.0/8"}, AllowFloatingIPs: true, AllowDelete: true, MaxWaitSeconds: 600,
		},
	}
}

// newEnv builds the environment; mutate adjusts the configuration before the
// tools are registered.
func newEnv(t *testing.T, mutate func(*config.Config)) *env {
	t.Helper()
	fake := fakecloud.New(t)
	seed(fake)
	keyDir := filepath.Join(t.TempDir(), "keys") // created, 0700, by the key store when a test needs it
	cfg := baseConfig(keyDir)
	if mutate != nil {
		mutate(cfg)
	}

	cloud := &config.Cloud{Name: "test", Auth: config.Auth{
		AuthURL: fake.AuthURL(), Username: fakecloud.DefaultUser, Password: config.Secret(fakecloud.DefaultPassword),
		UserDomainName: fakecloud.DefaultDomain, ProjectName: fakecloud.DefaultProject,
	}, RegionName: fakecloud.DefaultRegion}
	cl, err := devstack.New(cloud)
	if err != nil {
		t.Fatal(err)
	}
	pol, err := policy.New(cfg.Policy)
	if err != nil {
		t.Fatal(err)
	}
	srv := server.NewMCPServer("test", "0")
	if err := Register(srv, Deps{Client: cl, Policy: pol, Config: cfg, Cloud: "test"}); err != nil {
		t.Fatal(err)
	}
	session, err := client.NewInProcessClient(srv)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := session.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = session.Close() })
	init := mcp.InitializeRequest{}
	init.Params.ProtocolVersion = mcp.LATEST_PROTOCOL_VERSION
	init.Params.ClientInfo = mcp.Implementation{Name: "test", Version: "0"}
	if _, err := session.Initialize(ctx, init); err != nil {
		t.Fatal(err)
	}
	return &env{t: t, fake: fake, cfg: cfg, mcp: session, keyDir: keyDir}
}

// seed puts something of everything in the fake cloud.
func seed(fake *fakecloud.Cloud) {
	fake.AddImage(fakecloud.Image{ID: "img-1", Name: "ubuntu-24.04", Status: "active", MinDiskGB: 5, MinRAMMB: 512, Properties: map[string]string{"os_admin_user": "ubuntu"}})
	fake.AddImage(fakecloud.Image{ID: "img-2", Name: "rocky-9", Status: "active", Properties: map[string]string{"os_admin_user": "rocky"}})
	fake.AddImage(fakecloud.Image{ID: "img-3", Name: "windows", Status: "active"})
	fake.AddFlavor(fakecloud.Flavor{ID: "f-1", Name: "m1.small", VCPUs: 1, RAMMB: 2048, DiskGB: 20})
	fake.AddFlavor(fakecloud.Flavor{ID: "f-2", Name: "m1.medium", VCPUs: 2, RAMMB: 4096, DiskGB: 40})
	fake.AddFlavor(fakecloud.Flavor{ID: "f-3", Name: "m1.huge", VCPUs: 32, RAMMB: 131072, DiskGB: 500})
	fake.AddNetwork(fakecloud.Network{ID: "net-1", Name: "private", CIDRs: []string{"10.0.0.0/24"}})
	fake.AddNetwork(fakecloud.Network{ID: "net-2", Name: "public", External: true, CIDRs: []string{"203.0.113.0/24"}})
	fake.AddKeypair(fakecloud.Keypair{Name: "mcp-build-1", Type: "ssh", Fingerprint: "aa:bb", PublicKey: "ssh-ed25519 AAAA-PUBLIC-BODY"})
	fake.AddKeypair(fakecloud.Keypair{Name: "someone-elses", Type: "ssh", Fingerprint: "cc:dd", PublicKey: "ssh-ed25519 BBBB-OTHER-BODY"})
	fake.AddServer(fakecloud.Server{
		ID: idBuild, Name: "mcp-build-1", ImageID: "img-1", FlavorID: "f-1", KeyName: "mcp-build-1",
		Metadata:       map[string]string{"managed-by": "devstack-mcp-server", "owner": "alice"},
		Addresses:      []fakecloud.Address{{Network: "private", Addr: "10.0.0.17"}, {Network: "private", Addr: "203.0.113.25", Floating: true}},
		SecurityGroups: []string{"mcp-ssh"},
		ConsoleLog:     "booting\nlogin: ready\n",
	})
	fake.AddServer(fakecloud.Server{
		ID: idLegacy, Name: "legacy-db", FlavorID: "f-2", Status: "ERROR", Fault: "No valid host was found",
		Addresses: []fakecloud.Address{{Network: "private", Addr: "10.0.0.40"}},
	})
}

// result is a tool's answer.
type result struct {
	IsError bool
	Text    string
	JSON    map[string]any
}

// call calls a tool and decodes its answer.
func (e *env) call(name string, args map[string]any) result {
	e.t.Helper()
	req := mcp.CallToolRequest{}
	req.Params.Name = name
	req.Params.Arguments = args
	res, err := e.mcp.CallTool(context.Background(), req)
	if err != nil {
		e.t.Fatalf("%s: %v", name, err)
	}
	out := result{IsError: res.IsError}
	for _, c := range res.Content {
		if text, ok := c.(mcp.TextContent); ok {
			out.Text += text.Text
		}
	}
	if err := json.Unmarshal([]byte(out.Text), &out.JSON); err != nil {
		e.t.Fatalf("%s: the answer is not a JSON object: %q", name, out.Text)
	}
	return out
}

// ok calls a tool that must succeed.
func (e *env) ok(name string, args map[string]any) result {
	e.t.Helper()
	res := e.call(name, args)
	if res.IsError {
		e.t.Fatalf("%s failed: %s", name, res.Text)
	}
	return res
}

// errorCode returns the code of a failed answer.
func (r result) errorCode() string {
	if !r.IsError {
		return ""
	}
	err, _ := r.JSON["error"].(map[string]any)
	code, _ := err["code"].(string)
	return code
}

// names lists the "name" of each element of a list in the answer.
func (r result) names(key string) []string {
	list, _ := r.JSON[key].([]any)
	var out []string
	for _, item := range list {
		m, _ := item.(map[string]any)
		out = append(out, fmt.Sprint(m["name"]))
	}
	return out
}

func (r result) String() string { return strings.TrimSpace(r.Text) }
