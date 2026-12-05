package devstack

import (
	"context"
	"strings"
	"testing"

	"github.com/dihedron/devstack-mcp-server/test/fakecloud"
)

// seeded is a fake cloud with something of everything.
func seeded(t *testing.T) (*Client, *fakecloud.Cloud) {
	t.Helper()
	fake := fakecloud.New(t)
	fake.AddImage(fakecloud.Image{ID: "img-1", Name: "ubuntu-24.04", Status: "active", MinDiskGB: 5, MinRAMMB: 512, Properties: map[string]string{"os_admin_user": "ubuntu"}})
	fake.AddImage(fakecloud.Image{ID: "img-2", Name: "rocky-9", Status: "active"})
	fake.AddFlavor(fakecloud.Flavor{ID: "f-1", Name: "m1.small", VCPUs: 1, RAMMB: 2048, DiskGB: 20})
	fake.AddFlavor(fakecloud.Flavor{ID: "f-2", Name: "m1.medium", VCPUs: 2, RAMMB: 4096, DiskGB: 40})
	fake.AddNetwork(fakecloud.Network{ID: "net-1", Name: "private", CIDRs: []string{"10.0.0.0/24", "10.0.1.0/24"}})
	fake.AddNetwork(fakecloud.Network{ID: "net-2", Name: "public", External: true, CIDRs: []string{"203.0.113.0/24"}})
	fake.AddKeypair(fakecloud.Keypair{Name: "mcp-build-1", Type: "ssh", Fingerprint: "aa:bb", PublicKey: "ssh-ed25519 AAAA public-body"})
	fake.AddKeypair(fakecloud.Keypair{Name: "someone-elses", Type: "ssh", Fingerprint: "cc:dd", PublicKey: "ssh-ed25519 BBBB other-body"})
	fake.AddServer(fakecloud.Server{
		ID: "11111111-1111-1111-1111-111111111111", Name: "mcp-build-1", ImageID: "img-1", FlavorID: "f-1", KeyName: "mcp-build-1",
		Metadata:       map[string]string{"managed-by": "devstack-mcp-server", "owner": "alice"},
		Addresses:      []fakecloud.Address{{Network: "private", Addr: "10.0.0.17"}, {Network: "private", Addr: "203.0.113.25", Floating: true}},
		SecurityGroups: []string{"mcp-ssh"},
		ConsoleLog:     "line 1\nline 2\nline 3\nline 4\nline 5\n",
	})
	fake.AddServer(fakecloud.Server{
		ID: "22222222-2222-2222-2222-222222222222", Name: "legacy-db", ImageID: "", FlavorID: "f-2", Status: "ERROR", Fault: "No valid host was found",
		Addresses: []fakecloud.Address{{Network: "private", Addr: "10.0.0.40"}},
	})
	return newClient(t, passwordCloud(fake)), fake
}

func TestReadImagesFlavorsNetworksKeypairs(t *testing.T) {
	client, _ := seeded(t)
	ctx := context.Background()

	images, err := client.Images(ctx)
	if err != nil || len(images) != 2 {
		t.Fatalf("images: %v %+v", err, images)
	}
	if images[0].Name != "ubuntu-24.04" || images[0].AdminUser != "ubuntu" || images[0].MinDiskGB != 5 || images[0].Status != "active" {
		t.Errorf("image: %+v", images[0])
	}

	flavors, err := client.Flavors(ctx)
	if err != nil || len(flavors) != 2 || flavors[1].Name != "m1.medium" || flavors[1].VCPUs != 2 || flavors[1].RAMMB != 4096 || flavors[1].DiskGB != 40 {
		t.Fatalf("flavors: %v %+v", err, flavors)
	}

	networks, err := client.Networks(ctx)
	if err != nil || len(networks) != 2 {
		t.Fatalf("networks: %v %+v", err, networks)
	}
	if n := networks[0]; n.Name != "private" || n.External || len(n.CIDRs) != 2 || n.CIDRs[0] != "10.0.0.0/24" {
		t.Errorf("private network: %+v", n)
	}
	if n := networks[1]; !n.External || n.CIDRs[0] != "203.0.113.0/24" {
		t.Errorf("public network: %+v", n)
	}

	keypairs, err := client.Keypairs(ctx)
	if err != nil || len(keypairs) != 2 || keypairs[0].Name != "mcp-build-1" || keypairs[0].Fingerprint != "aa:bb" || keypairs[0].Type != "ssh" {
		t.Fatalf("keypairs: %v %+v", err, keypairs)
	}
}

func TestReadServers(t *testing.T) {
	client, fake := seeded(t)
	servers, err := client.Servers(context.Background())
	if err != nil || len(servers) != 2 {
		t.Fatalf("servers: %v %+v", err, servers)
	}
	s := servers[0]
	if s.Name != "mcp-build-1" || s.Status != "ACTIVE" || s.ImageName != "ubuntu-24.04" || s.FlavorName != "m1.small" || s.KeyName != "mcp-build-1" {
		t.Errorf("server: %+v", s)
	}
	if s.Metadata["managed-by"] != "devstack-mcp-server" || len(s.SecurityGroups) != 1 || s.SecurityGroups[0] != "mcp-ssh" {
		t.Errorf("metadata or groups: %+v", s)
	}
	if len(s.Addresses) != 2 || s.Addresses[0].Floating || !s.Addresses[1].Floating || s.Addresses[1].Addr != "203.0.113.25" {
		t.Errorf("addresses: %+v", s.Addresses)
	}
	if s.FlavorVCPUs != 1 || s.FlavorRAMMB != 2048 {
		t.Errorf("the flavor's size must be known: %+v", s)
	}
	if s.Created.IsZero() {
		t.Error("created is missing")
	}
	// a server booted from a volume has no image; one in error has a fault
	if l := servers[1]; l.ImageID != "" || l.ImageName != "" || l.Fault != "No valid host was found" || l.Status != "ERROR" {
		t.Errorf("second server: %+v", l)
	}
	if fake.MutatingCalls() != 0 {
		t.Error("reading must not change anything")
	}
}

func TestFindServer(t *testing.T) {
	client, fake := seeded(t)
	ctx := context.Background()
	for _, ref := range []string{"mcp-build-1", "11111111-1111-1111-1111-111111111111"} {
		s, err := client.FindServer(ctx, ref)
		if err != nil || s.Name != "mcp-build-1" || s.ImageName != "ubuntu-24.04" {
			t.Errorf("%s: %v %+v", ref, err, s)
		}
	}
	if _, err := client.FindServer(ctx, "nope"); codeOf(err) != CodeNotFound {
		t.Errorf("a missing server is not_found: %v", err)
	}
	if _, err := client.FindServer(ctx, "33333333-3333-3333-3333-333333333333"); codeOf(err) != CodeNotFound {
		t.Errorf("a missing id is not_found: %v", err)
	}
	if _, err := client.FindServer(ctx, ""); codeOf(err) != CodeInvalidArgument {
		t.Errorf("an empty reference is invalid: %v", err)
	}
	// Nova does not keep names unique: a name that matches two servers must not pick one
	fake.AddServer(fakecloud.Server{ID: "44444444-4444-4444-4444-444444444444", Name: "mcp-build-1", ImageID: "img-1", FlavorID: "f-1"})
	_, err := client.FindServer(ctx, "mcp-build-1")
	if codeOf(err) != CodeConflict || !strings.Contains(err.Error(), "44444444") {
		t.Errorf("an ambiguous name is a conflict that lists the ids: %v", err)
	}
}

func TestConsoleLog(t *testing.T) {
	client, fake := seeded(t)
	ctx := context.Background()
	id := "11111111-1111-1111-1111-111111111111"
	log, err := client.ConsoleLog(ctx, id, 2)
	if err != nil || log != "line 4\nline 5" {
		t.Errorf("last two lines: %q %v", log, err)
	}
	if log, _ = client.ConsoleLog(ctx, id, 500); !strings.HasPrefix(log, "line 1") {
		t.Errorf("more lines than there are: %q", log)
	}
	if _, err := client.ConsoleLog(ctx, "33333333-3333-3333-3333-333333333333", 10); codeOf(err) != CodeNotFound {
		t.Errorf("a missing server: %v", err)
	}
	if fake.MutatingCalls() != 0 {
		t.Error("reading the console must not count as a change")
	}
}

// the discovery documents of Neutron and Glance are fetched once, not at every call
func TestServiceClientsAreReused(t *testing.T) {
	client, fake := seeded(t)
	ctx := context.Background()
	for range 3 {
		if _, err := client.Networks(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := client.Images(ctx); err != nil {
			t.Fatal(err)
		}
	}
	discovery := 0
	for _, r := range fake.Requests() {
		if r == "GET /network/" || r == "GET /image/" {
			discovery++
		}
	}
	if discovery != 2 {
		t.Errorf("expected one discovery per service, got %d: %v", discovery, fake.Requests())
	}
}

func TestReadErrorsKeepTheirCode(t *testing.T) {
	client, fake := seeded(t)
	fake.FailPath("/compute/v2.1/flavors", 500)
	if _, err := client.Flavors(context.Background()); codeOf(err) != CodeCloudError {
		t.Errorf("a 500 is cloud_error: %v", err)
	}
	fake.FailPath("/compute/v2.1/os-keypairs", 403)
	if _, err := client.Keypairs(context.Background()); codeOf(err) != CodeCloudForbidden || !strings.Contains(err.Error(), "403") {
		t.Errorf("a 403 is cloud_forbidden and says so: %v", err)
	}
}
