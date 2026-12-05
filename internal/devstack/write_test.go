package devstack

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"
)

func TestKeypairImportAndDelete(t *testing.T) {
	client, fake := seeded(t)
	ctx := context.Background()
	if err := client.ImportKeypair(ctx, "mcp-new", "ssh-ed25519 AAAA body"); err != nil {
		t.Fatal(err)
	}
	err := client.ImportKeypair(ctx, "mcp-new", "ssh-ed25519 AAAA body")
	var cloudErr *Error
	if !errors.As(err, &cloudErr) || cloudErr.Code != CodeConflict {
		t.Errorf("a second import is a conflict: %v", err)
	}
	if err := client.DeleteKeypair(ctx, "mcp-new"); err != nil {
		t.Fatal(err)
	}
	if err := client.DeleteKeypair(ctx, "mcp-new"); err != nil {
		t.Errorf("deleting a key pair that is gone is not an error: %v", err)
	}
	if len(fake.Keypairs()) != 2 {
		t.Errorf("%d key pairs", len(fake.Keypairs()))
	}
}

func TestEnsureSSHAccessCreatesOnlyWhatIsMissing(t *testing.T) {
	client, fake := seeded(t)
	ctx := context.Background()
	sources := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("192.168.1.0/24")}

	first, err := client.EnsureSSHAccess(ctx, "mcp-ssh", sources)
	if err != nil || !first.GroupCreated || len(first.RuleIDs) != 2 {
		t.Fatalf("first: %v %+v", err, first)
	}
	second, err := client.EnsureSSHAccess(ctx, "mcp-ssh", sources[:1])
	if err != nil || second.GroupCreated || len(second.RuleIDs) != 0 {
		t.Fatalf("a rule that is there is not added again: %v %+v", err, second)
	}
	third, err := client.EnsureSSHAccess(ctx, "mcp-ssh", []netip.Prefix{netip.MustParsePrefix("172.16.0.0/12")})
	if err != nil || len(third.RuleIDs) != 1 {
		t.Fatalf("third: %v %+v", err, third)
	}
	// undoing the third call removes its rule and not the group
	if err := client.RemoveSSHAccess(ctx, third); err != nil {
		t.Fatal(err)
	}
	if groups := fake.SecurityGroups(); len(groups) != 1 || len(groups[0].Rules) != 2 {
		t.Fatalf("groups: %+v", groups)
	}
	// undoing the first removes the group it created
	if err := client.RemoveSSHAccess(ctx, first); err != nil {
		t.Fatal(err)
	}
	if groups := fake.SecurityGroups(); len(groups) != 0 {
		t.Errorf("groups: %+v", groups)
	}
	if err := client.RemoveSSHAccess(ctx, nil); err != nil {
		t.Errorf("nothing to undo: %v", err)
	}
}

// newPort creates the port a server is booted on.
func newPort(t *testing.T, client *Client) string {
	t.Helper()
	port, err := client.CreatePort(context.Background(), CreatePortOptions{Name: "nic", NetworkID: "net-1"})
	if err != nil {
		t.Fatal(err)
	}
	return port.ID
}

func TestServerLifecycle(t *testing.T) {
	client, fake := seeded(t)
	ctx := context.Background()
	if err := client.ImportKeypair(ctx, "k1", "ssh-ed25519 AAAA body"); err != nil {
		t.Fatal(err)
	}
	fake.SetBuildPolls(3)
	id, err := client.CreateServer(ctx, CreateServerOptions{
		Name: "mcp-x", ImageID: "img-1", FlavorID: "f-1", PortIDs: []string{newPort(t, client)}, KeyName: "k1",
		Metadata: map[string]string{"managed-by": "devstack-mcp-server"}, UserData: "#cloud-config",
	})
	if err != nil {
		t.Fatal(err)
	}
	var seen []string
	server, err := client.Wait(ctx, id, time.Millisecond, func(s Server) bool { return s.Status == "ACTIVE" }, func(s Server) { seen = append(seen, s.Status) })
	if err != nil || server.Status != "ACTIVE" || len(seen) < 3 || seen[0] != "BUILD" {
		t.Fatalf("wait: %v %+v %v", err, server, seen)
	}
	if server.KeyName != "k1" || server.Metadata["managed-by"] != "devstack-mcp-server" || len(server.Addresses) != 1 {
		t.Errorf("server: %+v", server)
	}

	for _, step := range []struct {
		action Action
		status string
	}{{ActionStop, "SHUTOFF"}, {ActionStart, "ACTIVE"}, {ActionSoftReboot, "ACTIVE"}, {ActionHardReboot, "ACTIVE"}} {
		if err := client.Do(ctx, id, step.action); err != nil {
			t.Fatalf("%s: %v", step.action, err)
		}
		if got, _ := client.FindServer(ctx, id); got.Status != step.status {
			t.Errorf("after %s: %s", step.action, got.Status)
		}
	}
	if err := client.Do(ctx, id, ActionStart); err == nil {
		t.Error("starting a running server is refused by Nova: the tool decides what to do about it")
	}
	if err := client.Do(ctx, id, "explode"); err == nil {
		t.Error("an unknown action is refused")
	}

	if err := client.DeleteServer(ctx, id); err != nil {
		t.Fatal(err)
	}
	if err := client.DeleteServer(ctx, id); err != nil {
		t.Errorf("deleting a server that is gone is not an error: %v", err)
	}
}

func TestWaitStopsOnErrorAndOnTimeout(t *testing.T) {
	client, fake := seeded(t)
	fake.FailBuilds("No valid host was found")
	id, err := client.CreateServer(context.Background(), CreateServerOptions{Name: "mcp-bad", ImageID: "img-1", FlavorID: "f-1", PortIDs: []string{newPort(t, client)}})
	if err != nil {
		t.Fatal(err)
	}
	server, err := client.Wait(context.Background(), id, time.Millisecond, func(Server) bool { return false }, nil)
	if err != nil || server.Status != "ERROR" || server.Fault == "" {
		t.Errorf("an ERROR server ends the wait: %v %+v", err, server)
	}

	fake.FailBuilds("")
	fake.SetBuildPolls(1_000_000)
	id, err = client.CreateServer(context.Background(), CreateServerOptions{Name: "mcp-slow", ImageID: "img-1", FlavorID: "f-1", PortIDs: []string{newPort(t, client)}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	last, err := client.Wait(ctx, id, 5*time.Millisecond, func(s Server) bool { return s.Status == "ACTIVE" }, nil)
	var cloudErr *Error
	if !errors.As(err, &cloudErr) || cloudErr.Code != CodeTimeout || last == nil || last.Status != "BUILD" {
		t.Errorf("a wait that runs out of time is a timeout that keeps the last state: %v %+v", err, last)
	}
}

func TestFloatingIPLifecycle(t *testing.T) {
	client, fake := seeded(t)
	ctx := context.Background()
	id, err := client.CreateServer(ctx, CreateServerOptions{Name: "mcp-f", ImageID: "img-1", FlavorID: "f-1", PortIDs: []string{newPort(t, client)}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Wait(ctx, id, time.Millisecond, func(s Server) bool { return s.Status == "ACTIVE" }, nil); err != nil {
		t.Fatal(err)
	}
	if got, err := client.ServerFloatingIP(ctx, id); err != nil || got != nil {
		t.Fatalf("none yet: %v %+v", err, got)
	}
	fip, err := client.AttachFloatingIP(ctx, "net-2", id, "")
	if err != nil || !fip.Managed || fip.Address == "" {
		t.Fatalf("attach: %v %+v", err, fip)
	}
	if got, err := client.ServerFloatingIP(ctx, id); err != nil || got == nil || got.ID != fip.ID || !got.Managed {
		t.Fatalf("lookup: %v %+v", err, got)
	}
	if _, err := client.AttachFloatingIP(ctx, "net-1", id, ""); err == nil {
		t.Error("a floating IP comes from an external network")
	}
	// dissociate keeps the address, release deletes it
	if err := client.DetachFloatingIP(ctx, *fip, false); err != nil {
		t.Fatal(err)
	}
	if got, _ := client.ServerFloatingIP(ctx, id); got != nil {
		t.Errorf("still associated: %+v", got)
	}
	if len(fake.FloatingIPs()) != 1 {
		t.Error("dissociating must not delete the address")
	}
	if err := client.DetachFloatingIP(ctx, *fip, true); err != nil || len(fake.FloatingIPs()) != 0 {
		t.Errorf("release: %v %+v", err, fake.FloatingIPs())
	}
	if err := client.DetachFloatingIP(ctx, *fip, true); err != nil {
		t.Errorf("releasing an address that is gone is not an error: %v", err)
	}
}

// P-3 for a write: a token that expired is replaced and the call goes through.
func TestWriteSurvivesAnExpiredToken(t *testing.T) {
	client, fake := seeded(t)
	ctx := context.Background()
	if err := client.ImportKeypair(ctx, "first", "ssh-ed25519 AAAA body"); err != nil {
		t.Fatal(err)
	}
	fake.ExpireTokens()
	if err := client.ImportKeypair(ctx, "second", "ssh-ed25519 AAAA body"); err != nil {
		t.Fatalf("the call after the token expired: %v", err)
	}
}
