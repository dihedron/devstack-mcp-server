package tools

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/dihedron/devstack-mcp-server/internal/config"
	"github.com/dihedron/devstack-mcp-server/internal/policy"
	"github.com/dihedron/devstack-mcp-server/test/fakecloud"
	"github.com/mark3labs/mcp-go/server"
)

const bobOwner = "uid-1002"

func newMCP() *server.MCPServer { return server.NewMCPServer("test", "0") }

// ownerOn turns on what the owner tests use.
func ownerOn(more ...func(*config.Config)) func(*config.Config) {
	return groupsOn(func(c *config.Config) {
		for _, f := range []string{
			config.FeatureServerFloatingIP, config.FeaturePortAttach, config.FeaturePortDetach, config.FeaturePortDelete,
			config.FeatureVolumeCreate, config.FeatureVolumeDelete, config.FeatureVolumeAttach, config.FeatureVolumeDetach, config.FeatureTagWrite,
		} {
			c.Features[f] = true
		}
		c.Policy.MaxVolumes, c.Policy.MaxPorts = 10, 10
		for _, m := range more {
			m(c)
		}
	})
}

// alice makes one of everything.
func aliceMakes(t *testing.T, e *env) {
	t.Helper()
	e.ok("create_server", map[string]any{"name": "web", "key": existingKey()})
	e.ok("create_volume", map[string]any{"name": "data", "size_gb": 1})
	e.ok("create_port", map[string]any{"name": "nic", "network": "private"})
	e.ok("create_security_group", map[string]any{"name": "app", "rules": []any{rule("8080", "source_cidr", "10.0.0.0/8")}})
}

// OW-1
func TestResourcesCarryTheirOwner(t *testing.T) {
	e := newEnv(t, ownerOn())
	aliceMakes(t, e)
	for _, s := range e.fake.Servers() {
		if s.Name == "mcp-web" && s.Metadata[policy.UserKey] != defaultOwner {
			t.Errorf("server metadata: %v", s.Metadata)
		}
	}
	for _, v := range e.fake.Volumes() {
		if v.Name == "mcp-data" && v.Metadata[policy.UserKey] != defaultOwner {
			t.Errorf("volume metadata: %v", v.Metadata)
		}
	}
	for _, p := range e.fake.Ports() {
		if (p.Name == "mcp-nic" || p.Name == "mcp-web-nic0") && !slices.Contains(p.Tags, policy.UserKey+"="+defaultOwner) {
			t.Errorf("port %s tags: %v", p.Name, p.Tags)
		}
	}
	if g := groupNamed(e, "mcp-app"); g == nil || !slices.Contains(g.Tags, policy.UserKey+"="+defaultOwner) {
		t.Errorf("group: %+v", g)
	}
	// the volume and the port made for the server carry the mark too
	e.ok("create_server", map[string]any{"name": "disk", "key": existingKey(), "volume_gb": 1})
}

// OW-2, T-47
func TestAnotherUserCannotChange(t *testing.T) {
	e := newEnv(t, ownerOn())
	aliceMakes(t, e)
	bob := e.as(bobOwner)
	for _, c := range []struct {
		tool string
		args map[string]any
	}{
		{"stop_server", map[string]any{"server": "web"}},
		{"delete_server", map[string]any{"server": "web", "confirm_name": "mcp-web"}},
		{"attach_floating_ip", map[string]any{"server": "web"}},
		{"delete_volume", map[string]any{"volume": "data", "confirm_name": "mcp-data"}},
		{"delete_port", map[string]any{"port": "nic", "confirm_name": "mcp-nic"}},
		{"tag_resource", map[string]any{"kind": "server", "resource": "web", "set": map[string]any{"a": "b"}}},
		{"tag_resource", map[string]any{"kind": "volume", "resource": "data", "set": map[string]any{"a": "b"}}},
		{"tag_resource", map[string]any{"kind": "port", "resource": "nic", "set": map[string]any{"a": "b"}}},
		{"add_security_group_rule", map[string]any{"group": "app", "rule": rule("8081", "source_cidr", "10.0.0.0/8")}},
		{"delete_security_group", map[string]any{"group": "app", "confirm_name": "mcp-app"}},
		{"attach_port", map[string]any{"server": "web", "port": "nic"}},
		{"attach_volume", map[string]any{"server": "web", "volume": "data"}},
	} {
		before := e.fake.MutatingCalls()
		res := bob.call(c.tool, c.args)
		if res.errorCode() != "not_owner" || e.fake.MutatingCalls() != before || !strings.Contains(res.Text, "ownership") || strings.Contains(res.Text, defaultOwner) {
			t.Errorf("%s: %s", c.tool, res.Text)
		}
	}
	rules := groupNamed(e, "mcp-app").Rules
	if res := bob.call("remove_security_group_rule", map[string]any{"group": "app", "rule_id": rules[0].ID}); res.errorCode() != "not_owner" {
		t.Errorf("remove rule: %s", res.Text)
	}
	// the owner still can, and with manage.others so can bob
	e.ok("stop_server", map[string]any{"server": "web"})
	e.cfg.Features[config.FeatureManageOthers] = true
	other := e.as(bobOwner)
	other.ok("start_server", map[string]any{"server": "web"})
}

// OW-3
func TestSharedOwnershipAndUnmarkedResources(t *testing.T) {
	e := newEnv(t, ownerOn(func(c *config.Config) { c.Policy.Ownership = config.OwnershipShared }))
	aliceMakes(t, e)
	bob := e.as(bobOwner)
	bob.ok("stop_server", map[string]any{"server": "web"})
	bob.ok("delete_volume", map[string]any{"volume": "data", "confirm_name": "mcp-data"})

	// resources of 0.2.0 have no mark: with ownership by user too
	u := newEnv(t, ownerOn())
	u.fake.AddServer(fakecloud.Server{ID: "33333333-3333-3333-3333-333333333333", Name: "mcp-old", ImageID: "img-1", FlavorID: "f-1",
		Metadata: map[string]string{"managed-by": "devstack-mcp-server"}})
	u.as(bobOwner).ok("stop_server", map[string]any{"server": "old"})
	u.ok("start_server", map[string]any{"server": "old"})
}

// OW-4, T-51
func TestAnotherUsersNamesAndGroups(t *testing.T) {
	e := newEnv(t, ownerOn())
	aliceMakes(t, e)
	bob := e.as(bobOwner)
	for tool, args := range map[string]map[string]any{
		"create_server":         {"name": "web", "key": existingKey()},
		"create_volume":         {"name": "data", "size_gb": 1},
		"create_port":           {"name": "nic", "network": "private"},
		"create_security_group": {"name": "app", "rules": []any{rule("8080", "source_cidr", "10.0.0.0/8")}},
	} {
		if res := bob.call(tool, args); res.errorCode() != "conflict" {
			t.Errorf("%s: %s", tool, res.Text)
		}
	}
	// alice gets her own back
	if res := e.ok("create_volume", map[string]any{"name": "data", "size_gb": 1}); res.JSON["already_existed"] != true {
		t.Errorf("owner repeat: %s", res.Text)
	}
	for tool, args := range map[string]map[string]any{
		"create_server":         {"name": "bobs", "key": existingKey(), "security_groups": []any{"app"}},
		"create_port":           {"name": "bobnic", "network": "private", "security_groups": []any{"app"}},
		"create_security_group": {"name": "mine", "rules": []any{rule("5432", "source_group", "app")}},
	} {
		if res := bob.call(tool, args); res.errorCode() != "not_owner" {
			t.Errorf("%s with a foreign group: %s", tool, res.Text)
		}
	}
}

// OW-5
func TestExistingResourcesOfAnotherUserAreNotAttached(t *testing.T) {
	e := newEnv(t, ownerOn(func(c *config.Config) {
		c.Features[config.FeatureServerExistingPorts] = true
		c.Features[config.FeatureServerExistingVolumes] = true
	}))
	e.ok("create_port", map[string]any{"name": "nic", "network": "private"})
	e.ok("create_volume", map[string]any{"name": "data", "size_gb": 1})
	bob := e.as(bobOwner)
	bob.ok("create_server", map[string]any{"name": "bobs", "key": existingKey()})
	if res := bob.call("attach_port", map[string]any{"server": "bobs", "port": "nic"}); res.errorCode() != "not_owner" {
		t.Errorf("port: %s", res.Text)
	}
	if res := bob.call("attach_volume", map[string]any{"server": "bobs", "volume": "data"}); res.errorCode() != "not_owner" {
		t.Errorf("volume: %s", res.Text)
	}
	if res := bob.call("create_server", map[string]any{"name": "bobs2", "key": existingKey(), "network": "", "ports": []any{"mcp-nic"}}); res.errorCode() != "not_owner" {
		t.Errorf("create with a foreign port: %s", res.Text)
	}
	e.ok("create_server", map[string]any{"name": "alices", "key": existingKey(), "volumes": []any{map[string]any{"volume": "mcp-data"}}})
}

// OW-6, T-49
func TestTheMarkCannotBeSet(t *testing.T) {
	e := newEnv(t, ownerOn())
	aliceMakes(t, e)
	for _, args := range []map[string]any{
		{"kind": "server", "resource": "web", "set": map[string]any{policy.UserKey: bobOwner}},
		{"kind": "server", "resource": "web", "remove": []any{policy.UserKey}},
		{"kind": "volume", "resource": "data", "set": map[string]any{policy.UserKey: bobOwner}},
		{"kind": "port", "resource": "nic", "remove": []any{policy.UserKey}},
	} {
		if res := e.call("tag_resource", args); res.errorCode() != "invalid_argument" {
			t.Errorf("%v: %s", args, res.Text)
		}
	}
	if res := e.call("create_volume", map[string]any{"name": "x", "size_gb": 1, "tags": map[string]any{policy.UserKey: bobOwner}}); res.errorCode() != "invalid_argument" {
		t.Errorf("create with the mark: %s", res.Text)
	}
}

// OW-7
func TestReadsShowWhoseResourcesAreWhose(t *testing.T) {
	e := newEnv(t, ownerOn(func(c *config.Config) {
		c.Features[config.FeatureServerExistingPorts] = true
		c.Features[config.FeatureServerExistingVolumes] = true
	}))
	aliceMakes(t, e)
	bob := e.as(bobOwner)
	for who, want := range map[*env]string{e: "you", bob: "other"} {
		list := who.ok("list_servers", map[string]any{"managed_only": true})
		if !strings.Contains(list.Text, `"owner":"`+want+`"`) || strings.Contains(list.Text, "uid-") {
			t.Errorf("servers for %s: %s", want, list.Text)
		}
		groups := who.ok("list_security_groups", nil)
		if !strings.Contains(groups.Text, `"owner":"`+want+`"`) || strings.Contains(groups.Text, "uid-") {
			t.Errorf("groups for %s: %s", want, groups.Text)
		}
		for _, tool := range []string{"list_ports", "list_volumes"} {
			res := who.ok(tool, map[string]any{"free_only": false})
			if !strings.Contains(res.Text, `"owner":"`+want+`"`) || strings.Contains(res.Text, "uid-") {
				t.Errorf("%s for %s: %s", tool, want, res.Text)
			}
		}
	}
	if res := e.ok("get_server", map[string]any{"server": "web"}); !strings.Contains(res.Text, `"owner":"you"`) {
		t.Errorf("get_server: %s", res.Text)
	}
	// the audit names the user
	data, err := os.ReadFile(e.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.Split(strings.TrimSpace(string(data)), "\n")[0]
	var entry map[string]any
	if err := json.Unmarshal([]byte(line), &entry); err != nil || entry["owner"] != defaultOwner {
		t.Errorf("audit line: %s", line)
	}
}

// OW-8: what was made for a server goes with it, for its owner only
func TestServerResourcesGoWithTheirOwner(t *testing.T) {
	e := newEnv(t, ownerOn())
	e.ok("create_server", map[string]any{"name": "disk", "key": existingKey(), "volume_gb": 2})
	bob := e.as(bobOwner)
	if res := bob.call("delete_server", map[string]any{"server": "disk", "confirm_name": "mcp-disk"}); res.errorCode() != "not_owner" {
		t.Errorf("bob: %s", res.Text)
	}
	e.ok("delete_server", map[string]any{"server": "disk", "confirm_name": "mcp-disk"})
	if len(e.fake.Volumes()) != 0 {
		t.Errorf("volumes left: %+v", e.fake.Volumes())
	}
}

// OW-9, T-54
func TestOwnershipByUserNeedsAnIdentity(t *testing.T) {
	cfg := baseConfig(t.TempDir())
	cfg.Policy.Ownership = config.OwnershipUser
	pol, err := policy.New(cfg.Policy, cfg.Features)
	if err != nil {
		t.Fatal(err)
	}
	if err := Register(newMCP(), Deps{Policy: pol, Config: cfg}); err == nil || !strings.Contains(err.Error(), "ownership") {
		t.Errorf("no identity: %v", err)
	}
	// sharing needs no identity
	shared := baseConfig(filepath.Join(t.TempDir(), "keys"))
	shared.Policy.Ownership = config.OwnershipShared
	connect(t, fakecloud.New(t), shared, shared.Defaults.KeyDirectory, nil, "")
}
