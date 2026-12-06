package tools

import (
	"slices"
	"strings"
	"testing"

	"github.com/dihedron/devstack-mcp-server/internal/config"
	"github.com/dihedron/devstack-mcp-server/test/fakecloud"
)

// resources enables everything and what new ports and volumes need.
func resources(mutate ...func(*config.Config)) func(*config.Config) {
	return func(c *config.Config) {
		all()(c)
		c.Policy.MaxPorts, c.Policy.MaxVolumes = 3, 3
		c.Policy.AllowedNetworks = []string{"private"}
		c.Policy.AllowedVolumeTypes = []string{"fast"}
		c.Policy.AllowedFixedIPRanges = []string{"10.0.0.0/25"}
		for _, m := range mutate {
			m(c)
		}
	}
}

func (e *env) port(name string) (fakecloud.Port, bool) {
	for _, p := range e.fake.Ports() {
		if p.Name == name {
			return p, true
		}
	}
	return fakecloud.Port{}, false
}

func (e *env) volume(name string) (fakecloud.Volume, bool) {
	for _, v := range e.fake.Volumes() {
		if v.Name == name {
			return v, true
		}
	}
	return fakecloud.Volume{}, false
}

// P-10: create, repeat, delete, repeat.
func TestCreateAndDeletePortsAndVolumes(t *testing.T) {
	e := newEnv(t, resources())
	args := map[string]any{"name": "web", "network": "private", "fixed_ip": "10.0.0.50", "tags": map[string]any{"role": "db"}}
	res := e.ok("create_port", args)
	p, found := e.port("mcp-web")
	if !found || p.IP != "10.0.0.50" || !slices.Contains(p.Tags, "role=db") || !slices.Contains(p.Tags, "managed-by=devstack-mcp-server") || len(p.SecurityGroups) != 1 {
		t.Fatalf("port: %+v (%s)", p, res)
	}
	if res := e.ok("create_port", args); res.JSON["already_existed"] != true {
		t.Errorf("the same port again: %s", res)
	}
	args["fixed_ip"] = "10.0.0.51"
	if res := e.call("create_port", args); res.errorCode() != "conflict" {
		t.Errorf("another address under the same name: %s", res)
	}
	vol := map[string]any{"name": "data", "size_gb": 10, "type": "fast", "tags": map[string]any{"role": "db"}}
	e.ok("create_volume", vol)
	v, found := e.volume("mcp-data")
	if !found || v.SizeGB != 10 || v.Metadata["role"] != "db" || v.Metadata["managed-by"] != "devstack-mcp-server" {
		t.Fatalf("volume: %+v", v)
	}
	if res := e.ok("create_volume", vol); res.JSON["already_existed"] != true {
		t.Errorf("the same volume again: %s", res)
	}
	for tool, name := range map[string]string{"delete_port": "mcp-web", "delete_volume": "mcp-data"} {
		kind := strings.TrimPrefix(tool, "delete_")
		if res := e.call(tool, map[string]any{kind: name, "confirm_name": "other"}); res.errorCode() != "confirmation_mismatch" {
			t.Errorf("%s: %s", tool, res)
		}
		e.ok(tool, map[string]any{kind: name, "confirm_name": name})
		if res := e.ok(tool, map[string]any{kind: name, "confirm_name": name}); res.JSON["already_absent"] != true {
			t.Errorf("%s again: %s", tool, res)
		}
	}
	if _, found := e.port("mcp-web"); found {
		t.Error("the port is still there")
	}
	if _, found := e.volume("mcp-data"); found {
		t.Error("the volume is still there")
	}
}

// P-10: refusals change nothing.
func TestPortAndVolumeRefusals(t *testing.T) {
	e := newEnv(t, resources(func(c *config.Config) {
		c.Policy.MaxVolumeGB = 15
		c.Features[config.FeatureManageUnmanaged] = false
	}))
	e.fake.AddPort(fakecloud.Port{ID: "pt-other", Name: "other", NetworkID: "net-1", IP: "10.0.0.9"})
	e.fake.AddVolume(fakecloud.Volume{ID: "vol-other", Name: "other", SizeGB: 1})
	for _, c := range []struct {
		tool, code string
		args       map[string]any
	}{
		{"create_port", "policy_denied", map[string]any{"name": "a1", "network": "public"}},
		{"create_port", "policy_denied", map[string]any{"name": "a1", "network": "private", "fixed_ip": "10.0.0.200"}},
		{"create_port", "policy_denied", map[string]any{"name": "a1", "network": "private", "security_groups": []any{"wide-open"}}},
		{"create_port", "invalid_argument", map[string]any{"name": "a1", "network": "private", "tags": map[string]any{"managed-by": "x"}}},
		{"create_volume", "quota_exceeded", map[string]any{"name": "a1", "size_gb": 16}},
		{"create_volume", "policy_denied", map[string]any{"name": "a1", "size_gb": 1, "type": "slow"}},
		{"create_volume", "invalid_argument", map[string]any{"name": "a1", "size_gb": 0}},
		{"delete_port", "not_managed", map[string]any{"port": "pt-other", "confirm_name": "other"}},
		{"delete_volume", "not_managed", map[string]any{"volume": "vol-other", "confirm_name": "other"}},
		{"tag_resource", "not_managed", map[string]any{"kind": "volume", "resource": "vol-other", "set": map[string]any{"a": "b"}}},
		{"tag_resource", "invalid_argument", map[string]any{"kind": "server", "resource": "mcp-build-1", "remove": []any{"managed-by"}}},
		{"tag_resource", "not_managed", map[string]any{"kind": "server", "resource": "legacy-db", "set": map[string]any{"a": "b"}}},
	} {
		before := e.fake.MutatingCalls()
		if res := e.call(c.tool, c.args); res.errorCode() != c.code || e.fake.MutatingCalls() != before {
			t.Errorf("%s %v: %s, want %s", c.tool, c.args, res, c.code)
		}
	}
}

// A refusal of the cloud keeps its reason.
func TestFixedAddressForbiddenByTheCloud(t *testing.T) {
	e := newEnv(t, resources())
	e.fake.ForbidFixedIPs()
	res := e.call("create_port", map[string]any{"name": "a1", "network": "private", "fixed_ip": "10.0.0.50"})
	if res.errorCode() != "cloud_forbidden" || !strings.Contains(res.Text, "fixed_ips") {
		t.Errorf("got %s", res)
	}
}

// G-1: tags are set, replaced and removed on the three kinds.
func TestTagResource(t *testing.T) {
	e := newEnv(t, resources())
	e.ok("create_port", map[string]any{"name": "t1", "network": "private", "tags": map[string]any{"a": "1", "keep": "yes"}})
	e.ok("create_volume", map[string]any{"name": "t1", "size_gb": 1, "tags": map[string]any{"a": "1", "keep": "yes"}})
	e.ok("create_server", map[string]any{"name": "t1", "key": existingKey(), "tags": map[string]any{"a": "1", "keep": "yes"}})
	for _, kind := range []string{"server", "port", "volume"} {
		e.ok("tag_resource", map[string]any{"kind": kind, "resource": "mcp-t1", "set": map[string]any{"a": "2", "b": "3"}})
		res := e.ok("tag_resource", map[string]any{"kind": kind, "resource": "t1", "remove": []any{"b"}})
		tags, _ := res.JSON["untrusted"].(map[string]any)["tags"].(map[string]any)
		if len(tags) != 2 || tags["a"] != "2" || tags["keep"] != "yes" {
			t.Errorf("%s: %s", kind, res)
		}
	}
	p, _ := e.port("mcp-t1")
	if len(p.Tags) != 4 || !slices.Contains(p.Tags, "mcp-user="+defaultOwner) || !slices.Contains(p.Tags, "managed-by=devstack-mcp-server") {
		t.Errorf("port tags: %v", p.Tags)
	}
	if res := e.ok("list_servers", map[string]any{"tag": "a=2"}); !slices.Equal(res.names("servers"), []string{"mcp-t1"}) {
		t.Errorf("filter: %s", res)
	}
}
