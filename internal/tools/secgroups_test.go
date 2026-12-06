package tools

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/dihedron/devstack-mcp-server/internal/config"
	"github.com/dihedron/devstack-mcp-server/test/fakecloud"
	"github.com/mark3labs/mcp-go/mcp"
)

func groupsOn(more ...func(*config.Config)) func(*config.Config) {
	return func(c *config.Config) {
		for _, f := range []string{config.FeatureSecurityGroupCreate, config.FeatureSecurityGroupDelete, config.FeatureSecurityGroupRules, config.FeaturePortCreate} {
			c.Features[f] = true
		}
		c.Policy.AllowedIngressPorts = []string{"22", "8000-8999", "5432", "udp/53", "icmp"}
		c.Policy.IngressSourceCIDRs = []string{"10.0.0.0/8", "fd00::/8"}
		c.Policy.MaxSecurityGroups = 3
		c.Policy.MaxRulesPerGroup = 3
		for _, m := range more {
			m(c)
		}
	}
}

func rule(port, key, source string) map[string]any {
	return map[string]any{"port": port, key: source}
}

func groupNamed(e *env, name string) *fakecloud.SecurityGroup {
	for _, g := range e.fake.SecurityGroups() {
		if g.Name == name {
			return &g
		}
	}
	return nil
}

// SG-1
func TestSecurityGroupToolsNeedTheirFeature(t *testing.T) {
	e := newEnv(t, nil)
	for _, name := range []string{"create_security_group", "add_security_group_rule", "remove_security_group_rule", "delete_security_group"} {
		if slices.Contains(e.toolNames(), name) {
			t.Errorf("%s is offered without its feature", name)
		}
		req := mcp.CallToolRequest{}
		req.Params.Name = name
		if res, err := e.mcp.CallTool(context.Background(), req); err == nil && !res.IsError {
			t.Errorf("%s is accepted without its feature", name)
		}
	}
	if !slices.Contains(e.toolNames(), "list_security_groups") {
		t.Error("list_security_groups is missing")
	}
}

// SG-2, T-37, T-38, T-42, T-43
func TestSecurityGroupRefusals(t *testing.T) {
	e := newEnv(t, groupsOn())
	e.fake.AddSecurityGroup(fakecloud.SecurityGroup{Name: "theirs"})
	for _, c := range []struct {
		rule       map[string]any
		code, text string
	}{
		{rule("80", "source_cidr", "10.0.0.0/24"), "policy_denied", "allowed_ingress_ports"},
		{rule("8999-9000", "source_cidr", "10.0.0.0/24"), "policy_denied", "allowed_ingress_ports"},
		{rule("5432-8000", "source_cidr", "10.0.0.0/24"), "policy_denied", "allowed_ingress_ports"},
		{rule("8080", "source_cidr", "192.168.0.0/24"), "policy_denied", "ingress_source_cidrs"},
		{rule("8080", "source_cidr", "0.0.0.0/0"), "policy_denied", "ingress.world_open"},
		{rule("8080", "source_cidr", "::/0"), "policy_denied", "ingress.world_open"},
		{rule("22", "source_cidr", "fd00::/64"), "policy_denied", "ssh_source_cidrs"},
		{rule("8080", "source_group", "theirs"), "not_managed", "theirs"},
		{rule("8080", "source_group", "nowhere"), "not_found", "nowhere"},
		{map[string]any{"port": "8080"}, "invalid_argument", "source"},
		{map[string]any{"port": "8080", "source_cidr": "10.0.0.0/24", "source_group": "web"}, "invalid_argument", "source"},
		{map[string]any{"port": "8080", "protocol": "any", "source_cidr": "10.0.0.0/24"}, "invalid_argument", "protocol"},
		{map[string]any{"port": "8", "protocol": "icmp", "source_cidr": "10.0.0.0/24"}, "invalid_argument", "icmp"},
		{rule("", "source_cidr", "10.0.0.0/24"), "invalid_argument", "port"},
		{rule("9000-8000", "source_cidr", "10.0.0.0/24"), "invalid_argument", "port"},
	} {
		before := e.fake.MutatingCalls()
		res := e.call("create_security_group", map[string]any{"name": "web", "rules": []any{c.rule}})
		if res.errorCode() != c.code || !strings.Contains(res.Text, c.text) || e.fake.MutatingCalls() != before {
			t.Errorf("%v: %s, want %s naming %s", c.rule, res.Text, c.code, c.text)
		}
	}
	four := []any{rule("8001", "source_cidr", "10.0.0.0/8"), rule("8002", "source_cidr", "10.0.0.0/8"), rule("8003", "source_cidr", "10.0.0.0/8"), rule("8004", "source_cidr", "10.0.0.0/8")}
	if res := e.call("create_security_group", map[string]any{"name": "web", "rules": four}); res.errorCode() != "quota_exceeded" {
		t.Errorf("rules limit: %s", res.Text)
	}
	for _, name := range []string{"a1", "a2", "a3"} {
		e.ok("create_security_group", map[string]any{"name": name})
	}
	if res := e.call("create_security_group", map[string]any{"name": "a4"}); res.errorCode() != "quota_exceeded" {
		t.Errorf("groups limit: %s", res.Text)
	}
}

func TestSecurityGroupLifeCycle(t *testing.T) {
	e := newEnv(t, groupsOn())
	web := map[string]any{"name": "web", "rules": []any{rule("8080", "source_cidr", "10.1.2.3/24"), rule("8443", "source_cidr", "fd00:1::/64")}}
	dry := map[string]any{"name": "web", "rules": web["rules"], "dry_run": true}
	before := e.fake.MutatingCalls()
	e.ok("create_security_group", dry)
	if e.fake.MutatingCalls() != before {
		t.Error("a dry run changed the cloud")
	}
	e.ok("create_security_group", web)
	g := groupNamed(e, "mcp-web")
	if g == nil || len(g.Rules) != 2 || !slices.Contains(g.Tags, managedTag) || g.Rules[0].RemoteIPPrefix != "10.1.2.0/24" {
		t.Fatalf("group: %+v", g)
	}
	// SG-4: idempotent
	if res := e.ok("create_security_group", web); res.JSON["already_existed"] != true {
		t.Errorf("repeat: %s", res.Text)
	}
	if res := e.call("create_security_group", map[string]any{"name": "web"}); res.errorCode() != "conflict" {
		t.Errorf("other rules: %s", res.Text)
	}
	e.ok("create_security_group", map[string]any{"name": "db", "rules": []any{rule("5432", "source_group", "web")}})
	if db := groupNamed(e, "mcp-db"); db == nil || db.Rules[0].RemoteGroupID != g.ID {
		t.Fatalf("source group: %+v", db)
	}
	// Neutron stores icmp over IPv6 as ipv6-icmp: it is still the same rule
	ping := map[string]any{"protocol": "icmp", "source_cidr": "fd00:2::/64"}
	e.ok("create_security_group", map[string]any{"name": "ping", "rules": []any{ping}})
	if res := e.ok("create_security_group", map[string]any{"name": "ping", "rules": []any{ping}}); res.JSON["already_existed"] != true {
		t.Errorf("repeat of an IPv6 icmp rule: %s", res.Text)
	}
	e.ok("delete_security_group", map[string]any{"group": "ping", "confirm_name": "ping"})
	// itself as the source
	e.ok("add_security_group_rule", map[string]any{"group": "db", "rule": rule("8008", "source_group", "mcp-db")})
	if res := e.ok("add_security_group_rule", map[string]any{"group": "db", "rule": rule("8008", "source_group", "db")}); res.JSON["changed"] != false {
		t.Errorf("same rule again: %s", res.Text)
	}
	list := e.ok("list_security_groups", nil)
	if !strings.Contains(list.Text, `"source_group":"mcp-web"`) || !strings.Contains(list.Text, `"port":"5432"`) {
		t.Errorf("list: %s", list.Text)
	}
	// SG-5
	if res := e.call("delete_security_group", map[string]any{"group": "web", "confirm_name": "mcp-web"}); res.errorCode() != "conflict" || !strings.Contains(res.Text, "mcp-db") {
		t.Errorf("referenced: %s", res.Text)
	}
	e.ok("create_port", map[string]any{"name": "p1", "network": "private", "security_groups": []any{"db"}})
	if res := e.call("delete_security_group", map[string]any{"group": "db", "confirm_name": "mcp-db"}); res.errorCode() != "conflict" {
		t.Errorf("used: %s", res.Text)
	}
	rules := groupNamed(e, "mcp-db").Rules
	for _, r := range rules {
		e.ok("remove_security_group_rule", map[string]any{"group": "db", "rule_id": r.ID})
	}
	if res := e.ok("remove_security_group_rule", map[string]any{"group": "db", "rule_id": rules[0].ID}); res.JSON["changed"] != false {
		t.Errorf("remove again: %s", res.Text)
	}
	if res := e.call("delete_security_group", map[string]any{"group": "web", "confirm_name": "wrong"}); res.errorCode() != "confirmation_mismatch" {
		t.Errorf("confirm: %s", res.Text)
	}
	e.ok("delete_security_group", map[string]any{"group": "web", "confirm_name": "web"})
	if groupNamed(e, "mcp-web") != nil {
		t.Error("not deleted")
	}
	if res := e.ok("delete_security_group", map[string]any{"group": "web", "confirm_name": "web"}); res.JSON["deleted"] != false {
		t.Errorf("repeat delete: %s", res.Text)
	}
}

// SG-3, T-40, T-41
func TestOnlyManagedSecurityGroupsAreWritten(t *testing.T) {
	e := newEnv(t, groupsOn(func(c *config.Config) { c.Features[config.FeatureManageUnmanaged] = true }))
	e.fake.AddSecurityGroup(fakecloud.SecurityGroup{ID: "sg-theirs", Name: "mcp-theirs"})
	e.fake.AddSecurityGroup(fakecloud.SecurityGroup{ID: "sg-ssh", Name: "mcp-ssh", Tags: []string{managedTag}})
	for _, group := range []string{"mcp-theirs", "mcp-ssh", "sg-ssh"} {
		for _, c := range []struct {
			tool string
			args map[string]any
		}{
			{"add_security_group_rule", map[string]any{"group": group, "rule": rule("8080", "source_cidr", "10.0.0.0/8")}},
			{"remove_security_group_rule", map[string]any{"group": group, "rule_id": "r1"}},
			{"delete_security_group", map[string]any{"group": group, "confirm_name": group}},
		} {
			before := e.fake.MutatingCalls()
			if res := e.call(c.tool, c.args); res.errorCode() != "not_managed" || e.fake.MutatingCalls() != before {
				t.Errorf("%s %s: %s", c.tool, group, res.Text)
			}
		}
	}
	if res := e.call("create_security_group", map[string]any{"name": "ssh"}); res.errorCode() != "invalid_argument" {
		t.Errorf("the SSH group's name: %s", res.Text)
	}
}

// SG-4
func TestSecurityGroupRollback(t *testing.T) {
	e := newEnv(t, groupsOn())
	e.fake.FailRequest("POST", "/network/v2.0/security-group-rules", 500)
	res := e.call("create_security_group", map[string]any{"name": "web", "rules": []any{rule("8080", "source_cidr", "10.0.0.0/8")}})
	if !res.IsError || groupNamed(e, "mcp-web") != nil {
		t.Errorf("left behind: %s %+v", res.Text, e.fake.SecurityGroups())
	}
}

// SG-6, SG-7, T-39
func TestServerSecurityGroups(t *testing.T) {
	e := newEnv(t, groupsOn(func(c *config.Config) { c.Policy.AllowedSecurityGroups = []string{"listed"} }))
	e.fake.AddSecurityGroup(fakecloud.SecurityGroup{ID: "sg-wide", Name: "wide-open"})
	e.fake.AddSecurityGroup(fakecloud.SecurityGroup{ID: "sg-listed", Name: "listed"})
	e.ok("create_security_group", map[string]any{"name": "web", "rules": []any{rule("8080", "source_cidr", "10.0.0.0/8")}})
	for _, groups := range [][]any{{"wide-open"}, {"web", "wide-open"}, {"nowhere"}} {
		before := e.fake.MutatingCalls()
		for _, tool := range []string{"create_server", "create_port"} {
			args := map[string]any{"name": "one", "security_groups": groups}
			if tool == "create_server" {
				args["key"] = existingKey()
			} else {
				args["network"] = "private"
			}
			if res := e.call(tool, args); res.errorCode() != "policy_denied" || e.fake.MutatingCalls() != before {
				t.Errorf("%s %v: %s", tool, groups, res.Text)
			}
		}
	}
	args := map[string]any{"name": "one", "key": existingKey(), "security_groups": []any{"web", "listed"}, "ssh_source_cidr": "10.0.0.0/24", "dry_run": true}
	if res := e.ok("create_server", args); !strings.Contains(res.Text, `"security_groups":["listed","mcp-web"]`) {
		t.Errorf("a dry run names the groups that would be used: %s", res.Text)
	}
	delete(args, "dry_run")
	e.ok("create_server", args)
	// a port of the same name with other groups is not the one asked for
	port := map[string]any{"name": "p2", "network": "private", "security_groups": []any{"web"}}
	e.ok("create_port", port)
	if res := e.ok("create_port", port); res.JSON["already_existed"] != true {
		t.Errorf("same port: %s", res.Text)
	}
	port["security_groups"] = []any{"listed"}
	if res := e.call("create_port", port); res.errorCode() != "conflict" {
		t.Errorf("port with other groups: %s", res.Text)
	}
	ports := e.fake.Ports()
	var got []string
	for _, p := range ports {
		if p.Name == "mcp-one-nic0" {
			got = p.SecurityGroups
		}
	}
	want := []string{groupNamed(e, "mcp-ssh").ID, groupNamed(e, "mcp-web").ID, "sg-listed"}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("groups of the port: %v, want %v", got, want)
	}
	if res := e.ok("create_server", args); res.JSON["already_existed"] != true {
		t.Errorf("repeat: %s", res.Text)
	}
	args["security_groups"] = []any{"web"}
	if res := e.call("create_server", args); res.errorCode() != "conflict" {
		t.Errorf("other groups: %s", res.Text)
	}
	if res := e.call("create_server", map[string]any{"name": "six", "key": existingKey(), "security_groups": []any{"a", "b", "c", "d", "e", "f"}}); res.errorCode() != "invalid_argument" {
		t.Errorf("six groups: %s", res.Text)
	}
	// SG-8
	inv := e.ok("get_ansible_inventory", map[string]any{"format": "ini"})
	if !strings.Contains(fmt.Sprint(inv.JSON["inventory"]), "mcp_fixed_ip=10.") {
		t.Errorf("inventory: %s", inv.Text)
	}
}
