package tools

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dihedron/devstack-mcp-server/internal/config"
	"github.com/dihedron/devstack-mcp-server/test/fakecloud"
	"github.com/mark3labs/mcp-go/mcp"
)

func existingKey() map[string]any { return map[string]any{"existing": "someone-elses"} }

func generateKey(name string) map[string]any {
	return map[string]any{"generate": map[string]any{"name": name}}
}

// S-1: every way of giving the user a way in yields a server that can be
// logged into, with a consistent command and inventory.
func TestCreateServerWithEachKeyMode(t *testing.T) {
	e := newEnv(t, nil)
	importLine := publicKeyLine(t, "ed25519", 0)
	cases := map[string]map[string]any{
		"existing": existingKey(),
		"import":   {"import": map[string]any{"name": "imported", "public_key": importLine}},
		"generate": generateKey("generated"),
	}
	for mode, key := range cases {
		res := e.ok("create_server", map[string]any{"name": "web-" + mode, "key": key})
		if res.JSON["status"] != "ACTIVE" || res.JSON["already_existed"] != false || res.JSON["ssh_user"] != "ubuntu" {
			t.Fatalf("%s: %s", mode, res.Text)
		}
		address, _ := res.JSON["address"].(string)
		command, _ := res.JSON["ssh_command"].(string)
		if !strings.HasSuffix(command, "ubuntu@"+address) || address == "" {
			t.Errorf("%s: the command %q does not match the address %q", mode, command, address)
		}
		inventory, _ := res.JSON["ansible_inventory"].(map[string]any)
		host, _ := inventory["mcp-web-"+mode].(map[string]any)
		if host["ansible_host"] != address || host["ansible_user"] != "ubuntu" {
			t.Errorf("%s: inventory %v", mode, inventory)
		}
		keyFile, hasKeyFile := host["ansible_ssh_private_key_file"].(string)
		if mode == "generate" {
			if !hasKeyFile || !strings.Contains(command, "-i "+keyFile) || filepath.Dir(keyFile) != e.keyDir {
				t.Errorf("generate: the key file %q and the command %q", keyFile, command)
			}
		} else if hasKeyFile {
			t.Errorf("%s: this server holds no private key, yet the inventory names %q", mode, keyFile)
		}
	}
	managed := 0
	for _, s := range e.fake.Servers() {
		if s.Metadata["managed-by"] == "devstack-mcp-server" {
			managed++
		}
	}
	if managed != 4 {
		t.Errorf("the cloud has %d managed servers", managed)
	}
}

func TestCreateServerWithFloatingIPAndVolume(t *testing.T) {
	e := newEnv(t, nil)
	res := e.ok("create_server", map[string]any{"name": "pub", "key": existingKey(), "floating_ip": true, "volume_gb": 30})
	if !strings.HasPrefix(res.JSON["address"].(string), "203.0.113.") || res.JSON["fixed_ip"] == nil {
		t.Errorf("got %s", res.Text)
	}
	floating := e.fake.FloatingIPs()
	if len(floating) != 1 || !strings.HasPrefix(floating[0].Description, "managed-by=devstack-mcp-server") {
		t.Errorf("the floating IP is tagged as ours: %+v", floating)
	}
	for _, s := range e.fake.Servers() {
		if s.Name == "mcp-pub" && s.Metadata["mcp-volume-gb"] != "30" {
			t.Errorf("the volume size is recorded for the quota: %v", s.Metadata)
		}
	}
	// the managed usage now counts the volume
	if q := e.ok("get_quota", nil); !strings.Contains(q.Text, "30") {
		t.Errorf("quota: %s", q.Text)
	}
}

// Nova lists a new floating IP only after a while: the answer still gives it.
func TestCreateServerGivesTheFloatingIPNovaDoesNotListYet(t *testing.T) {
	e := newEnv(t, nil)
	e.fake.StaleAddresses()
	res := e.ok("create_server", map[string]any{"name": "pub", "key": existingKey(), "floating_ip": true})
	address, _ := res.JSON["address"].(string)
	command, _ := res.JSON["ssh_command"].(string)
	if !strings.HasPrefix(address, "203.0.113.") || !strings.HasSuffix(command, "@"+address) {
		t.Errorf("got %s", res.Text)
	}
}

// S-2: every limit refuses before anything changes.
func TestPolicyRefusesBeforeAnyChange(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*config.Config)
		args   map[string]any
		code   string
	}{
		{"flavor", func(c *config.Config) { c.Policy.AllowedFlavors = []string{"m1.small"} }, map[string]any{"flavor": "m1.huge"}, "policy_denied"},
		{"image", func(c *config.Config) { c.Policy.AllowedImages = []string{"ubuntu-24.04"} }, map[string]any{"image": "windows"}, "policy_denied"},
		{"network", func(c *config.Config) { c.Policy.AllowedNetworks = []string{"private"} }, map[string]any{"network": "public"}, "policy_denied"},
		{"max_servers", func(c *config.Config) { c.Policy.MaxServers = 1 }, nil, "quota_exceeded"},
		{"max_vcpus", func(c *config.Config) { c.Policy.MaxVCPUs = 2 }, map[string]any{"flavor": "m1.medium"}, "quota_exceeded"},
		{"max_ram_mb", func(c *config.Config) { c.Policy.MaxRAMMB = 3000 }, nil, "quota_exceeded"},
		{"max_volume_gb", nil, map[string]any{"volume_gb": 500}, "quota_exceeded"},
		{"ssh cidr outside", nil, map[string]any{"ssh_source_cidr": "192.168.0.0/16"}, "policy_denied"},
		{"ssh world open", nil, map[string]any{"ssh_source_cidr": "0.0.0.0/0"}, "policy_denied"},
		{"user_data", nil, map[string]any{"user_data": "#cloud-config"}, "policy_denied"},
		{"floating ip", func(c *config.Config) { c.Features[config.FeatureServerFloatingIP] = false }, map[string]any{"floating_ip": true}, "policy_denied"},
		{"reserved metadata", nil, map[string]any{"tags": map[string]any{"managed-by": "someone"}}, "invalid_argument"},
		{"name is the prefix", nil, map[string]any{"name": "mcp-"}, "invalid_argument"},
		{"bad name", nil, map[string]any{"name": "Bad Name"}, "invalid_argument"},
		{"cloud quota", func(c *config.Config) {}, nil, "quota_exceeded"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, tc.mutate)
			if tc.name == "cloud quota" {
				e.fake.SetLimits(fakecloud.Limits{MaxInstances: 3, UsedInstances: 3, MaxCores: 20, MaxRAMMB: 51200, MaxFloatingIPs: 5})
			}
			args := map[string]any{"name": "web", "key": existingKey()}
			for k, v := range tc.args {
				args[k] = v
			}
			res := e.call("create_server", args)
			if res.errorCode() != tc.code {
				t.Fatalf("want %s, got %s", tc.code, res.Text)
			}
			if tc.code != "invalid_argument" {
				if rule, _ := res.JSON["error"].(map[string]any)["rule"].(string); rule == "" {
					t.Errorf("the refusal must name the rule: %s", res.Text)
				}
			}
			if e.fake.MutatingCalls() != 0 {
				t.Errorf("a refusal reached the cloud: %v", e.fake.Requests())
			}
		})
	}
}

// leaks lists what a failed creation left behind, compared with the seed.
func leaks(e *env) []string {
	var out []string
	for _, s := range e.fake.Servers() {
		if s.Name != "mcp-build-1" && s.Name != "legacy-db" {
			out = append(out, "server "+s.Name)
		}
	}
	for _, k := range e.fake.Keypairs() {
		if k.Name != "mcp-build-1" && k.Name != "someone-elses" {
			out = append(out, "key pair "+k.Name)
		}
	}
	for _, g := range e.fake.SecurityGroups() {
		out = append(out, "security group "+g.Name)
	}
	for _, p := range e.fake.Ports() {
		if slices.ContainsFunc(p.Tags, func(tag string) bool { return strings.HasPrefix(tag, "mcp-owner=") }) {
			out = append(out, "port "+p.Name)
		}
	}
	for _, v := range e.fake.Volumes() {
		if v.Metadata["mcp-owner"] != "" {
			out = append(out, "volume "+v.Name)
		}
	}
	for _, f := range e.fake.FloatingIPs() {
		out = append(out, "floating ip "+f.Address)
	}
	if entries, _ := os.ReadDir(e.keyDir); len(entries) != 0 {
		out = append(out, "key files")
	}
	return out
}

// S-3: a failure at any step leaves nothing that this call created, and the
// error says what was rolled back.
func TestFailureAtEachStepLeavesNothingBehind(t *testing.T) {
	cases := []struct {
		name   string
		key    map[string]any
		args   map[string]any
		inject func(*fakecloud.Cloud)
		undone string
	}{
		{"key pair", generateKey("kk"), nil, func(f *fakecloud.Cloud) { f.FailRequest("POST", "/compute/v2.1/os-keypairs", 500) }, "key files"},
		{"security group", generateKey("kk"), nil, func(f *fakecloud.Cloud) { f.FailRequest("POST", "/network/v2.0/security-groups", 500) }, "key pair mcp-kk"},
		{"security rule", generateKey("kk"), nil, func(f *fakecloud.Cloud) { f.FailRequest("POST", "/network/v2.0/security-group-rules", 500) }, "security group"},
		{"server create", generateKey("kk"), nil, func(f *fakecloud.Cloud) { f.FailRequest("POST", "/compute/v2.1/servers", 500) }, "security group"},
		{"server ERROR", generateKey("kk"), nil, func(f *fakecloud.Cloud) { f.FailBuilds("No valid host was found") }, "server mcp-web"},
		{"floating ip", generateKey("kk"), map[string]any{"floating_ip": true}, func(f *fakecloud.Cloud) { f.FailRequest("POST", "/network/v2.0/floatingips", 500) }, "server mcp-web"},
		{"imported key, server ERROR", map[string]any{"import": map[string]any{"name": "kk", "public_key": ""}}, nil, func(f *fakecloud.Cloud) { f.FailBuilds("boom") }, "key pair mcp-kk"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, nil)
			tc.inject(e.fake)
			key := tc.key
			if imp, ok := key["import"].(map[string]any); ok {
				imp["public_key"] = publicKeyLine(t, "ed25519", 0)
			}
			args := map[string]any{"name": "web", "key": key}
			for k, v := range tc.args {
				args[k] = v
			}
			res := e.call("create_server", args)
			if !res.IsError {
				t.Fatalf("the injected failure did not fail the call: %s", res.Text)
			}
			message, _ := res.JSON["error"].(map[string]any)["message"].(string)
			if !strings.Contains(message, "rolled back:") || !strings.Contains(message, tc.undone) {
				t.Errorf("the error must say what was rolled back (%q): %s", tc.undone, message)
			}
			if left := leaks(e); len(left) > 0 {
				t.Errorf("left behind: %v", left)
			}
		})
	}
}

// A security group that was already there is not this call's to remove.
func TestRollbackLeavesAPreexistingSecurityGroup(t *testing.T) {
	e := newEnv(t, nil)
	e.fake.AddSecurityGroup(fakecloud.SecurityGroup{Name: "mcp-ssh", Rules: []fakecloud.SecurityRule{{ID: "r0", Direction: "ingress", Protocol: "tcp", PortMin: 22, PortMax: 22, RemoteIPPrefix: "172.16.0.0/12"}}})
	e.fake.FailBuilds("boom")
	if !e.call("create_server", map[string]any{"name": "web", "key": existingKey()}).IsError {
		t.Fatal("expected a failure")
	}
	groups := e.fake.SecurityGroups()
	if len(groups) != 1 || len(groups[0].Rules) != 1 || groups[0].Rules[0].ID != "r0" {
		t.Errorf("the group must be as it was: %+v", groups)
	}
}

// S-4: the same name again is idempotent when the arguments are the same, a
// conflict when they are not, and concurrent identical calls make one server.
func TestCreateServerIsIdempotentByName(t *testing.T) {
	e := newEnv(t, nil)
	args := map[string]any{"name": "web", "key": existingKey()}
	first := e.ok("create_server", args)
	again := e.ok("create_server", args)
	if again.JSON["id"] != first.JSON["id"] || again.JSON["already_existed"] != true {
		t.Errorf("first %s, again %s", first.Text, again.Text)
	}
	different := e.call("create_server", map[string]any{"name": "web", "key": existingKey(), "flavor": "m1.medium"})
	if different.errorCode() != "conflict" {
		t.Errorf("got %s", different.Text)
	}
	// a server of somebody else with that name is a conflict, never a match
	e.fake.AddServer(fakecloud.Server{ID: "33333333-3333-3333-3333-333333333333", Name: "mcp-squatter", ImageID: "img-1", FlavorID: "f-1", KeyName: "someone-elses"})
	if res := e.call("create_server", map[string]any{"name": "squatter", "key": existingKey()}); res.errorCode() != "conflict" {
		t.Errorf("got %s", res.Text)
	}
	count := 0
	for _, s := range e.fake.Servers() {
		if s.Name == "mcp-web" {
			count++
		}
	}
	if count != 1 {
		t.Errorf("%d servers named mcp-web", count)
	}
}

func TestConcurrentIdenticalCreatesMakeOneServer(t *testing.T) {
	e := newEnv(t, nil)
	e.fake.SetBuildPolls(3)
	var wg sync.WaitGroup
	results := make([]string, 4)
	for i := range results {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := mcp.CallToolRequest{}
			req.Params.Name = "create_server"
			req.Params.Arguments = map[string]any{"name": "race", "key": generateKey("race-key")}
			res, err := e.mcp.CallTool(context.Background(), req)
			if err != nil {
				results[i] = "transport: " + err.Error()
				return
			}
			results[i] = res.Content[0].(mcp.TextContent).Text
			if res.IsError {
				results[i] = "ERROR " + results[i]
			}
		}()
	}
	wg.Wait()
	created := 0
	for _, s := range e.fake.Servers() {
		if s.Name == "mcp-race" {
			created++
		}
	}
	if created != 1 {
		t.Errorf("%d servers: %v", created, results)
	}
	existed := 0
	for _, r := range results {
		if strings.HasPrefix(r, "ERROR") || strings.HasPrefix(r, "transport") {
			t.Errorf("a concurrent identical call failed: %s", r)
		}
		if strings.Contains(r, `"already_existed":true`) {
			existed++
		}
	}
	if existed != len(results)-1 {
		t.Errorf("all but one must see the existing server: %v", results)
	}
	if n := len(e.fake.Keypairs()); n != 3 {
		t.Errorf("one key pair was made: %d key pairs", n)
	}
}

// S-5: delete.
func TestDeleteServer(t *testing.T) {
	e := newEnv(t, nil)
	created := e.ok("create_server", map[string]any{"name": "doomed", "key": generateKey("doomed-key"), "floating_ip": true})
	id := created.JSON["id"].(string)

	if res := e.call("delete_server", map[string]any{"server": "legacy-db", "confirm_name": "legacy-db"}); res.errorCode() != "not_managed" {
		t.Errorf("a server of somebody else: %s", res.Text)
	}
	if res := e.call("delete_server", map[string]any{"server": "doomed", "confirm_name": "wrong"}); res.errorCode() != "confirmation_mismatch" {
		t.Errorf("a wrong confirmation: %s", res.Text)
	}
	if !slices.ContainsFunc(e.fake.Servers(), func(s fakecloud.Server) bool { return s.ID == id }) {
		t.Fatal("a refusal deleted the server")
	}
	res := e.ok("delete_server", map[string]any{"server": "doomed", "confirm_name": "mcp-doomed", "delete_keypair": true})
	if res.JSON["deleted"] != true || res.JSON["released_floating_ip"] == nil || res.JSON["deleted_keypair"] != "mcp-doomed-key" {
		t.Errorf("got %s", res.Text)
	}
	if left := leaks(e); len(left) != 1 || left[0] != "security group mcp-ssh" {
		t.Errorf("only the shared SSH group may remain: %v", left)
	}
	again := e.ok("delete_server", map[string]any{"server": "doomed", "confirm_name": "mcp-doomed"})
	if again.JSON["already_absent"] != true {
		t.Errorf("deleting twice is a success: %s", again.Text)
	}
}

func TestDeleteKeepsAKeyThatAnotherServerUses(t *testing.T) {
	e := newEnv(t, nil)
	e.ok("create_server", map[string]any{"name": "one", "key": generateKey("shared")})
	e.ok("create_server", map[string]any{"name": "two", "key": map[string]any{"existing": "mcp-shared"}})
	res := e.ok("delete_server", map[string]any{"server": "one", "confirm_name": "mcp-one", "delete_keypair": true})
	if res.JSON["deleted_keypair"] != nil || res.JSON["warnings"] == nil {
		t.Errorf("the key is in use: %s", res.Text)
	}
	if !slices.ContainsFunc(e.fake.Keypairs(), func(k fakecloud.Keypair) bool { return k.Name == "mcp-shared" }) {
		t.Error("the key pair must stay")
	}
}

func TestDeleteToolsAreNotListedWhenDisabled(t *testing.T) {
	e := newEnv(t, func(c *config.Config) {
		c.Features[config.FeatureServerDelete], c.Features[config.FeatureKeypairDelete] = false, false
		c.Features[config.FeatureServerFloatingIP] = false
	})
	listed, err := e.mcp.ListTools(context.Background(), mcp.ListToolsRequest{})
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range listed.Tools {
		switch tool.Name {
		case "delete_server", "delete_keypair", "attach_floating_ip", "detach_floating_ip":
			t.Errorf("%s is listed although the policy rules it out", tool.Name)
		}
	}
	req := mcp.CallToolRequest{}
	req.Params.Name = "delete_server"
	req.Params.Arguments = map[string]any{"server": "mcp-build-1", "confirm_name": "mcp-build-1"}
	if res, err := e.mcp.CallTool(context.Background(), req); err == nil && !res.IsError {
		t.Error("an unlisted tool cannot be called")
	}
}

// S-6: waiting honours the policy's limit and cancellation, and says how it goes.
func TestWaitIsBoundedByThePolicy(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.Policy.MaxWaitSeconds = 1 })
	e.fake.SetBuildPolls(1_000_000)
	start := time.Now()
	res := e.ok("create_server", map[string]any{"name": "slow", "key": existingKey()})
	if elapsed := time.Since(start); elapsed < 900*time.Millisecond || elapsed > 10*time.Second {
		t.Errorf("waited %v", elapsed)
	}
	if res.JSON["status"] != "BUILD" || !strings.Contains(res.Text, "still building") {
		t.Errorf("a server that did not finish is reported as it is: %s", res.Text)
	}
	if !slices.ContainsFunc(e.fake.Servers(), func(s fakecloud.Server) bool { return s.Name == "mcp-slow" }) {
		t.Error("a server that is slow is not rolled back")
	}
}

func TestWaitHonoursCancellation(t *testing.T) {
	e := newEnv(t, nil)
	e.fake.SetBuildPolls(1_000_000)
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	req := mcp.CallToolRequest{}
	req.Params.Name = "create_server"
	req.Params.Arguments = map[string]any{"name": "slow", "key": existingKey()}
	start := time.Now()
	_, _ = e.mcp.CallTool(ctx, req)
	if time.Since(start) > 5*time.Second {
		t.Errorf("a cancelled call went on for %v", time.Since(start))
	}
}

func TestWaitSendsProgress(t *testing.T) {
	e := newEnv(t, nil)
	e.fake.SetBuildPolls(3)
	req := mcp.CallToolRequest{}
	req.Params.Name = "create_server"
	req.Params.Arguments = map[string]any{"name": "watched", "key": existingKey()}
	req.Params.Meta = &mcp.Meta{ProgressToken: "t-1"}
	if res, err := e.mcp.CallTool(context.Background(), req); err != nil || res.IsError {
		t.Fatalf("%v %v", res, err)
	}
	var messages []string
	for len(e.notifications) > 0 {
		messages = append(messages, <-e.notifications)
	}
	joined := strings.Join(messages, "|")
	if !strings.Contains(joined, "creating the server") || !strings.Contains(joined, "BUILD") {
		t.Errorf("progress: %v", messages)
	}
}

// S-7: a dry run changes nothing and says what the policy and the quotas think.
func TestDryRun(t *testing.T) {
	e := newEnv(t, nil)
	res := e.ok("create_server", map[string]any{"name": "web", "key": generateKey("kk"), "dry_run": true})
	if res.JSON["dry_run"] != true || res.JSON["verdict"] == nil {
		t.Errorf("got %s", res.Text)
	}
	for _, args := range []struct {
		tool string
		args map[string]any
	}{
		{"create_keypair", map[string]any{"name": "kk", "dry_run": true}},
		{"delete_server", map[string]any{"server": "mcp-build-1", "confirm_name": "mcp-build-1", "dry_run": true}},
		{"stop_server", map[string]any{"server": "mcp-build-1", "dry_run": true}},
		{"delete_keypair", map[string]any{"name": "mcp-build-1", "confirm_name": "mcp-build-1", "dry_run": true}},
	} {
		if r := e.ok(args.tool, args.args); r.JSON["dry_run"] != true {
			t.Errorf("%s: %s", args.tool, r.Text)
		}
	}
	if e.fake.MutatingCalls() != 0 {
		t.Errorf("a dry run reached the cloud: %v", e.fake.Requests())
	}
	// and it refuses what the real call would refuse
	e2 := newEnv(t, func(c *config.Config) { c.Policy.AllowedFlavors = []string{"m1.small"} })
	denied := e2.call("create_server", map[string]any{"name": "web", "key": existingKey(), "flavor": "m1.huge", "dry_run": true})
	if denied.errorCode() != "policy_denied" {
		t.Errorf("got %s", denied.Text)
	}
	// dry runs do not use the rate limit
	e3 := newEnv(t, func(c *config.Config) { c.Policy.MaxMutationsPerMinute = 1 })
	for range 5 {
		e3.ok("create_keypair", map[string]any{"name": "kk", "dry_run": true})
	}
}

// S-8: the SSH rule is TCP/22 from the configured sources and nothing else.
func TestSSHRule(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.Policy.SSHSourceCIDRs = []string{"10.0.0.0/8", "192.168.1.0/24"} })
	e.ok("create_server", map[string]any{"name": "one", "key": existingKey()})
	groups := e.fake.SecurityGroups()
	if len(groups) != 1 || groups[0].Name != "mcp-ssh" || len(groups[0].Rules) != 2 {
		t.Fatalf("groups: %+v", groups)
	}
	sources := []string{}
	for _, r := range groups[0].Rules {
		if r.Direction != "ingress" || r.Protocol != "tcp" || r.PortMin != 22 || r.PortMax != 22 {
			t.Errorf("a rule other than TCP/22: %+v", r)
		}
		sources = append(sources, r.RemoteIPPrefix)
	}
	slices.Sort(sources)
	if !slices.Equal(sources, []string{"10.0.0.0/8", "192.168.1.0/24"}) {
		t.Errorf("sources %v", sources)
	}
	// another server: the same rules, no duplicates; a narrower source adds one
	e.ok("create_server", map[string]any{"name": "two", "key": existingKey()})
	e.ok("create_server", map[string]any{"name": "three", "key": existingKey(), "ssh_source_cidr": "10.1.2.0/24"})
	if rules := e.fake.SecurityGroups()[0].Rules; len(rules) != 3 {
		t.Errorf("rules: %+v", rules)
	}
	// an explicit group is used as it is
	e.fake.AddSecurityGroup(fakecloud.SecurityGroup{Name: "theirs"})
	e.ok("create_server", map[string]any{"name": "four", "key": existingKey(), "security_group": "theirs"})
	for _, g := range e.fake.SecurityGroups() {
		if g.Name == "theirs" && len(g.Rules) != 0 {
			t.Errorf("a group of their own is not edited: %+v", g)
		}
	}
	if res := e.call("create_server", map[string]any{"name": "five", "key": existingKey(), "security_group": "theirs", "ssh_source_cidr": "10.0.0.0/24"}); res.errorCode() != "invalid_argument" {
		t.Errorf("got %s", res.Text)
	}
	if res := e.call("create_server", map[string]any{"name": "six", "key": existingKey(), "security_group": "nowhere"}); res.errorCode() != "not_found" {
		t.Errorf("got %s", res.Text)
	}
}

func TestPowerTools(t *testing.T) {
	e := newEnv(t, nil)
	e.ok("create_server", map[string]any{"name": "cycle", "key": existingKey()})
	if res := e.ok("stop_server", map[string]any{"server": "cycle"}); res.JSON["status"] != "SHUTOFF" || res.JSON["changed"] != true {
		t.Errorf("stop: %s", res.Text)
	}
	if res := e.ok("stop_server", map[string]any{"server": "mcp-cycle"}); res.JSON["changed"] != false {
		t.Errorf("stopping a stopped server is a success that changes nothing: %s", res.Text)
	}
	if res := e.call("reboot_server", map[string]any{"server": "cycle"}); res.errorCode() != "conflict" {
		t.Errorf("rebooting a stopped server: %s", res.Text)
	}
	if res := e.ok("start_server", map[string]any{"server": "cycle"}); res.JSON["status"] != "ACTIVE" {
		t.Errorf("start: %s", res.Text)
	}
	if res := e.ok("reboot_server", map[string]any{"server": "cycle", "hard": true}); res.JSON["changed"] != true {
		t.Errorf("reboot: %s", res.Text)
	}
	for _, tool := range []string{"start_server", "stop_server", "reboot_server"} {
		if res := e.call(tool, map[string]any{"server": "legacy-db"}); res.errorCode() != "not_managed" {
			t.Errorf("%s on a server of somebody else: %s", tool, res.Text)
		}
	}
	if res := e.call("stop_server", map[string]any{"server": "nowhere"}); res.errorCode() != "not_found" {
		t.Errorf("got %s", res.Text)
	}
}

func TestFloatingIPTools(t *testing.T) {
	e := newEnv(t, nil)
	e.ok("create_server", map[string]any{"name": "dock", "key": existingKey()})
	attached := e.ok("attach_floating_ip", map[string]any{"server": "dock"})
	address := attached.JSON["address"].(string)
	if attached.JSON["changed"] != true || !strings.HasPrefix(address, "203.0.113.") {
		t.Errorf("attach: %s", attached.Text)
	}
	if again := e.ok("attach_floating_ip", map[string]any{"server": "dock"}); again.JSON["changed"] != false || again.JSON["address"] != address {
		t.Errorf("attaching twice: %s", again.Text)
	}
	detached := e.ok("detach_floating_ip", map[string]any{"server": "dock"})
	if detached.JSON["released"] != true || len(e.fake.FloatingIPs()) != 0 {
		t.Errorf("detach: %s, %+v", detached.Text, e.fake.FloatingIPs())
	}
	if again := e.ok("detach_floating_ip", map[string]any{"server": "dock"}); again.JSON["changed"] != false {
		t.Errorf("detaching twice: %s", again.Text)
	}
	if res := e.call("attach_floating_ip", map[string]any{"server": "legacy-db"}); res.errorCode() != "not_managed" {
		t.Errorf("got %s", res.Text)
	}
}

func TestMutatingToolsRejectBadArguments(t *testing.T) {
	e := newEnv(t, nil)
	cases := []struct {
		tool string
		args map[string]any
	}{
		{"create_server", map[string]any{"name": "x1", "key": existingKey(), "bogus": 1}},
		{"create_server", map[string]any{"name": "x1"}},
		{"create_server", map[string]any{"name": "x1", "key": map[string]any{}}},
		{"create_server", map[string]any{"name": "x1", "key": map[string]any{"existing": "a", "generate": map[string]any{"name": "b"}}}},
		{"create_server", map[string]any{"name": "x1", "key": map[string]any{"existing": 5}}},
		{"create_server", map[string]any{"name": "x1", "key": map[string]any{"generate": map[string]any{"name": "ab", "extra": 1}}}},
		{"create_server", map[string]any{"name": "x1", "key": existingKey(), "volume_gb": "ten"}},
		{"create_server", map[string]any{"name": "x1", "key": existingKey(), "volume_gb": -1}},
		{"create_server", map[string]any{"name": "x1", "key": existingKey(), "floating_ip": true, "wait": false}},
		{"create_server", map[string]any{"name": "x1", "key": existingKey(), "tags": map[string]any{"a": 1}}},
		{"create_server", map[string]any{"name": 5, "key": existingKey()}},
		{"start_server", map[string]any{"server": "x", "hard": true}},
		{"delete_server", map[string]any{"server": "x"}},
		{"delete_keypair", map[string]any{"name": "x"}},
		{"attach_floating_ip", map[string]any{}},
	}
	for _, tc := range cases {
		if res := e.call(tc.tool, tc.args); res.errorCode() != "invalid_argument" {
			t.Errorf("%s %v: got %s", tc.tool, tc.args, res.Text)
		}
	}
	if e.fake.MutatingCalls() != 0 {
		t.Errorf("bad arguments reached the cloud: %v", e.fake.Requests())
	}
}

// P-1 for the mutating tools: annotated as what they are.
func TestMutatingToolsAreAnnotated(t *testing.T) {
	e := newEnv(t, nil)
	listed, err := e.mcp.ListTools(context.Background(), mcp.ListToolsRequest{})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]struct{ destructive, idempotent bool }{
		"create_keypair": {false, false}, "import_keypair": {false, false}, "delete_keypair": {true, true},
		"create_server": {false, true}, "start_server": {false, true}, "stop_server": {false, true}, "reboot_server": {false, false},
		"delete_server": {true, true}, "attach_floating_ip": {false, true}, "detach_floating_ip": {true, true},
	}
	seen := 0
	for _, tool := range listed.Tools {
		w, mutating := want[tool.Name]
		if !mutating {
			continue
		}
		seen++
		a := tool.Annotations
		if a.ReadOnlyHint == nil || *a.ReadOnlyHint || a.DestructiveHint == nil || *a.DestructiveHint != w.destructive || a.IdempotentHint == nil || *a.IdempotentHint != w.idempotent {
			t.Errorf("%s: annotations %+v, want destructive=%v idempotent=%v", tool.Name, a, w.destructive, w.idempotent)
		}
		if _, ok := tool.InputSchema.Properties["dry_run"]; !ok {
			t.Errorf("%s has no dry_run", tool.Name)
		}
	}
	if seen != len(want) {
		t.Errorf("%d of %d mutating tools are listed", seen, len(want))
	}
}

func TestRateLimitOnMutations(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.Policy.MaxMutationsPerMinute = 2 })
	e.ok("create_keypair", map[string]any{"name": "aa"})
	e.ok("create_keypair", map[string]any{"name": "bb"})
	res := e.call("create_keypair", map[string]any{"name": "cc"})
	if res.errorCode() != "quota_exceeded" || !strings.Contains(res.Text, "max_mutations_per_minute") {
		t.Errorf("got %s", res.Text)
	}
	e.ok("list_servers", nil) // reads are not limited
}

// P-4: the audit log has one line per mutation, none per read, no secret.
func TestAuditLog(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.Features[config.FeatureServerUserData] = true })
	const secret = "hunter2-SECRET-PASSWORD"
	line := publicKeyLine(t, "ed25519", 0)

	e.ok("list_servers", nil)
	e.ok("get_quota", nil)
	e.call("create_server", map[string]any{"name": "Bad Name", "key": existingKey()})                                                                                                                                     // refused: no mutation
	e.ok("create_server", map[string]any{"name": "dry", "key": existingKey(), "dry_run": true})                                                                                                                           // dry: none
	e.ok("create_keypair", map[string]any{"name": "one"})                                                                                                                                                                 // 1
	e.ok("import_keypair", map[string]any{"name": "two", "public_key": line})                                                                                                                                             // 2
	e.ok("create_server", map[string]any{"name": "web", "key": map[string]any{"existing": "mcp-two"}, "user_data": "#cloud-config\npassword: " + secret, "floating_ip": true, "tags": map[string]any{"purpose": "test"}}) // 3
	e.ok("create_server", map[string]any{"name": "web", "key": map[string]any{"existing": "mcp-two"}, "user_data": "#cloud-config\npassword: " + secret, "floating_ip": true, "tags": map[string]any{"purpose": "test"}}) // idempotent: none
	e.ok("stop_server", map[string]any{"server": "web"})                                                                                                                                                                  // 4
	e.ok("stop_server", map[string]any{"server": "web"})                                                                                                                                                                  // no-op: none
	e.ok("delete_server", map[string]any{"server": "web", "confirm_name": "mcp-web"})                                                                                                                                     // 5

	entries := auditLines(t, e.auditPath)
	var tools []string
	for _, entry := range entries {
		tools = append(tools, entry["tool"].(string))
		if entry["request_id"] == "" || entry["time"] == nil || entry["outcome"] != "ok" || entry["cloud"] != "test" {
			t.Errorf("an incomplete entry: %v", entry)
		}
		if len(entry["resources"].([]any)) == 0 {
			t.Errorf("an entry without resources: %v", entry)
		}
	}
	want := []string{"create_keypair", "import_keypair", "create_server", "stop_server", "delete_server"}
	if !slices.Equal(tools, want) {
		t.Errorf("audited tools %v, want %v", tools, want)
	}
	raw := readFile(t, e.auditPath)
	for _, forbidden := range []string{secret, line, "PRIVATE KEY", fakecloud.DefaultPassword, "fake-token"} {
		if strings.Contains(raw, forbidden) {
			t.Errorf("the audit log contains %q", forbidden)
		}
	}
	if !strings.Contains(raw, "sha256:") || !strings.Contains(raw, `"purpose":"test"`) {
		t.Errorf("the audit log should keep digests of secrets and plain metadata:\n%s", raw)
	}
}

// A failed call that changed something is audited too, with what it undid.
func TestAuditLogRecordsRollbacks(t *testing.T) {
	e := newEnv(t, nil)
	e.fake.FailBuilds("boom")
	e.call("create_server", map[string]any{"name": "web", "key": generateKey("kk")})
	entries := auditLines(t, e.auditPath)
	if len(entries) != 1 || entries[0]["outcome"] != "cloud_error" || len(entries[0]["rolled_back"].([]any)) == 0 {
		t.Errorf("entries: %v", entries)
	}
}

// An address this server did not allocate is not this server's to release.
func TestOnlyOurOwnFloatingIPsAreReleased(t *testing.T) {
	for _, how := range []string{"detach", "delete"} {
		t.Run(how, func(t *testing.T) {
			e := newEnv(t, nil)
			created := e.ok("create_server", map[string]any{"name": "dock", "key": existingKey()})
			port := e.fake.PortOf(created.JSON["id"].(string))
			e.fake.AddFloatingIP(fakecloud.FloatingIP{ID: "theirs", Address: "203.0.113.9", NetworkID: "net-2", PortID: port, Description: "reserved by the network team"})
			if how == "detach" {
				if res := e.ok("detach_floating_ip", map[string]any{"server": "dock"}); res.JSON["released"] != false {
					t.Errorf("got %s", res.Text)
				}
			} else {
				e.ok("delete_server", map[string]any{"server": "dock", "confirm_name": "mcp-dock"})
			}
			if !slices.ContainsFunc(e.fake.FloatingIPs(), func(f fakecloud.FloatingIP) bool { return f.ID == "theirs" }) {
				t.Error("a floating IP of somebody else was released")
			}
		})
	}
}
