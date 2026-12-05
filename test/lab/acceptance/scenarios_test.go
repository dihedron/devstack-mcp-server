//go:build lab

package acceptance

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// L-1
func TestConfigAndCloudCheck(t *testing.T) {
	for _, command := range []string{"config", "cloud"} {
		out, err := run(lab.binary, command, "check", "--config", lab.config)
		if err != nil {
			t.Errorf("%s check: %v", command, err)
		}
		record(out)
		t.Log(out)
	}
}

// names is the "name" of each entry of a list in an answer.
func names(answer map[string]any, key string) []string {
	var out []string
	list, _ := answer[key].([]any)
	for _, item := range list {
		entry, _ := item.(map[string]any)
		name, _ := entry["name"].(string)
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}

// L-2
func TestReadOnlyTools(t *testing.T) {
	s := start(t)
	for key, want := range map[string][]string{
		"images":   {lab.env.Openstack.Cirros, lab.env.Openstack.Ubuntu},
		"flavors":  {"lab.small"},
		"networks": {"mcp-net", "mcp-net2"},
	} {
		slices.Sort(want)
		if got := names(s.ok("list_"+key, nil), key); !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", key, got, want)
		}
	}
	s.ok("list_keypairs", nil)
	s.ok("list_servers", map[string]any{"managed_only": false})
	quota := s.ok("get_quota", nil)
	instances := quota["cloud"].(map[string]any)["instances"].(map[string]any)
	limits := cloud(t, "limits", "show", "--absolute", "-f", "value")
	if want := fmt.Sprintf("instances %v", instances["max"]); !slices.Contains(strings.Split(limits, "\n"), want) {
		t.Errorf("get_quota says %q, the cloud says:\n%s", want, limits)
	}
}

// L-3
func TestKeyModes(t *testing.T) {
	unchanged(t)
	s := start(t)
	own := filepath.Join(t.TempDir(), "id")
	if _, err := run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", own); err != nil {
		t.Fatal(err)
	}
	public, err := os.ReadFile(own + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(public))

	t.Run("generate", func(t *testing.T) {
		s := &session{t, s.mcp}
		args := map[string]any{"name": "gen", "key": generate("gen"), "floating_ip": true}
		login(t, s.create(args))
		// the same call again is the same server
		if again := s.ok("create_server", args); again["already_existed"] != true {
			t.Errorf("not idempotent: %v", again)
		}
	})
	t.Run("rsa", func(t *testing.T) {
		s := &session{t, s.mcp}
		login(t, s.create(map[string]any{"name": "rsa", "floating_ip": true,
			"key": map[string]any{"generate": map[string]any{"name": "rsa", "type": "rsa-4096"}}}))
	})
	t.Run("import", func(t *testing.T) {
		s := &session{t, s.mcp}
		login(t, s.create(map[string]any{"name": "imp", "floating_ip": true,
			"key": map[string]any{"import": map[string]any{"name": "imp", "public_key": line}}}), "-i", own)
	})
	t.Run("existing", func(t *testing.T) {
		s := &session{t, s.mcp}
		t.Cleanup(func() { s.ok("delete_keypair", map[string]any{"name": "mcp-mine", "confirm_name": "mcp-mine"}) })
		s.ok("import_keypair", map[string]any{"name": "mine", "public_key": line})
		login(t, s.create(map[string]any{"name": "exi", "floating_ip": true,
			"key": map[string]any{"existing": "mine"}}), "-i", own)
	})
}

// L-4
func TestAnsibleInventory(t *testing.T) {
	unchanged(t)
	s := start(t)
	created := s.create(map[string]any{"name": "ans", "image": lab.env.Openstack.Ubuntu, "key": generate("ans"), "floating_ip": true})
	login(t, created)
	for _, format := range []string{"yaml", "ini"} {
		text := s.ok("get_ansible_inventory", map[string]any{"format": format})["inventory"].(string)
		path := filepath.Join(t.TempDir(), "inventory."+format)
		if format == "ini" {
			path = filepath.Join(filepath.Dir(path), "hosts")
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		options := `-o ProxyCommand="` + jump() + `" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null`
		t.Setenv("ANSIBLE_HOST_KEY_CHECKING", "False")
		eventually(t, 3*time.Minute, "ansible ping ("+format+")", func() error {
			out, err := run("ansible", "mcp-ans", "-i", path, "-m", "ping", "--ssh-common-args="+options)
			if err == nil && !strings.Contains(out, `"ping": "pong"`) {
				err = fmt.Errorf("no pong: %s", out)
			}
			return err
		})
	}
}

// L-5, L-6, L-11 (console log)
func TestPowerAndFloatingIP(t *testing.T) {
	unchanged(t)
	s := start(t)
	created := s.create(map[string]any{"name": "pow", "key": generate("pow")})
	server := map[string]any{"server": "mcp-pow"}
	state := func(want string) {
		t.Helper()
		got := s.ok("get_server", server)["server"].(map[string]any)["status"]
		if got != want {
			t.Errorf("status %v, want %s", got, want)
		}
	}
	for _, step := range []struct {
		tool    string
		changed bool
		want    string
	}{
		{"stop_server", true, "SHUTOFF"}, {"stop_server", false, "SHUTOFF"},
		{"start_server", true, "ACTIVE"}, {"start_server", false, "ACTIVE"},
		{"reboot_server", true, "ACTIVE"},
	} {
		if answer := s.ok(step.tool, server); answer["changed"] != step.changed {
			t.Errorf("%s: %v, want changed %t", step.tool, answer, step.changed)
		}
		state(step.want)
	}
	s.ok("reboot_server", map[string]any{"server": "mcp-pow", "hard": true})
	state("ACTIVE")

	attached := s.ok("attach_floating_ip", server)
	if attached["changed"] != true || attached["address"] == "" {
		t.Fatalf("attach: %v", attached)
	}
	if again := s.ok("attach_floating_ip", server); again["changed"] != false {
		t.Errorf("attach again: %v", again)
	}
	key := created["keypair"].(map[string]any)["private_key_path"].(string)
	login(t, map[string]any{"ssh_command": fmt.Sprintf("ssh -i %s cirros@%s", key, attached["address"])})
	if detached := s.ok("detach_floating_ip", server); detached["released"] != true {
		t.Errorf("detach: %v", detached)
	}
	if again := s.ok("detach_floating_ip", server); again["changed"] != false {
		t.Errorf("detach again: %v", again)
	}

	before := auditLines(t)
	console := s.ok("get_console_log", map[string]any{"server": "mcp-pow", "lines": 20})
	untrusted, _ := console["untrusted"].(map[string]any)
	if text, _ := untrusted["console_log"].(string); text == "" {
		t.Errorf("no console log under untrusted: %v", console)
	}
	if after := auditLines(t); after != before {
		t.Errorf("a read wrote %d audit lines", after-before)
	}
}

// L-7
func TestExistingPortsAndVolumes(t *testing.T) {
	unchanged(t)
	s := start(t)
	port := cloud(t, "port", "create", "--network", "mcp-net", "lab-port", "-f", "value", "-c", "id")
	t.Cleanup(func() { cloud(t, "port", "delete", port) })
	var volumes []string
	for _, name := range []string{"lab-vol1", "lab-vol2"} {
		id := cloud(t, "volume", "create", "--size", "1", name, "-f", "value", "-c", "id")
		volumes = append(volumes, id)
		t.Cleanup(func() { cloud(t, "volume", "delete", id) })
	}
	free := func() {
		t.Helper()
		eventually(t, 2*time.Minute, "the existing port and volumes to be free", func() error {
			if owner := cloud(t, "port", "show", port, "-f", "value", "-c", "device_id"); owner != "" {
				return fmt.Errorf("the port is bound to %s", owner)
			}
			for _, id := range volumes {
				if status := cloud(t, "volume", "show", id, "-f", "value", "-c", "status"); status != "available" {
					return fmt.Errorf("volume %s is %s", id, status)
				}
			}
			return nil
		})
	}
	free()
	if listed := fmt.Sprint(s.ok("list_ports", nil)); !strings.Contains(listed, port) {
		t.Errorf("list_ports does not show %s: %s", port, listed)
	}
	listed := fmt.Sprint(s.ok("list_volumes", nil))
	for _, id := range volumes {
		if !strings.Contains(listed, id) {
			t.Errorf("list_volumes does not show %s: %s", id, listed)
		}
	}

	for name, extra := range map[string]map[string]any{
		"port":   {"ports": []any{port}},
		"volume": {"volumes": []any{map[string]any{"volume": "lab-vol1"}}},
		"mixed":  {"ports": []any{"lab-port"}, "network": "mcp-net2", "volumes": []any{map[string]any{"volume": volumes[0]}, map[string]any{"volume": volumes[1]}}, "volume_gb": 1},
	} {
		t.Run(name, func(t *testing.T) {
			s := &session{t, s.mcp}
			t.Cleanup(free) // after the server's deletion
			args := map[string]any{"name": "ex-" + name, "key": generate("ex-" + name)}
			for k, v := range extra {
				args[k] = v
			}
			answer := s.create(args)
			got := fmt.Sprint(answer["ports"], answer["volumes"])
			for _, want := range []any{args["ports"], args["volumes"]} {
				if want != nil && !strings.Contains(got, "existing:true") {
					t.Errorf("nothing marked existing: %s", got)
				}
			}
			if name == "mixed" {
				ports, _ := answer["ports"].([]any)
				attached, _ := answer["volumes"].([]any)
				if len(ports) != 2 || len(attached) < 2 {
					t.Errorf("want 2 ports and the existing volumes: %v %v", ports, attached)
				}
			}
		})
	}
}

// L-8
func TestBootVolume(t *testing.T) {
	unchanged(t) // the volume goes with the server
	s := start(t)
	s.create(map[string]any{"name": "bfv", "key": generate("bfv"), "volume_gb": 1})
	attached := cloud(t, "server", "show", "mcp-bfv", "-f", "json", "-c", "volumes_attached")
	if !regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-`).MatchString(attached) {
		t.Errorf("the server has no volume: %s", attached)
	}
}

// L-9
func TestRefusals(t *testing.T) {
	unchanged(t)
	s := start(t)
	// two servers the agent did not make: one outside the prefix, one inside it
	for _, name := range []string{"foreign", "mcp-foreign"} {
		cloud(t, "server", "create", "--image", lab.env.Openstack.Cirros, "--flavor", "lab.small", "--network", "mcp-net", "--wait", name)
		t.Cleanup(func() { cloud(t, "server", "delete", "--wait", name) })
	}
	before, lines := inventory(t), auditLines(t)

	for want, args := range map[string][]map[string]any{
		"policy_denied": {
			{"flavor": "m1.tiny"},
			{"image": "no-such-image"},
			{"network": "public"},
			{"ssh_source_cidr": "0.0.0.0/0"},
			{"user_data": "#!/bin/sh\n"},
		},
		"quota_exceeded": {{"volume_gb": 21}},
	} {
		for _, extra := range args {
			full := map[string]any{"name": "no", "key": generate("no")}
			for k, v := range extra {
				full[k] = v
			}
			s.refused(want, "create_server", full)
		}
	}
	for _, name := range []string{"foreign", "mcp-foreign"} {
		s.refused("not_managed", "delete_server", map[string]any{"server": name, "confirm_name": name})
		s.refused("not_managed", "stop_server", map[string]any{"server": name})
	}
	s.ok("create_server", map[string]any{"name": "dry", "key": generate("dry"), "dry_run": true})
	if after := inventory(t); fmt.Sprint(after) != fmt.Sprint(before) {
		t.Errorf("the cloud changed: before %q, after %q", before, after)
	}
	if after := auditLines(t); after != lines {
		t.Errorf("refusals wrote %d audit lines", after-lines)
	}

	s.create(map[string]any{"name": "conf", "key": generate("conf")})
	s.refused("confirmation_mismatch", "delete_server", map[string]any{"server": "mcp-conf", "confirm_name": "conf-x"})
	s.ok("get_server", map[string]any{"server": "mcp-conf"})
}

// L-10, L-11: keys, the audit log and secrets. Last in the file, so that the
// transcript holds the whole run.
func TestKeysAuditAndSecrets(t *testing.T) {
	unchanged(t)
	s := start(t)
	before := auditLines(t)
	key := s.ok("create_keypair", map[string]any{"name": "aud"})
	s.ok("delete_keypair", map[string]any{"name": "mcp-aud", "confirm_name": "mcp-aud"})
	if again := s.ok("delete_keypair", map[string]any{"name": "mcp-aud", "confirm_name": "mcp-aud"}); again["already_absent"] != true {
		t.Errorf("delete again: %v", again)
	}
	if got := auditLines(t) - before; got != 2 {
		t.Errorf("%d audit lines for 2 mutations", got)
	}
	if _, err := os.Stat(key["private_key_path"].(string)); !os.IsNotExist(err) {
		t.Errorf("the private key file is still there: %v", err)
	}

	clouds, err := os.ReadFile(filepath.Join(lab.state, "clouds.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	match := regexp.MustCompile(`application_credential_secret: "([^"]+)"`).FindSubmatch(clouds)
	if match == nil {
		t.Fatal("no secret in clouds.yaml")
	}
	audit, err := os.ReadFile(filepath.Join(lab.state, "audit", "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	transcript.Lock()
	defer transcript.Unlock()
	for what, text := range map[string]string{"answers and logs": transcript.String(), "audit log": string(audit)} {
		if strings.Contains(text, string(match[1])) {
			t.Errorf("the application credential secret is in the %s", what)
		}
		if strings.Contains(text, "PRIVATE KEY") {
			t.Errorf("a private key is in the %s", what)
		}
	}
}
