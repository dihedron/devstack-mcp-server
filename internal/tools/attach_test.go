package tools

import (
	"encoding/base64"
	"slices"
	"strings"
	"testing"

	"github.com/dihedron/devstack-mcp-server/internal/config"
	"github.com/dihedron/devstack-mcp-server/test/fakecloud"
)

// provisioning enables everything, with existing resources seeded.
func provisioning(t *testing.T, mutate ...func(*config.Config)) *env {
	t.Helper()
	e := newEnv(t, resources(append([]func(*config.Config){func(c *config.Config) {
		c.Policy.AllowedNetworks = []string{"private", "public"}
		c.Policy.MaxVolumesPerServer, c.Policy.MaxNICsPerServer = 4, 4
		c.Policy.AllowedMountPrefixes = []string{"/data", "/srv"}
	}}, mutate...)...))
	seedExisting(e.fake)
	return e
}

func fullServer() map[string]any {
	return map[string]any{
		"name": "web", "key": existingKey(), "network": "private", "ports": []any{"pt-free-1"},
		"volumes": []any{
			map[string]any{"size_gb": 5, "type": "fast", "mount_point": "/data"},
			map[string]any{"volume": "vol-data", "mount_point": "/srv/old", "filesystem": "xfs"},
		},
	}
}

func strs(v any) []string {
	list, _ := v.([]any)
	var out []string
	for _, item := range list {
		text, _ := item.(string)
		out = append(out, text)
	}
	return out
}

func ownerOf(p fakecloud.Port) string {
	for _, tag := range p.Tags {
		if owner, found := strings.CutPrefix(tag, "mcp-owner="); found {
			return owner
		}
	}
	return ""
}

func requestIndex(e *env, method, part string) int {
	return slices.IndexFunc(e.fake.Requests(), func(r string) bool { return strings.HasPrefix(r, method+" ") && strings.Contains(r, part) })
}

// P-11 and M-1: new ports and volumes are made for the server, marked as its
// own, described, and mounted by the generated user data.
func TestServerWithNewVolumesAndItsOwnPort(t *testing.T) {
	e := provisioning(t)
	res := e.ok("create_server", fullServer())
	nic, found := e.port("mcp-web-nic0")
	if !found || ownerOf(nic) != "mcp-web" || nic.DeviceID != res.JSON["id"] || len(nic.SecurityGroups) != 1 {
		t.Fatalf("own port: %+v (%s)", nic, res.Text)
	}
	vol, found := e.volume("mcp-web-vol0")
	if !found || vol.Metadata["mcp-owner"] != "mcp-web" || vol.Metadata["managed-by"] != "devstack-mcp-server" || vol.SizeGB != 5 || vol.Status != "in-use" {
		t.Fatalf("own volume: %+v (%s)", vol, res.Text)
	}
	volumes := entries(res, "volumes")
	if len(volumes) != 2 || volumes[0]["id"] != vol.ID || volumes[0]["created_for_server"] != true || volumes[0]["mount_point"] != "/data" ||
		volumes[1]["id"] != "vol-data" || volumes[1]["existing"] != true || volumes[1]["mount_point"] != "/srv/old" {
		t.Fatalf("volumes: %s", res.Text)
	}
	if !strings.Contains(res.Text, "ACTIVE does not mean mounted") {
		t.Errorf("no warning about mounting: %s", res.Text)
	}
	server := e.fake.Servers()[len(e.fake.Servers())-1]
	data, err := base64.StdEncoding.DecodeString(server.UserData)
	if err != nil || !strings.Contains(string(data), "mount_volume "+vol.ID+" /data ext4") || !strings.Contains(string(data), "mount_volume vol-data /srv/old xfs") {
		t.Errorf("user data: %s (%v)", data, err)
	}
	if got := e.ok("get_server", map[string]any{"server": "web"}); len(entries(got, "volumes")) != 2 || entries(got, "volumes")[0]["mount_point"] != "/data" || len(entries(got, "ports")) != 2 {
		t.Errorf("get_server: %s", got.Text)
	}
	for _, format := range []string{"yaml", "ini"} {
		if inv := e.ok("get_ansible_inventory", map[string]any{"format": format}); !strings.Contains(inv.Text, "mcp_mounts") || !strings.Contains(inv.Text, "/srv/old") {
			t.Errorf("%s inventory: %s", format, inv.Text)
		}
	}
	before := e.fake.MutatingCalls()
	if again := e.ok("create_server", fullServer()); again.JSON["already_existed"] != true || e.fake.MutatingCalls() != before {
		t.Errorf("repeat: %s", again.Text)
	}
	other := fullServer()
	other["volumes"] = vols("vol-data")
	if res := e.call("create_server", other); res.errorCode() != "conflict" {
		t.Errorf("other volumes are another server: %s", res.Text)
	}
}

// P-11: delete removes what was made for the server; existing ones survive.
func TestDeleteServerRemovesItsOwnAndReleasesTheRest(t *testing.T) {
	e := provisioning(t)
	e.ok("create_server", fullServer())
	vol, _ := e.volume("mcp-web-vol0")
	res := e.ok("delete_server", map[string]any{"server": "web", "confirm_name": "mcp-web"})
	if _, found := e.port("mcp-web-nic0"); found {
		t.Error("the own port stays")
	}
	if _, found := e.volume("mcp-web-vol0"); found {
		t.Error("the own volume stays")
	}
	if v, found := volumeState(e, "vol-data"); !found || v.Status != "available" {
		t.Errorf("existing volume: %+v", v)
	}
	if p, found := portState(e, "pt-free-1"); !found || p.DeviceID != "" {
		t.Errorf("existing port: %+v", p)
	}
	if !slices.Equal(strs(res.JSON["released_ports"]), []string{"pt-free-1"}) || !slices.Equal(strs(res.JSON["released_volumes"]), []string{"vol-data"}) ||
		!slices.Equal(strs(res.JSON["deleted_volumes"]), []string{vol.ID}) || len(strs(res.JSON["deleted_ports"])) != 1 {
		t.Errorf("answer: %s", res.Text)
	}
	stop, detach := requestIndex(e, "POST", "/action"), requestIndex(e, "DELETE", "os-volume_attachments")
	if stop < 0 || detach < 0 || stop > detach {
		t.Errorf("the stop (%d) must precede the detach (%d)", stop, detach)
	}
}

func TestDeleteServerKeeps(t *testing.T) {
	e := provisioning(t)
	e.ok("create_server", fullServer())
	vol, _ := e.volume("mcp-web-vol0")
	res := e.ok("delete_server", map[string]any{"server": "web", "confirm_name": "mcp-web", "keep_ports": true, "keep_volumes": true})
	nic, found := e.port("mcp-web-nic0")
	if !found || nic.DeviceID != "" || ownerOf(nic) != "" {
		t.Errorf("kept port: %+v", nic)
	}
	kept, found := e.volume("mcp-web-vol0")
	if !found || kept.Status != "available" || kept.Metadata["mcp-owner"] != "" || kept.Metadata["managed-by"] == "" {
		t.Errorf("kept volume: %+v", kept)
	}
	if !slices.Equal(strs(res.JSON["kept_volumes"]), []string{vol.ID}) || !slices.Equal(strs(res.JSON["kept_ports"]), []string{nic.ID}) {
		t.Errorf("answer: %s", res.Text)
	}
}

// P-12: a failure at each step of create leaves nothing behind.
func TestCreateFailureLeavesNoPortOrVolume(t *testing.T) {
	for name, inject := range map[string][2]string{
		"port":        {"POST", "/network/v2.0/ports"},
		"volume":      {"POST", "/volume/v3/p-1/volumes"},
		"server":      {"POST", "/compute/v2.1/servers"},
		"floating IP": {"POST", "/network/v2.0/floatingips"},
	} {
		t.Run(name, func(t *testing.T) {
			e := provisioning(t)
			e.fake.FailRequest(inject[0], inject[1], 500)
			args := fullServer()
			args["floating_ip"], args["key"] = true, generateKey("web-key")
			if res := e.call("create_server", args); !res.IsError || strings.Contains(res.Text, "remove by hand") {
				t.Fatalf("got %s", res.Text)
			}
			if left := leaks(e); len(left) > 0 {
				t.Errorf("left behind: %v", left)
			}
		})
	}
}

// P-12: what a delete cannot remove is named, and the repeated call finishes.
func TestDeleteServerFinishesOnRepeat(t *testing.T) {
	e := provisioning(t)
	e.ok("create_server", fullServer())
	vol, _ := e.volume("mcp-web-vol0")
	e.fake.FailRequest("DELETE", "/volume/v3/p-1/volumes", 500)
	res := e.ok("delete_server", map[string]any{"server": "web", "confirm_name": "mcp-web"})
	if !strings.Contains(res.Text, vol.ID) || !slices.Equal(strs(res.JSON["not_removed"]), []string{"volume " + vol.ID}) {
		t.Errorf("not named: %s", res.Text)
	}
	e.fake.ClearFailures()
	if res := e.call("delete_server", map[string]any{"server": "web", "confirm_name": "wrong"}); res.errorCode() != "confirmation_mismatch" {
		t.Errorf("leftovers need the name: %s", res.Text)
	}
	again := e.ok("delete_server", map[string]any{"server": "web", "confirm_name": "mcp-web"})
	if again.JSON["already_absent"] != true || !slices.Equal(strs(again.JSON["deleted_volumes"]), []string{vol.ID}) {
		t.Errorf("repeat: %s", again.Text)
	}
	if left := leaks(e); !slices.Equal(left, []string{"security group mcp-ssh"}) { // shared, never deleted
		t.Errorf("left behind: %v", left)
	}
}

func TestDeleteServerDetachesNothingIfItCannotStop(t *testing.T) {
	e := provisioning(t)
	e.ok("create_server", fullServer())
	e.fake.FailRequest("POST", "/compute/v2.1/servers/", 500)
	if res := e.call("delete_server", map[string]any{"server": "web", "confirm_name": "mcp-web"}); !res.IsError {
		t.Fatalf("got %s", res.Text)
	}
	if requestIndex(e, "DELETE", "os-volume_attachments") >= 0 || requestIndex(e, "DELETE", "os-interface") >= 0 {
		t.Error("something was detached")
	}
}

// M-2: refused mounts and volume specifications change nothing.
func TestMountRefusals(t *testing.T) {
	one := func(v map[string]any) map[string]any { return map[string]any{"volumes": []any{v}} }
	size := func(mount string) map[string]any { return one(map[string]any{"size_gb": 1, "mount_point": mount}) }
	cases := []struct {
		name string
		off  string
		args map[string]any
		code string
	}{
		{"outside the prefixes", "", size("/etc"), "policy_denied"},
		{"a prefix that only looks alike", "", size("/database"), "policy_denied"},
		{"not clean", "", size("/data/../etc"), "invalid_argument"},
		{"shell characters", "", size("/data/$(id)"), "invalid_argument"},
		{"twice", "", map[string]any{"volumes": []any{map[string]any{"size_gb": 1, "mount_point": "/data"}, map[string]any{"size_gb": 1, "mount_point": "/data"}}}, "invalid_argument"},
		{"with user_data", "", map[string]any{"volumes": []any{map[string]any{"size_gb": 1, "mount_point": "/data"}}, "user_data": "#cloud-config\n"}, "invalid_argument"},
		{"unknown filesystem", "", one(map[string]any{"size_gb": 1, "mount_point": "/data", "filesystem": "ntfs"}), "invalid_argument"},
		{"filesystem without mount point", "", one(map[string]any{"size_gb": 1, "filesystem": "xfs"}), "invalid_argument"},
		{"both volume and size", "", one(map[string]any{"size_gb": 1, "volume": "vol-data"}), "invalid_argument"},
		{"neither", "", one(map[string]any{"mount_point": "/data"}), "invalid_argument"},
		{"unknown key", "", one(map[string]any{"size_gb": 1, "path": "/data"}), "invalid_argument"},
		{"type of an existing volume", "", one(map[string]any{"volume": "vol-data", "type": "fast"}), "invalid_argument"},
		{"type not allowed", "", one(map[string]any{"size_gb": 1, "type": "slow"}), "policy_denied"},
		{"mounts off", config.FeatureServerMounts, size("/data"), "policy_denied"},
		{"new volumes off", config.FeatureVolumeCreate, one(map[string]any{"size_gb": 1}), "policy_denied"},
		{"over max_volume_gb", "", one(map[string]any{"size_gb": 100000}), "quota_exceeded"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := provisioning(t, func(c *config.Config) {
				if tc.off != "" {
					c.Features[tc.off] = false
				}
			})
			args := map[string]any{"name": "web", "key": existingKey()}
			for k, v := range tc.args {
				args[k] = v
			}
			if res := e.call("create_server", args); res.errorCode() != tc.code {
				t.Errorf("want %s, got %s", tc.code, res.Text)
			}
			if e.fake.MutatingCalls() != 0 {
				t.Errorf("the cloud was changed: %v", e.fake.Requests())
			}
		})
	}
}

// AD-1: attach and detach on a running and on a stopped server.
func TestAttachAndDetach(t *testing.T) {
	for _, stopped := range []bool{false, true} {
		e := provisioning(t)
		e.ok("create_server", map[string]any{"name": "web", "key": existingKey()})
		if stopped {
			e.ok("stop_server", map[string]any{"server": "web"})
		}
		for _, c := range []struct{ tool, arg, ref string }{{"attach_volume", "volume", "vol-data"}, {"attach_port", "port", "pt-free-1"}} {
			args := map[string]any{"server": "web", c.arg: c.ref}
			if res := e.ok(c.tool, args); res.JSON["changed"] != true {
				t.Fatalf("%s: %s", c.tool, res.Text)
			}
			if res := e.ok(c.tool, args); res.JSON["changed"] != false {
				t.Errorf("%s again: %s", c.tool, res.Text)
			}
		}
		got := e.ok("get_server", map[string]any{"server": "web"})
		if v := entries(got, "volumes"); len(v) != 1 || v[0]["existing"] != true {
			t.Errorf("get_server: %s", got.Text)
		}
		for _, c := range []struct{ tool, arg, ref string }{{"detach_volume", "volume", "vol-data"}, {"detach_port", "port", "pt-free-1"}} {
			args := map[string]any{"server": "web", c.arg: c.ref, "confirm_name": "mcp-web"}
			res := e.ok(c.tool, args)
			if res.JSON["changed"] != true || !strings.Contains(res.Text, "warnings") {
				t.Errorf("%s: %s", c.tool, res.Text)
			}
			if res := e.ok(c.tool, args); res.JSON["changed"] != false {
				t.Errorf("%s again: %s", c.tool, res.Text)
			}
		}
		if v, _ := volumeState(e, "vol-data"); v.Status != "available" {
			t.Errorf("volume: %+v", v)
		}
		for _, s := range e.fake.Servers() {
			if s.Name == "mcp-web" && (s.Metadata["mcp-volumes"] != "" || s.Metadata["mcp-ports"] != "") {
				t.Errorf("the record was not updated: %v", s.Metadata)
			}
		}
	}
}

// AD-1: a detached resource made for the server is no longer deleted with it.
func TestDetachedOwnVolumeSurvives(t *testing.T) {
	e := provisioning(t)
	e.ok("create_server", fullServer())
	vol, _ := e.volume("mcp-web-vol0")
	e.ok("detach_volume", map[string]any{"server": "web", "volume": vol.ID, "confirm_name": "mcp-web"})
	got := e.ok("get_server", map[string]any{"server": "web"})
	if v := entries(got, "volumes"); len(v) != 1 || v[0]["id"] != "vol-data" {
		t.Errorf("get_server: %s", got.Text)
	}
	e.ok("delete_server", map[string]any{"server": "web", "confirm_name": "mcp-web"})
	if _, found := e.volume("mcp-web-vol0"); !found {
		t.Error("the detached volume was deleted")
	}
}

// AD-1: the refusals.
func TestAttachAndDetachRefusals(t *testing.T) {
	e := provisioning(t, func(c *config.Config) { c.Features[config.FeatureManageUnmanaged] = false })
	e.ok("create_server", map[string]any{"name": "web", "key": existingKey()})
	nic, _ := e.port("mcp-web-nic0")
	id := ""
	for _, s := range e.fake.Servers() {
		if s.Name == "mcp-web" {
			id = s.ID
		}
	}
	e.fake.AddVolume(fakecloud.Volume{ID: "vol-root", Name: "root", SizeGB: 5, Bootable: true, Status: "in-use", AttachedTo: id})
	before := e.fake.MutatingCalls()
	for name, c := range map[string]struct {
		tool string
		args map[string]any
		code string
	}{
		"boot volume":      {"detach_volume", map[string]any{"server": "web", "volume": "vol-root", "confirm_name": "mcp-web"}, "conflict"},
		"last port":        {"detach_port", map[string]any{"server": "web", "port": nic.ID, "confirm_name": "mcp-web"}, "conflict"},
		"wrong name":       {"detach_port", map[string]any{"server": "web", "port": nic.ID, "confirm_name": "web2"}, "confirmation_mismatch"},
		"busy volume":      {"attach_volume", map[string]any{"server": "web", "volume": "vol-inuse"}, "conflict"},
		"busy port":        {"attach_port", map[string]any{"server": "web", "port": "pt-bound"}, "conflict"},
		"unmanaged server": {"attach_volume", map[string]any{"server": "legacy-db", "volume": "vol-data"}, "not_managed"},
		"unknown volume":   {"attach_volume", map[string]any{"server": "web", "volume": "nope"}, "not_found"},
	} {
		if res := e.call(c.tool, c.args); res.errorCode() != c.code {
			t.Errorf("%s: want %s, got %s", name, c.code, res.Text)
		}
	}
	if e.fake.MutatingCalls() != before {
		t.Errorf("a refusal changed the cloud: %v", e.fake.Requests())
	}
	for _, state := range []string{"pause_server", "unpause_server", "shelve_server"} {
		e.ok(state, map[string]any{"server": "web"})
		if state == "unpause_server" {
			continue
		}
		if res := e.call("attach_volume", map[string]any{"server": "web", "volume": "vol-data"}); res.errorCode() != "conflict" {
			t.Errorf("after %s: %s", state, res.Text)
		}
	}
}

// AD-2: a guest that does not release the device ends in timeout, truthfully.
func TestStuckDetachTimesOut(t *testing.T) {
	e := provisioning(t, func(c *config.Config) { c.Policy.MaxWaitSeconds = 1 })
	e.ok("create_server", map[string]any{"name": "web", "key": existingKey(), "volumes": vols("vol-data")})
	e.fake.StickDetaches()
	res := e.call("detach_volume", map[string]any{"server": "web", "volume": "vol-data", "confirm_name": "mcp-web"})
	if res.errorCode() != "timeout" || !strings.Contains(res.Text, "still attached") {
		t.Errorf("got %s", res.Text)
	}
	for _, s := range e.fake.Servers() {
		if s.Name == "mcp-web" && s.Metadata["mcp-volumes"] != "vol-data" {
			t.Errorf("the record must stay: %v", s.Metadata)
		}
	}
}

// P-12: a failure at each step of a delete loses nothing, and the repeated call
// finishes.
func TestDeleteFailureAtEachStep(t *testing.T) {
	for name, inject := range map[string][2]string{
		"volume detach": {"DELETE", "/compute/v2.1/servers/"}, // also the server delete
		"floating IP":   {"DELETE", "/network/v2.0/floatingips/"},
		"port delete":   {"DELETE", "/network/v2.0/ports/"},
		"unmark":        {"PUT", "/volume/v3/p-1/volumes/"},
	} {
		t.Run(name, func(t *testing.T) {
			e := provisioning(t)
			args := fullServer()
			args["floating_ip"] = true
			e.ok("create_server", args)
			e.fake.FailRequest(inject[0], inject[1], 500)
			del := map[string]any{"server": "web", "confirm_name": "mcp-web", "keep_volumes": name == "unmark"}
			e.call("delete_server", del)
			if v, found := volumeState(e, "vol-data"); !found || v.SizeGB != 10 {
				t.Fatalf("the existing volume: %+v", v)
			}
			if _, found := e.volume("mcp-web-vol0"); name != "port delete" && !found {
				t.Fatal("the own volume went although the delete failed")
			}
			e.fake.ClearFailures()
			e.ok("delete_server", del)
			_, nic := e.port("mcp-web-nic0")
			vol, found := e.volume("mcp-web-vol0")
			if nic || found != (name == "unmark") || (found && vol.Metadata["mcp-owner"] != "") {
				t.Errorf("after the repeat: port %t, volume %t %v", nic, found, vol.Metadata)
			}
		})
	}
}
