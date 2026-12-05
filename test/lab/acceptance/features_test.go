//go:build lab

package acceptance

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// guest runs a shell command on a server over the floating network.
func guest(created map[string]any, command string) (string, error) {
	fields := strings.Fields(fmt.Sprint(created["ssh_command"]))
	if len(fields) < 2 {
		return "", fmt.Errorf("no ssh_command: %v", created)
	}
	return run("ssh", slices.Concat(guestSSHOptions(), fields[1:], []string{command})...)
}

func inGuest(t *testing.T, created map[string]any, limit time.Duration, command string) (out string) {
	t.Helper()
	eventually(t, limit, command, func() (err error) {
		out, err = guest(created, command)
		return err
	})
	return out
}

func items(v any) []map[string]any {
	list, _ := v.([]any)
	var out []map[string]any
	for _, item := range list {
		m, _ := item.(map[string]any)
		out = append(out, m)
	}
	return out
}

// LC-1 on a real cloud.
func TestPauseAndShelve(t *testing.T) {
	unchanged(t)
	s := start(t)
	s.create(map[string]any{"name": "lc", "key": generate("lc")})
	server := map[string]any{"server": "mcp-lc"}
	for _, step := range []struct{ tool, want string }{
		{"pause_server", "PAUSED"}, {"unpause_server", "ACTIVE"}, {"shelve_server", "SHELVED"}, {"unshelve_server", "ACTIVE"},
	} {
		if answer := s.ok(step.tool, server); answer["changed"] != true {
			t.Errorf("%s: %v", step.tool, answer)
		}
		if got := fmt.Sprint(s.ok("get_server", server)["server"].(map[string]any)["status"]); !strings.HasPrefix(got, step.want) {
			t.Errorf("after %s: %s, want %s", step.tool, got, step.want)
		}
		if answer := s.ok(step.tool, server); answer["changed"] != false {
			t.Errorf("%s again: %v", step.tool, answer)
		}
	}
}

// M-3, P-11: blank volumes are formatted and mounted, survive a reboot and,
// kept, are mounted again by another server with their data.
func TestMountsKeepAndReuse(t *testing.T) {
	unchanged(t)
	s := start(t)
	created := s.create(map[string]any{"name": "mnt", "image": lab.env.Openstack.Ubuntu, "key": generate("mnt"), "floating_ip": true,
		"volumes": []any{map[string]any{"size_gb": 1, "mount_point": "/data"}, map[string]any{"size_gb": 1, "mount_point": "/srv/x", "filesystem": "xfs"}}})
	volumes := items(created["volumes"])
	if len(volumes) != 2 {
		t.Fatalf("volumes: %v", created["volumes"])
	}
	ids := []string{fmt.Sprint(volumes[0]["id"]), fmt.Sprint(volumes[1]["id"])}
	t.Cleanup(func() {
		for _, name := range []string{"mcp-mnt-vol0", "mcp-mnt-vol1"} {
			s.call("delete_volume", map[string]any{"volume": name, "confirm_name": name})
		}
	})
	const check = "cloud-init status --wait >/dev/null; mountpoint -q /data && mountpoint -q /srv/x && echo $(findmnt -no FSTYPE /data) $(findmnt -no FSTYPE /srv/x)"
	if got := inGuest(t, created, 5*time.Minute, check); got != "ext4 xfs" {
		t.Errorf("filesystems: %q", got)
	}
	inGuest(t, created, time.Minute, "echo canary | sudo tee /data/f >/dev/null && sync")
	s.ok("reboot_server", map[string]any{"server": "mcp-mnt"})
	if got := inGuest(t, created, 5*time.Minute, "mountpoint -q /data && mountpoint -q /srv/x && cat /data/f"); got != "canary" {
		t.Errorf("after a reboot: %q", got)
	}

	deleted := s.ok("delete_server", map[string]any{"server": "mcp-mnt", "confirm_name": "mcp-mnt", "keep_volumes": true, "delete_keypair": true})
	if got := fmt.Sprint(deleted["kept_volumes"]); !strings.Contains(got, ids[0]) || !strings.Contains(got, ids[1]) || deleted["not_removed"] != nil {
		t.Fatalf("delete: %v", deleted)
	}
	again := s.create(map[string]any{"name": "mnt2", "image": lab.env.Openstack.Ubuntu, "key": generate("mnt2"), "floating_ip": true,
		"volumes": []any{map[string]any{"volume": ids[0], "mount_point": "/data"}}})
	if got := inGuest(t, again, 5*time.Minute, "cloud-init status --wait >/dev/null; cat /data/f"); got != "canary" {
		t.Errorf("the data of the reused volume: %q", got)
	}
}

// AD-3, P-10, G-1: ports and volumes created, tagged, hot attached and
// detached; what a detach does to a mounted volume is logged for the Manual.
func TestHotAttachAndDetach(t *testing.T) {
	unchanged(t)
	s := start(t)
	port := fmt.Sprint(s.ok("create_port", map[string]any{"name": "hot-nic", "network": "mcp-net2", "tags": map[string]any{"role": "extra"}})["id"])
	t.Cleanup(func() { s.call("delete_port", map[string]any{"port": port, "confirm_name": "mcp-hot-nic"}) })
	volume := fmt.Sprint(s.ok("create_volume", map[string]any{"name": "hot-disk", "size_gb": 1})["id"])
	t.Cleanup(func() { s.call("delete_volume", map[string]any{"volume": volume, "confirm_name": "mcp-hot-disk"}) })
	created := s.create(map[string]any{"name": "hot", "image": lab.env.Openstack.Ubuntu, "key": generate("hot"), "floating_ip": true})
	inGuest(t, created, 5*time.Minute, "cloud-init status --wait >/dev/null; true")

	for kind, ref := range map[string]string{"volume": volume, "port": port, "server": "mcp-hot"} {
		s.ok("tag_resource", map[string]any{"kind": kind, "resource": ref, "set": map[string]any{"stage": "lab"}})
	}
	if got := cloud(t, "port", "show", port, "-f", "value", "-c", "tags"); !strings.Contains(got, "stage=lab") || !strings.Contains(got, "role=extra") {
		t.Errorf("port tags: %s", got)
	}
	if got := cloud(t, "volume", "show", volume, "-f", "value", "-c", "properties"); !strings.Contains(got, "stage") {
		t.Errorf("volume tags: %s", got)
	}

	server := "mcp-hot"
	s.ok("attach_volume", map[string]any{"server": server, "volume": volume})
	disk := "/dev/disk/by-id/virtio-" + volume[:20]
	inGuest(t, created, time.Minute, "test -b "+disk)
	inGuest(t, created, time.Minute, "sudo mkfs -q -t ext4 "+disk+" && sudo mount "+disk+" /mnt && echo x | sudo tee /mnt/f >/dev/null")
	s.ok("detach_volume", map[string]any{"server": server, "volume": volume, "confirm_name": server})
	t.Logf("after detaching a mounted volume:\n%s", inGuest(t, created, time.Minute,
		"echo mounts: $(grep -c ' /mnt ' /proc/mounts); echo device: $(test -b "+disk+" && echo present || echo gone); echo write: $(sudo sh -c 'echo y >/mnt/g && sync /mnt/g' 2>&1 || true); sudo dmesg | grep -iE 'ext4|i/o error|vd[b-z]' | tail -n 6"))

	links := func() int { return len(strings.Fields(inGuest(t, created, time.Minute, "ls /sys/class/net"))) }
	before := links()
	s.ok("attach_port", map[string]any{"server": server, "port": port})
	eventually(t, time.Minute, "the new interface", func() error {
		if got := links(); got != before+1 {
			return fmt.Errorf("%d interfaces", got)
		}
		return nil
	})
	time.Sleep(20 * time.Second)
	t.Logf("the interfaces after attach_port:\n%s", inGuest(t, created, time.Minute, "ip -br addr"))
	s.ok("detach_port", map[string]any{"server": server, "port": port, "confirm_name": server})
	eventually(t, time.Minute, "the interface to go", func() error {
		if got := links(); got != before {
			return fmt.Errorf("%d interfaces", got)
		}
		return nil
	})
}
