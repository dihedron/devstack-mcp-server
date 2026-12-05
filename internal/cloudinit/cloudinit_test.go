package cloudinit

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// M-1: the script for two volumes.
func TestUserData(t *testing.T) {
	data, err := UserData([]Mount{
		{VolumeID: "323637cd-6bd1-4963-a4a5-c5891dbec16b", Path: "/data", Filesystem: "ext4"},
		{VolumeID: "vol-2", Path: "/srv/logs", Filesystem: "xfs"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"#cloud-config\n", "mount_volume 323637cd-6bd1-4963-a4a5-c5891dbec16b /data ext4\n", "mount_volume vol-2 /srv/logs xfs\n", "blkid -p", "nofail"} {
		if !strings.Contains(data, want) {
			t.Errorf("missing %q in:\n%s", want, data)
		}
	}
	for _, forbidden := range []string{"mkfs -f", "wipefs", "overwrite"} {
		if strings.Contains(data, forbidden) {
			t.Errorf("%q must never appear", forbidden)
		}
	}
	script, _, found := strings.Cut(data[strings.Index(data, "    #!/bin/sh"):], "\nruncmd:")
	if !found {
		t.Fatal("no script")
	}
	cmd := exec.Command("sh", "-n")
	cmd.Stdin = strings.NewReader(strings.ReplaceAll(script, "\n    ", "\n"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("the script does not parse: %v: %s", err, out)
	}
}

func FuzzMountPoint(f *testing.F) {
	f.Add("vol-1", "/data", "ext4")
	f.Add("a;rm -rf /", "/data", "ext4")
	f.Add("vol-1", "/data$(id)", "ext4")
	f.Add("vol-1", "/data", "ext4 /etc")
	f.Fuzz(func(t *testing.T, id, path, fs string) {
		data, err := UserData([]Mount{{id, path, fs}})
		if err != nil {
			return
		}
		line := "    mount_volume " + id + " " + path + " " + fs + "\n"
		if !strings.Contains(data, line) || strings.ContainsAny(id+path+fs, " \t\n\r;&|$`'\"\\()<>*?[]{}#~!") {
			t.Errorf("accepted %q %q %q", id, path, fs)
		}
	})
}

// M-1: the whole document, as a golden file: a change to the script that runs
// as root must show in a diff.
func TestUserDataGolden(t *testing.T) {
	data, err := UserData([]Mount{{"vol-new", "/data", "ext4"}, {"vol-old", "/srv/old", "xfs"}})
	if err != nil {
		t.Fatal(err)
	}
	const golden = "testdata/two-volumes.yaml"
	if os.Getenv("UPDATE_GOLDEN") != "" {
		if err := os.WriteFile(golden, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil || string(want) != data {
		t.Errorf("not the golden file (UPDATE_GOLDEN=1 rewrites it): %v", err)
	}
	var parsed map[string]any
	if err := yaml.Unmarshal(want, &parsed); err != nil || parsed["write_files"] == nil || parsed["runcmd"] == nil {
		t.Errorf("not a cloud-config: %v", err)
	}
}
