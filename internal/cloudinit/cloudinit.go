// Package cloudinit writes the user data that mounts the data volumes of a new
// server. The agent gives only validated fields: it never writes code.
package cloudinit

import (
	"fmt"
	"regexp"
	"strings"
)

// Mount is one data volume and where it goes.
type Mount struct {
	VolumeID, Path, Filesystem string
}

var (
	volumeID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,63}$`)
	// PathPattern is what a mount point may look like: a clean absolute
	// directory that needs no quoting in a shell or in fstab.
	PathPattern = regexp.MustCompile(`^(/[A-Za-z0-9_-]+)+$`)
)

// Filesystems are those a blank volume may get.
var Filesystems = []string{"ext4", "xfs"}

// the script finds each disk by its volume id, makes a filesystem only on a
// device that carries no signature at all (blkid exits with 2), and never
// forces anything
const head = `#cloud-config
write_files:
- path: /usr/local/sbin/mcp-mount
  permissions: "0700"
  content: |
    #!/bin/sh
    set -u
    mount_volume() { # volume-id directory filesystem
      short=$(printf %s "$1" | cut -c1-20)
      dev=
      for i in $(seq 60); do
        for candidate in "/dev/disk/by-id/virtio-$short" "/dev/disk/by-id/scsi-0QEMU_QEMU_HARDDISK_$1" "/dev/disk/by-id/scsi-SQEMU_QEMU_HARDDISK_$1"; do
          if [ -b "$candidate" ]; then dev=$candidate; fi
        done
        [ -n "$dev" ] && break
        sleep 2
      done
      [ -n "$dev" ] || { echo "mcp-mount: volume $1 did not appear"; return 1; }
      rc=0
      blkid -p "$dev" >/dev/null 2>&1 || rc=$?
      if [ "$rc" -eq 2 ]; then
        mkfs -t "$3" "$dev" || { echo "mcp-mount: volume $1 could not be formatted"; return 1; }
      elif [ "$rc" -ne 0 ]; then
        echo "mcp-mount: volume $1 cannot be probed, left alone"
        return 1
      fi
      uuid=$(blkid -s UUID -o value "$dev")
      fs=$(blkid -s TYPE -o value "$dev")
      [ -n "$uuid" ] && [ -n "$fs" ] || { echo "mcp-mount: volume $1 holds data but no filesystem, left alone"; return 1; }
      mkdir -p "$2"
      grep -q "^UUID=$uuid " /etc/fstab || printf 'UUID=%s %s %s defaults,nofail 0 2\n' "$uuid" "$2" "$fs" >>/etc/fstab
      mountpoint -q "$2" || mount "$2" || { echo "mcp-mount: volume $1 could not be mounted"; return 1; }
      echo "mcp-mount: volume $1 is on $2"
    }
`

const tail = `runcmd:
- [/usr/local/sbin/mcp-mount]
`

// UserData is the cloud-config that mounts the volumes. Every field is checked
// here too, whatever the caller checked: it ends up in a script run as root.
func UserData(mounts []Mount) (string, error) {
	var b strings.Builder
	b.WriteString(head)
	for _, m := range mounts {
		if !volumeID.MatchString(m.VolumeID) || !PathPattern.MatchString(m.Path) || (m.Filesystem != "ext4" && m.Filesystem != "xfs") {
			return "", fmt.Errorf("the mount of volume %q cannot be written", m.VolumeID)
		}
		fmt.Fprintf(&b, "    mount_volume %s %s %s\n", m.VolumeID, m.Path, m.Filesystem)
	}
	b.WriteString(tail)
	return b.String(), nil
}
