package tools

// What a server is made with and what is attached to it: its own ports and
// volumes, the mount points, and the record of both.

import (
	"context"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/dihedron/devstack-mcp-server/internal/cloudinit"
	"github.com/dihedron/devstack-mcp-server/internal/config"
	"github.com/dihedron/devstack-mcp-server/internal/devstack"
	"github.com/dihedron/devstack-mcp-server/internal/policy"
)

const (
	// ownerKey marks a port or a volume made for one server, which goes with
	// it. It is on the resource, not on the server, so that it is still there
	// when a delete was interrupted after the server had gone.
	ownerKey = policy.ReservedMetadataPrefix + "owner"
	// mountMetadata, followed by a number, records "<volume id>:<directory>".
	mountMetadata = policy.ReservedMetadataPrefix + "mount-"
)

func portOwner(p devstack.Port) string { return portMetadata(p.Tags)[ownerKey] }

// ownPort and ownVolume report whether a resource was made for the server of
// this name; only what this server manages can be.
func (d Deps) ownPort(p devstack.Port, server string) bool {
	return d.managedPort(p) && portOwner(p) == server && d.mayChange(tagMark(p.Tags)) == nil
}

func (d Deps) ownVolume(v devstack.Volume, server string) bool {
	return d.managedVolume(v) && v.Metadata[ownerKey] == server && d.mayChange(v.Metadata[policy.UserKey]) == nil
}

// disownPort and disownVolume take the mark off: the resource now stays when
// the server goes.
func (d Deps) disownPort(ctx context.Context, p devstack.Port) error {
	if owner := portOwner(p); owner != "" {
		return d.Client.ChangePortTags(ctx, p.ID, nil, []string{ownerKey + "=" + owner})
	}
	return nil
}

func (d Deps) disownVolume(ctx context.Context, v devstack.Volume) error {
	if _, marked := v.Metadata[ownerKey]; !marked {
		return nil
	}
	rest := map[string]string{}
	for k, value := range v.Metadata {
		if k != ownerKey {
			rest[k] = value
		}
	}
	return d.Client.SetVolumeMetadata(ctx, v.ID, rest)
}

// mountsOf reads the mount points a server records, by volume id. Others can
// write metadata, so what is not a clean directory is ignored.
func mountsOf(s devstack.Server) map[string]string {
	out := map[string]string{}
	for k, v := range s.Metadata {
		if id, dir, found := strings.Cut(v, ":"); found && strings.HasPrefix(k, mountMetadata) && cloudinit.PathPattern.MatchString(dir) {
			out[id] = dir
		}
	}
	return out
}

func mountPaths(s devstack.Server) []string {
	var out []string
	for _, dir := range mountsOf(s) {
		out = append(out, dir)
	}
	sort.Strings(out)
	return out
}

// volumeSpec is one entry of the volumes argument of create_server.
type volumeSpec struct {
	ref               string // an existing volume
	sizeGB            int    // else a new one
	volumeType        string
	mount, filesystem string
}

// parseVolumes reads and checks the volumes argument against the policy.
func (d Deps) parseVolumes(args arguments) ([]volumeSpec, error) {
	value, present := args["volumes"]
	if !present || value == nil {
		return nil, nil
	}
	list, isList := value.([]any)
	if !isList || len(list) > 16 {
		return nil, invalidArgf(`the argument "volumes" must be a list of at most 16 objects`)
	}
	var out []volumeSpec
	refs, mounts := map[string]bool{}, map[string]bool{}
	for _, item := range list {
		v, err := readVolume(item)
		if err != nil {
			return nil, err
		}
		if err := d.checkVolumeSource(&v, refs); err != nil {
			return nil, err
		}
		if err := d.checkVolumeMount(&v, mounts); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

// readVolume reads the fields of one entry of the volumes argument.
func readVolume(item any) (v volumeSpec, err error) {
	object, isObject := item.(map[string]any)
	if !isObject {
		return v, invalidArgf(`each volume is an object: {"volume": "<id or name>"} or {"size_gb": 10}`)
	}
	fields := sub(object)
	if err = fields.only("volume", "size_gb", "type", "mount_point", "filesystem"); err != nil {
		return v, err
	}
	if v.ref, err = fields.text("volume", false); err != nil {
		return v, err
	}
	if v.sizeGB, err = fields.integer("size_gb", 0); err != nil {
		return v, err
	}
	if v.volumeType, err = fields.text("type", false); err != nil {
		return v, err
	}
	if v.mount, err = fields.text("mount_point", false); err != nil {
		return v, err
	}
	v.filesystem, err = fields.text("filesystem", false)
	return v, err
}

// checkVolumeSource checks the existing volume, or the new one to be made; refs
// are the existing volumes named so far.
func (d Deps) checkVolumeSource(v *volumeSpec, refs map[string]bool) (err error) {
	if (v.ref == "") == (v.sizeGB == 0) || v.sizeGB < 0 {
		return invalidArgf(`each volume has either "volume" (an existing one) or a positive "size_gb" (a new one)`)
	}
	if v.ref == "" {
		if err := d.Policy.Require(config.FeatureVolumeCreate); err != nil {
			return err
		}
		return d.Policy.VolumeType(v.volumeType)
	}
	if v.volumeType != "" {
		return invalidArgf("the type of an existing volume cannot be chosen")
	}
	if err := d.Policy.Require(d.eitherFeature(config.FeatureServerExistingVolumes, config.FeatureVolumeCreate)); err != nil {
		return err
	}
	if v.ref, err = d.Policy.ResourceRef("volume", v.ref); err != nil {
		return err
	}
	if refs[v.ref] {
		return invalidArgf("the volume %q is named twice", sanitizeLine(v.ref, 60))
	}
	refs[v.ref] = true
	return nil
}

// checkVolumeMount checks where a volume is to be mounted, if anywhere; mounts
// are the mount points taken so far.
func (d Deps) checkVolumeMount(v *volumeSpec, mounts map[string]bool) error {
	if v.mount == "" {
		if v.filesystem != "" {
			return invalidArgf("filesystem needs a mount_point")
		}
		return nil
	}
	if err := d.Policy.Require(config.FeatureServerMounts); err != nil {
		return err
	}
	if err := d.Policy.MountPoint(v.mount); err != nil {
		return err
	}
	if mounts[v.mount] {
		return invalidArgf("two volumes cannot be mounted on %s", v.mount)
	}
	mounts[v.mount] = true
	if v.filesystem == "" {
		v.filesystem = cloudinit.Filesystems[0]
	}
	if !slices.Contains(cloudinit.Filesystems, v.filesystem) {
		return invalidArgf("the filesystem must be one of %s", strings.Join(cloudinit.Filesystems, ", "))
	}
	return nil
}

// waitPort polls a port until done says so, within the policy's limit.
func (d Deps) waitPort(ctx context.Context, id string, done func(devstack.Port) bool) error {
	ctx, cancel := context.WithTimeout(ctx, d.Policy.Wait(0))
	defer cancel()
	for {
		list, err := d.Client.Ports(ctx)
		if err != nil && ctx.Err() == nil {
			return err
		}
		if i := slices.IndexFunc(list, func(p devstack.Port) bool { return p.ID == id }); i >= 0 && done(list[i]) {
			return nil
		}
		select {
		case <-ctx.Done():
			return &devstack.Error{Code: devstack.CodeTimeout, Message: "the port " + id + " did not reach its state"}
		case <-time.After(d.PollInterval):
		}
	}
}

// waitGone polls until a deleted server is no longer there.
func (d Deps) waitGone(ctx context.Context, id string) error {
	ctx, cancel := context.WithTimeout(ctx, d.Policy.Wait(0))
	defer cancel()
	for {
		_, err := d.Client.FindServer(ctx, id)
		if isNotFound(err) {
			return nil
		}
		if err != nil && ctx.Err() == nil {
			return err
		}
		select {
		case <-ctx.Done():
			return &devstack.Error{Code: devstack.CodeTimeout, Message: "the server " + id + " is still being deleted"}
		case <-time.After(d.PollInterval):
		}
	}
}

// removeVolume deletes a volume once whatever held it has let it go.
func (d Deps) removeVolume(ctx context.Context, id string) error {
	if _, err := d.waitVolume(ctx, id, func(v devstack.Volume) bool { return v.Status == "available" || v.Status == "error" }); err != nil {
		if isNotFound(err) {
			return nil
		}
		return err
	}
	return d.Client.DeleteVolume(ctx, id)
}

// attachmentsAnswer describes the ports and volumes of a server: which were
// there before it, which were made for it, and where the volumes are mounted.
func (d Deps) attachmentsAnswer(ctx context.Context, s devstack.Server, networks []devstack.Network) (ports, volumes []map[string]any, warnings []string) {
	existingPorts, existingVolumes, mounts := metadataIDs(s, portsMetadata), metadataIDs(s, volumesMetadata), mountsOf(s)
	if list, err := d.Client.ServerPorts(ctx, s.ID); err != nil {
		warnings = append(warnings, "the ports of the server could not be listed")
	} else {
		for _, p := range list {
			network := p.NetworkID
			if n, found := byName(networks, p.NetworkID, func(n devstack.Network) string { return n.ID }); found {
				network = n.Name
			}
			ports = append(ports, map[string]any{"id": p.ID, "network": sanitizeLine(network, maxName), "fixed_ips": p.FixedIPs,
				"existing": slices.Contains(existingPorts, p.ID), "created_for_server": d.ownPort(p, s.Name)})
		}
	}
	attached, err := d.Client.ServerVolumes(ctx, s.ID)
	if err != nil {
		return ports, nil, append(warnings, "the volumes of the server could not be listed")
	}
	if len(attached) == 0 {
		return ports, nil, warnings
	}
	all, err := d.Client.Volumes(ctx)
	if err != nil {
		warnings = append(warnings, "the sizes of the volumes could not be read")
	}
	sort.Slice(attached, func(i, j int) bool { return attached[i].Device < attached[j].Device })
	for _, a := range attached {
		entry := map[string]any{"id": a.VolumeID, "device": sanitizeLine(a.Device, 32), "existing": slices.Contains(existingVolumes, a.VolumeID)}
		if i := slices.IndexFunc(all, func(v devstack.Volume) bool { return v.ID == a.VolumeID }); i >= 0 {
			entry["size_gb"], entry["created_for_server"] = all[i].SizeGB, d.ownVolume(all[i], s.Name)
		}
		if dir := mounts[a.VolumeID]; dir != "" {
			entry["mount_point"] = dir
		}
		volumes = append(volumes, entry)
	}
	return ports, volumes, warnings
}
