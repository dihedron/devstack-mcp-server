package tools

// attach_volume, detach_volume, attach_port, detach_port.

import (
	"context"
	"slices"
	"strings"

	"github.com/dihedron/devstack-mcp-server/internal/config"
	"github.com/dihedron/devstack-mcp-server/internal/devstack"
	"github.com/mark3labs/mcp-go/mcp"
)

// maxRecord is the longest value Nova keeps in a metadata entry.
const maxRecord = 255

const (
	volumeDetachWarning = "the cloud does not ask the guest: unflushed writes can be lost and a mounted filesystem or a database on it damaged; the mount and its /etc/fstab entry remain"
	portDetachWarning   = "connections on the port drop at once; its addresses, security groups and floating IP stay with the port, so the server loses them"
)

func (d Deps) attachTools() []entry {
	server := mcp.WithString("server", mcp.Required(), mcp.Description("The name or id of a server this server created, ACTIVE or SHUTOFF."))
	confirm := mcp.WithString("confirm_name", mcp.Required(), mcp.Description("The exact name of the server, to confirm."))
	var tools []entry
	offer := func(feature, name, description string, destructive bool, handler func(context.Context, mcp.CallToolRequest, *mutation) (*mcp.CallToolResult, error), options ...mcp.ToolOption) {
		if d.Policy.Enabled(feature) {
			tools = append(tools, entry{tool: mutatingTool(name, description, destructive, true, options...), handler: d.mutate(name, handler), timeout: d.waitTimeout()})
		}
	}
	volume := mcp.WithString("volume", mcp.Required(), mcp.Description("The name or id of the volume."))
	port := mcp.WithString("port", mcp.Required(), mcp.Description("The name or id of the port."))
	offer(config.FeatureVolumeAttach, "attach_volume", "Attaches a free data volume to a server. It is not formatted or mounted, and it stays when the server is deleted.", false, d.attachVolume, server, volume)
	offer(config.FeatureVolumeDetach, "detach_volume", "Detaches a data volume from a server; the volume is not deleted. WARNING: on a running server "+volumeDetachWarning+". Unmount it in the guest first, or stop the server.", true, d.detachVolume, server, volume, confirm)
	offer(config.FeaturePortAttach, "attach_port", "Attaches a free network port to a server. The guest may need to configure the new interface, or a reboot. The port stays when the server is deleted.", false, d.attachPort, server, port)
	offer(config.FeaturePortDetach, "detach_port", "Detaches a network port from a server, never its last one; the port is not deleted. WARNING: "+portDetachWarning+"; over SSH the server may become unreachable.", true, d.detachPort, server, port, confirm)
	return tools
}

// attachCall is what the four tools have in common.
type attachCall struct {
	server *devstack.Server
	ref    string
	dry    bool
	unlock func()
}

// prepareAttach reads the arguments and finds the server, which must be
// managed and in a state whose guest can take or give up a device.
func (d Deps) prepareAttach(ctx context.Context, req mcp.CallToolRequest, kind string, detach bool) (*attachCall, error) {
	args := argsOf(req)
	allowed := []string{"server", kind, "dry_run"}
	if detach {
		allowed = append(allowed, "confirm_name")
	}
	if err := args.only(allowed...); err != nil {
		return nil, err
	}
	var call attachCall
	var err error
	if call.ref, err = d.reference(args, kind, kind); err != nil {
		return nil, err
	}
	if call.dry, err = args.flag("dry_run", false); err != nil {
		return nil, err
	}
	confirm, err := args.text("confirm_name", detach)
	if err != nil {
		return nil, err
	}
	if call.server, err = d.managedServer(ctx, args); err != nil {
		return nil, err
	}
	if detach {
		if err := d.Policy.Confirm(confirm, call.server.Name); err != nil {
			return nil, err
		}
	}
	call.unlock = d.locks.lock(serverLock + call.server.Name)
	// read again: another call may have changed it while this one waited
	if call.server, err = d.Client.FindServer(ctx, call.server.ID); err == nil && call.server.Status != "ACTIVE" && call.server.Status != "SHUTOFF" {
		err = conflictf("the server is %s: attach and detach need it ACTIVE or SHUTOFF", sanitizeLine(call.server.Status, 20))
	}
	if err != nil {
		call.unlock()
		return nil, err
	}
	return &call, nil
}

func (c *attachCall) answer(kind, id string, changed bool, warnings ...string) map[string]any {
	out := map[string]any{"server": c.server.Name, kind: id, "changed": changed}
	if len(warnings) > 0 {
		out["warnings"] = warnings
	}
	return out
}

// record writes the ids of what is attached into the server's metadata.
func (d Deps) record(ctx context.Context, s *devstack.Server, key string, ids []string) error {
	if len(ids) == 0 {
		if s.Metadata[key] == "" {
			return nil
		}
		return d.Client.ChangeServerMetadata(ctx, s.ID, nil, []string{key})
	}
	return d.Client.ChangeServerMetadata(ctx, s.ID, map[string]string{key: idList(ids)}, nil)
}

// roomInRecord returns the record with id added, if it fits.
func roomInRecord(s devstack.Server, key, id string) ([]string, error) {
	ids := append(slices.DeleteFunc(metadataIDs(s, key), func(have string) bool { return have == id }), id)
	if len(idList(ids)) > maxRecord {
		return nil, conflictf("the server cannot record more attachments")
	}
	return ids, nil
}

func (d Deps) findVolume(ctx context.Context, ref string) (devstack.Volume, error) {
	all, err := d.Client.Volumes(ctx)
	if err != nil {
		return devstack.Volume{}, err
	}
	return findResource(d, "volume", ref, all, volumeID, volName)
}

func (d Deps) findPort(ctx context.Context, ref string) (devstack.Port, error) {
	all, err := d.Client.Ports(ctx)
	if err != nil {
		return devstack.Port{}, err
	}
	return findResource(d, "port", ref, all, portID, portName)
}

// dataVolumes are the ids of the volumes of a server that are not its system disk.
func (d Deps) dataVolumes(ctx context.Context, serverID string) (ids []string, err error) {
	attached, err := d.Client.ServerVolumes(ctx, serverID)
	if err != nil {
		return nil, err
	}
	all, err := d.Client.Volumes(ctx)
	if err != nil {
		return nil, err
	}
	for _, a := range attached {
		if !slices.ContainsFunc(all, func(v devstack.Volume) bool { return v.ID == a.VolumeID && v.Bootable }) {
			ids = append(ids, a.VolumeID)
		}
	}
	return ids, nil
}

func (d Deps) attachVolume(ctx context.Context, req mcp.CallToolRequest, m *mutation) (*mcp.CallToolResult, error) {
	call, err := d.prepareAttach(ctx, req, "volume", false)
	if err != nil {
		return fail(ctx, err), nil
	}
	defer call.unlock()
	s := call.server
	found, err := d.findVolume(ctx, call.ref)
	if err != nil {
		return fail(ctx, err), nil
	}
	defer d.locks.lock("volume:" + found.ID)()
	resolved, err := d.resolveVolumes(ctx, []string{found.ID}) // read under the lock, checked against the policy
	if err != nil {
		return fail(ctx, err), nil
	}
	v := resolved[0]
	data, err := d.dataVolumes(ctx, s.ID)
	if err != nil {
		return fail(ctx, err), nil
	}
	if slices.Contains(data, v.ID) {
		return ok(ctx, call.answer("volume", v.ID, false))
	}
	if err := freeVolumes(resolved); err != nil {
		return fail(ctx, err), nil
	}
	if err := d.Policy.Attachments(0, len(data)+1); err != nil {
		return fail(ctx, err), nil
	}
	ids, err := roomInRecord(*s, volumesMetadata, v.ID)
	if err != nil {
		return fail(ctx, err), nil
	}
	if call.dry {
		return ok(ctx, map[string]any{"dry_run": true, "would_attach": v.ID, "server": s.Name})
	}
	if err := d.disownVolume(ctx, v); err != nil {
		return fail(ctx, err), nil
	}
	if err := d.Client.AttachVolume(ctx, s.ID, v.ID); err != nil {
		return fail(ctx, err), nil
	}
	m.did("volume-attached", v.ID)
	if err := d.record(ctx, s, volumesMetadata, ids); err != nil {
		return fail(ctx, err), nil
	}
	if _, err := d.waitVolume(ctx, v.ID, func(v devstack.Volume) bool { return v.Status == "in-use" }); err != nil {
		return fail(ctx, err), nil
	}
	return ok(ctx, call.answer("volume", v.ID, true, "the disk is not formatted or mounted: that is done in the guest"))
}

func (d Deps) detachVolume(ctx context.Context, req mcp.CallToolRequest, m *mutation) (*mcp.CallToolResult, error) {
	call, err := d.prepareAttach(ctx, req, "volume", true)
	if err != nil {
		return fail(ctx, err), nil
	}
	defer call.unlock()
	s := call.server
	found, err := d.findVolume(ctx, call.ref)
	if err != nil {
		return fail(ctx, err), nil
	}
	defer d.locks.lock("volume:" + found.ID)()
	if found.Bootable {
		return fail(ctx, conflictf("the volume %s is a system disk: it is never detached", found.ID)), nil
	}
	resolved, err := d.resolveVolumes(ctx, []string{found.ID})
	if err != nil {
		return fail(ctx, err), nil
	}
	v := resolved[0]
	data, err := d.dataVolumes(ctx, s.ID)
	if err != nil {
		return fail(ctx, err), nil
	}
	attached := slices.Contains(data, v.ID)
	if call.dry {
		return ok(ctx, map[string]any{"dry_run": true, "would_detach": v.ID, "attached": attached, "warnings": []string{volumeDetachWarning}})
	}
	if attached {
		if err := d.Client.DetachVolume(ctx, s.ID, v.ID); err != nil {
			return fail(ctx, err), nil
		}
		if _, err := d.waitVolume(ctx, v.ID, func(v devstack.Volume) bool { return v.Status == "available" }); err != nil {
			return fail(ctx, &devstack.Error{Code: devstack.CodeTimeout, Message: "the volume " + v.ID + " is still attached: the guest has not released it (" + describeMessage(err) + ")"}), nil
		}
		m.did("volume-detached", v.ID)
	}
	// what was made for this server stays from now on, and is forgotten by it
	if v.Metadata[ownerKey] == s.Name {
		if v, err = d.findVolume(ctx, v.ID); err == nil {
			err = d.disownVolume(ctx, v)
		}
		if err != nil {
			return fail(ctx, err), nil
		}
	}
	ids := slices.DeleteFunc(metadataIDs(*s, volumesMetadata), func(have string) bool { return have == v.ID })
	if len(ids) != len(metadataIDs(*s, volumesMetadata)) {
		if err := d.record(ctx, s, volumesMetadata, ids); err != nil {
			return fail(ctx, err), nil
		}
	}
	for key, value := range s.Metadata {
		if strings.HasPrefix(key, mountMetadata) && strings.HasPrefix(value, v.ID+":") {
			if err := d.Client.ChangeServerMetadata(ctx, s.ID, nil, []string{key}); err != nil {
				return fail(ctx, err), nil
			}
		}
	}
	if !attached {
		return ok(ctx, call.answer("volume", v.ID, false))
	}
	return ok(ctx, call.answer("volume", v.ID, true, volumeDetachWarning))
}

func (d Deps) attachPort(ctx context.Context, req mcp.CallToolRequest, m *mutation) (*mcp.CallToolResult, error) {
	call, err := d.prepareAttach(ctx, req, "port", false)
	if err != nil {
		return fail(ctx, err), nil
	}
	defer call.unlock()
	s := call.server
	found, err := d.findPort(ctx, call.ref)
	if err != nil {
		return fail(ctx, err), nil
	}
	defer d.locks.lock("port:" + found.ID)()
	networks, err := d.Client.Networks(ctx)
	if err != nil {
		return fail(ctx, err), nil
	}
	resolved, err := d.resolvePorts(ctx, []string{found.ID}, networks)
	if err != nil {
		return fail(ctx, err), nil
	}
	p := resolved[0]
	if p.DeviceID == s.ID {
		return ok(ctx, call.answer("port", p.ID, false))
	}
	if err := freePorts(resolved); err != nil {
		return fail(ctx, err), nil
	}
	bound, err := d.Client.ServerPorts(ctx, s.ID)
	if err != nil {
		return fail(ctx, err), nil
	}
	if err := d.Policy.Attachments(len(bound)+1, 0); err != nil {
		return fail(ctx, err), nil
	}
	ids, err := roomInRecord(*s, portsMetadata, p.ID)
	if err != nil {
		return fail(ctx, err), nil
	}
	if call.dry {
		return ok(ctx, map[string]any{"dry_run": true, "would_attach": p.ID, "server": s.Name})
	}
	if err := d.disownPort(ctx, p); err != nil {
		return fail(ctx, err), nil
	}
	if err := d.Client.AttachPort(ctx, s.ID, p.ID); err != nil {
		return fail(ctx, err), nil
	}
	m.did("port-attached", p.ID)
	if err := d.record(ctx, s, portsMetadata, ids); err != nil {
		return fail(ctx, err), nil
	}
	if err := d.waitPort(ctx, p.ID, func(p devstack.Port) bool { return p.DeviceID == s.ID }); err != nil {
		return fail(ctx, err), nil
	}
	return ok(ctx, call.answer("port", p.ID, true, "the guest may not configure the new interface by itself"))
}

func (d Deps) detachPort(ctx context.Context, req mcp.CallToolRequest, m *mutation) (*mcp.CallToolResult, error) {
	call, err := d.prepareAttach(ctx, req, "port", true)
	if err != nil {
		return fail(ctx, err), nil
	}
	defer call.unlock()
	s := call.server
	found, err := d.findPort(ctx, call.ref)
	if err != nil {
		return fail(ctx, err), nil
	}
	defer d.locks.lock("port:" + found.ID)()
	networks, err := d.Client.Networks(ctx)
	if err != nil {
		return fail(ctx, err), nil
	}
	resolved, err := d.resolvePorts(ctx, []string{found.ID}, networks)
	if err != nil {
		return fail(ctx, err), nil
	}
	p := resolved[0]
	bound, err := d.Client.ServerPorts(ctx, s.ID)
	if err != nil {
		return fail(ctx, err), nil
	}
	attached := p.DeviceID == s.ID
	if attached && len(bound) <= 1 {
		return fail(ctx, conflictf("the port %s is the server's last one: it is not detached", p.ID)), nil
	}
	if call.dry {
		return ok(ctx, map[string]any{"dry_run": true, "would_detach": p.ID, "attached": attached, "warnings": []string{portDetachWarning}})
	}
	if attached {
		if err := d.Client.DetachPort(ctx, s.ID, p.ID); err != nil {
			return fail(ctx, err), nil
		}
		if err := d.waitPort(ctx, p.ID, func(p devstack.Port) bool { return p.DeviceID == "" }); err != nil {
			return fail(ctx, &devstack.Error{Code: devstack.CodeTimeout, Message: "the port " + p.ID + " is still attached: " + describeMessage(err)}), nil
		}
		m.did("port-detached", p.ID)
	}
	if portOwner(p) == s.Name {
		if err := d.disownPort(ctx, p); err != nil {
			return fail(ctx, err), nil
		}
	}
	ids := slices.DeleteFunc(metadataIDs(*s, portsMetadata), func(have string) bool { return have == p.ID })
	if len(ids) != len(metadataIDs(*s, portsMetadata)) {
		if err := d.record(ctx, s, portsMetadata, ids); err != nil {
			return fail(ctx, err), nil
		}
	}
	if !attached {
		return ok(ctx, call.answer("port", p.ID, false))
	}
	return ok(ctx, call.answer("port", p.ID, true, portDetachWarning))
}
