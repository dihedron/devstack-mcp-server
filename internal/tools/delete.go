package tools

// delete_server: what the server was made with goes with it unless it is kept;
// what was there before is only released.

import (
	"context"
	"slices"
	"strings"

	"github.com/dihedron/devstack-mcp-server/internal/config"
	"github.com/dihedron/devstack-mcp-server/internal/devstack"
	"github.com/dihedron/devstack-mcp-server/internal/keys"
	"github.com/mark3labs/mcp-go/mcp"
)

type deleteOptions struct {
	confirm                                                    string
	releaseFloating, deleteKey, keepPorts, keepVolumes, dryRun bool
}

func (d Deps) parseDelete(args arguments) (o deleteOptions, err error) {
	if err = args.only("server", "confirm_name", "delete_floating_ip", "delete_keypair", "keep_ports", "keep_volumes", "dry_run"); err != nil {
		return o, err
	}
	if o.confirm, err = args.text("confirm_name", true); err != nil {
		return o, err
	}
	for _, f := range []struct {
		key  string
		def  bool
		into *bool
	}{
		{"delete_floating_ip", true, &o.releaseFloating}, {"delete_keypair", false, &o.deleteKey},
		{"keep_ports", false, &o.keepPorts}, {"keep_volumes", false, &o.keepVolumes}, {"dry_run", false, &o.dryRun},
	} {
		if *f.into, err = args.flag(f.key, f.def); err != nil {
			return o, err
		}
	}
	if o.deleteKey {
		err = d.Policy.Require(config.FeatureKeypairDelete)
	}
	return o, err
}

// owned are the ports and volumes made for the server of this name which are
// on it (serverID) or on nothing.
func (d Deps) owned(ctx context.Context, name, serverID string, attached []devstack.VolumeAttachment) ([]devstack.Port, []devstack.Volume, error) {
	allPorts, err := d.Client.Ports(ctx)
	if err != nil {
		return nil, nil, err
	}
	allVolumes, err := d.Client.Volumes(ctx)
	if err != nil {
		return nil, nil, err
	}
	var ports []devstack.Port
	for _, p := range allPorts {
		if d.ownPort(p, name) && (p.Free() || (serverID != "" && p.DeviceID == serverID)) {
			ports = append(ports, p)
		}
	}
	var volumes []devstack.Volume
	for _, v := range allVolumes {
		if d.ownVolume(v, name) && (v.Free() || slices.ContainsFunc(attached, func(a devstack.VolumeAttachment) bool { return a.VolumeID == v.ID })) {
			volumes = append(volumes, v)
		}
	}
	return ports, volumes, nil
}

// keepOwned takes the mark off what is to be kept, before anything is deleted:
// a repeated call must never remove it.
func (d Deps) keepOwned(ctx context.Context, o deleteOptions, ports []devstack.Port, volumes []devstack.Volume, answer map[string]any, m *mutation) error {
	var keptPorts, keptVolumes []string
	for _, p := range ports {
		if o.keepPorts {
			if err := d.disownPort(ctx, p); err != nil {
				return err
			}
			m.did("port-kept", p.ID)
			keptPorts = append(keptPorts, p.ID)
		}
	}
	for _, v := range volumes {
		if o.keepVolumes {
			if err := d.disownVolume(ctx, v); err != nil {
				return err
			}
			m.did("volume-kept", v.ID)
			keptVolumes = append(keptVolumes, v.ID)
		}
	}
	setList(answer, "kept_ports", keptPorts)
	setList(answer, "kept_volumes", keptVolumes)
	return nil
}

func (d Deps) removeOwned(ctx context.Context, o deleteOptions, ports []devstack.Port, volumes []devstack.Volume, answer map[string]any, m *mutation) (warnings []string) {
	var deletedPorts, deletedVolumes, left []string
	for _, p := range ports {
		if o.keepPorts {
			continue
		}
		if err := d.Client.DeletePort(ctx, p.ID); err != nil {
			left, warnings = append(left, "port "+p.ID), append(warnings, "the port "+p.ID+" could not be deleted: "+describeMessage(err))
			continue
		}
		m.did("port", p.ID)
		deletedPorts = append(deletedPorts, p.ID)
	}
	for _, v := range volumes {
		if o.keepVolumes {
			continue
		}
		if err := d.removeVolume(ctx, v.ID); err != nil {
			left, warnings = append(left, "volume "+v.ID), append(warnings, "the volume "+v.ID+" could not be deleted: "+describeMessage(err))
			continue
		}
		m.did("volume", v.ID)
		deletedVolumes = append(deletedVolumes, v.ID)
	}
	setList(answer, "deleted_ports", deletedPorts)
	setList(answer, "deleted_volumes", deletedVolumes)
	setList(answer, "not_removed", left)
	if len(left) > 0 {
		warnings = append(warnings, "call delete_server again with the same arguments to remove what is left")
	}
	return warnings
}

func setList(answer map[string]any, key string, list []string) {
	if len(list) > 0 {
		answer[key] = list
	}
}

// stopForDetach stops a running or paused server, so that the guest unmounts
// and closes cleanly. It reports whether devices can now be detached: a server
// in another state (error, shelved) only releases them by being deleted.
func (d Deps) stopForDetach(ctx context.Context, s *devstack.Server, m *mutation) (bool, error) {
	status := s.Status
	step := func(action devstack.Action, want string) error {
		if err := d.Client.Do(ctx, s.ID, action); err != nil {
			return err
		}
		m.did("server-"+string(action), s.ID)
		waitCtx, cancel := context.WithTimeout(ctx, d.Policy.Wait(0))
		defer cancel()
		last, err := d.Client.Wait(waitCtx, s.ID, d.PollInterval, func(s devstack.Server) bool { return s.Status == want }, nil)
		if err != nil || last.Status != want {
			return &devstack.Error{Code: devstack.CodeTimeout, Message: "the server did not become " + want + ": nothing was detached or deleted"}
		}
		status = want
		return nil
	}
	if status == "PAUSED" {
		if err := step(devstack.ActionUnpause, "ACTIVE"); err != nil {
			return false, err
		}
	}
	if status == "ACTIVE" {
		if err := step(devstack.ActionStop, "SHUTOFF"); err != nil {
			return false, err
		}
	}
	return status == "SHUTOFF", nil
}

// detachAll detaches ports and volumes and waits for each to be free.
func (d Deps) detachAll(ctx context.Context, serverID string, ports, volumes []string, m *mutation) error {
	for _, id := range ports {
		if err := d.Client.DetachPort(ctx, serverID, id); err != nil {
			return err
		}
		if err := d.waitPort(ctx, id, func(p devstack.Port) bool { return p.DeviceID == "" }); err != nil {
			return err
		}
		m.did("port-detached", id)
	}
	for _, id := range volumes {
		if err := d.Client.DetachVolume(ctx, serverID, id); err != nil {
			return err
		}
		if _, err := d.waitVolume(ctx, id, func(v devstack.Volume) bool { return v.Status == "available" }); err != nil {
			return err
		}
		m.did("volume-detached", id)
	}
	return nil
}

// deletion is what delete_server will do to a server.
type deletion struct {
	// ownPorts and ownVolumes were made for the server.
	ownPorts   []devstack.Port
	ownVolumes []devstack.Volume
	// released were there before the server; detach is those and what is kept.
	releasedPorts, releasedVolumes []string
	detachPorts, detachVolumes     []string
}

func (p *deletion) detaches() bool { return len(p.detachPorts)+len(p.detachVolumes) > 0 }

func (d Deps) planDelete(ctx context.Context, o deleteOptions, s *devstack.Server) (*deletion, error) {
	attached, err := d.Client.ServerVolumes(ctx, s.ID)
	if err != nil {
		return nil, err
	}
	p := &deletion{releasedPorts: metadataIDs(*s, portsMetadata), releasedVolumes: metadataIDs(*s, volumesMetadata)}
	if p.ownPorts, p.ownVolumes, err = d.owned(ctx, s.Name, s.ID, attached); err != nil {
		return nil, err
	}
	bound, err := d.Client.ServerPorts(ctx, s.ID)
	if err != nil {
		return nil, err
	}
	for _, port := range bound {
		if slices.Contains(p.releasedPorts, port.ID) || (o.keepPorts && d.ownPort(port, s.Name)) {
			p.detachPorts = append(p.detachPorts, port.ID)
		}
	}
	for _, a := range attached {
		kept := o.keepVolumes && slices.ContainsFunc(p.ownVolumes, func(v devstack.Volume) bool { return v.ID == a.VolumeID })
		if kept || slices.Contains(p.releasedVolumes, a.VolumeID) {
			p.detachVolumes = append(p.detachVolumes, a.VolumeID)
		}
	}
	return p, nil
}

// would is the answer of a dry run.
func (p *deletion) would(o deleteOptions, s *devstack.Server) map[string]any {
	would := map[string]any{"server": s.Name, "id": s.ID}
	setList(would, "detach_first_ports", p.detachPorts)
	setList(would, "detach_first_volumes", p.detachVolumes)
	if !o.keepPorts {
		setList(would, "ports", portIDs(p.ownPorts))
	}
	if !o.keepVolumes {
		setList(would, "volumes", volumeIDs(p.ownVolumes))
	}
	return map[string]any{"dry_run": true, "would_delete": would}
}

// releaseFirst does what has to be done while the server is still there:
// release the floating IP and detach what must outlive the server.
func (d Deps) releaseFirst(ctx context.Context, o deleteOptions, s *devstack.Server, p *deletion, answer map[string]any, m *mutation) (warnings []string, err error) {
	// the floating IP is found through the ports: look before detaching them
	var fip *devstack.FloatingIP
	if o.releaseFloating && d.Policy.Enabled(config.FeatureServerFloatingIP) {
		if fip, err = d.Client.ServerFloatingIP(ctx, s.ID); err != nil {
			return nil, err
		}
	}
	detachable := false
	if p.detaches() {
		if detachable, err = d.stopForDetach(ctx, s, m); err != nil {
			return nil, err
		}
	}
	if fip != nil && fip.Managed {
		if err := d.Client.DetachFloatingIP(ctx, *fip, true); err != nil {
			return nil, err
		}
		m.did(kindFloatingIP, fip.ID)
		answer["released_floating_ip"] = fip.Address
	}
	if detachable {
		if err := d.detachAll(ctx, s.ID, p.detachPorts, p.detachVolumes, m); err != nil {
			return nil, &devstack.Error{Code: devstack.CodeTimeout, Message: "the server was not deleted, a detach did not finish: " + describeMessage(err)}
		}
	} else if p.detaches() {
		warnings = append(warnings, "a server in status "+sanitizeLine(s.Status, 20)+" cannot be detached from: its ports and volumes are released by deleting it")
	}
	return warnings, nil
}

// removeAfter removes what was made for a server which has been deleted.
func (d Deps) removeAfter(ctx context.Context, o deleteOptions, s *devstack.Server, p *deletion, answer map[string]any, m *mutation) (warnings []string) {
	if (!o.keepPorts && len(p.ownPorts) > 0) || (!o.keepVolumes && len(p.ownVolumes) > 0) {
		if err := d.waitGone(ctx, s.ID); err != nil {
			warnings = append(warnings, describeMessage(err))
		}
		warnings = append(warnings, d.removeOwned(ctx, o, p.ownPorts, p.ownVolumes, answer, m)...)
	}
	if o.deleteKey && s.KeyName != "" {
		warnings = append(warnings, d.deleteServerKey(ctx, s, answer, m)...)
	}
	return warnings
}

func (d Deps) deleteServer(ctx context.Context, req mcp.CallToolRequest, m *mutation) (*mcp.CallToolResult, error) {
	args := argsOf(req)
	o, err := d.parseDelete(args)
	if err != nil {
		return fail(ctx, err), nil
	}
	s, err := d.managedServer(ctx, args)
	if isNotFound(err) {
		return d.deleteLeftovers(ctx, args, o, m)
	}
	if err != nil {
		return fail(ctx, err), nil
	}
	if err := d.Policy.Confirm(o.confirm, s.Name); err != nil {
		return fail(ctx, err), nil
	}
	defer d.locks.lock(serverLock + s.Name)()

	p, err := d.planDelete(ctx, o, s)
	if err != nil {
		return fail(ctx, err), nil
	}
	if o.dryRun {
		return ok(ctx, p.would(o, s))
	}
	answer := map[string]any{"id": s.ID, "name": s.Name}
	warnings, err := d.releaseFirst(ctx, o, s, p, answer, m)
	if err != nil {
		return fail(ctx, err), nil
	}
	if err := d.keepOwned(ctx, o, p.ownPorts, p.ownVolumes, answer, m); err != nil {
		return fail(ctx, err), nil
	}
	if err := d.Client.DeleteServer(ctx, s.ID); err != nil {
		return fail(ctx, err), nil
	}
	m.did("server", s.ID)
	answer["deleted"] = true
	setList(answer, "released_ports", p.releasedPorts)
	setList(answer, "released_volumes", p.releasedVolumes)
	warnings = append(warnings, d.removeAfter(ctx, o, s, p, answer, m)...)
	if len(warnings) > 0 {
		answer["warnings"] = warnings
	}
	return ok(ctx, answer)
}

// deleteLeftovers answers for a server that is not there: what was made for it
// and is still around is removed, so that a repeated call finishes the work.
func (d Deps) deleteLeftovers(ctx context.Context, args arguments, o deleteOptions, m *mutation) (*mcp.CallToolResult, error) {
	absent := map[string]any{"deleted": false, "already_absent": true}
	ref, err := args.text("server", true)
	if err != nil {
		return fail(ctx, err), nil
	}
	name, err := d.Policy.ServerName(strings.TrimSpace(ref))
	if err != nil {
		return ok(ctx, absent) // not a name this server could have given
	}
	defer d.locks.lock(serverLock + name)()
	ports, volumes, err := d.owned(ctx, name, "", nil)
	if err != nil {
		return fail(ctx, err), nil
	}
	if len(ports)+len(volumes) == 0 {
		return ok(ctx, absent)
	}
	if err := d.Policy.Confirm(o.confirm, name); err != nil {
		return fail(ctx, err), nil
	}
	if o.dryRun {
		return ok(ctx, map[string]any{"dry_run": true, "would_delete": map[string]any{"ports": portIDs(ports), "volumes": volumeIDs(volumes)}})
	}
	if err := d.keepOwned(ctx, o, ports, volumes, absent, m); err != nil {
		return fail(ctx, err), nil
	}
	if warnings := d.removeOwned(ctx, o, ports, volumes, absent, m); len(warnings) > 0 {
		absent["warnings"] = warnings
	}
	return ok(ctx, absent)
}

// deleteServerKey deletes the key pair of a deleted server, if it is this
// server's and nothing else uses it.
func (d Deps) deleteServerKey(ctx context.Context, s *devstack.Server, answer map[string]any, m *mutation) []string {
	switch {
	case !d.Policy.IsManagedName(s.KeyName):
		return []string{"the key pair " + sanitizeLine(s.KeyName, 64) + " was not created by this server: kept"}
	case d.keyInUse(ctx, s):
		return []string{"the key pair " + sanitizeLine(s.KeyName, 64) + " is used by another server: kept"}
	}
	if err := d.Client.DeleteKeypair(ctx, s.KeyName); err != nil {
		return []string{"the key pair could not be deleted: " + describeMessage(err)}
	}
	m.did("keypair", s.KeyName)
	answer["deleted_keypair"] = s.KeyName
	if keys.ValidateName(s.KeyName) == nil && d.localKeyExists(s.KeyName) {
		if err := d.Keys.Remove(s.KeyName); err != nil {
			return []string{"the local key files could not be removed"}
		}
		m.did("key-files", s.KeyName)
	}
	return nil
}
