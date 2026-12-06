package tools

import (
	"context"
	"slices"
	"sort"
	"strings"

	"github.com/dihedron/devstack-mcp-server/internal/config"
	"github.com/dihedron/devstack-mcp-server/internal/devstack"
	"github.com/dihedron/devstack-mcp-server/internal/policy"
	"github.com/mark3labs/mcp-go/mcp"
)

// The metadata keys under which a server records the existing ports and
// volumes it was given, so that a later call can tell them from what it made.
const (
	portsMetadata   = policy.ReservedMetadataPrefix + "ports"
	volumesMetadata = policy.ReservedMetadataPrefix + "volumes"
	groupsMetadata  = policy.ReservedMetadataPrefix + "groups"
)

// stringList reads an argument that is a list of strings.
func (a arguments) stringList(key string) ([]string, error) {
	value, present := a[key]
	if !present || value == nil {
		return nil, nil
	}
	list, isList := value.([]any)
	if !isList {
		return nil, invalidArgf("the argument %q must be a list of strings", key)
	}
	out := make([]string, 0, len(list))
	for _, item := range list {
		text, isText := item.(string)
		if !isText {
			return nil, invalidArgf("the argument %q must be a list of strings", key)
		}
		out = append(out, text)
	}
	return out, nil
}

// parseRefs reads and checks a list of references to existing resources.
func (d Deps) parseRefs(args arguments, key, what, feature string) ([]string, error) {
	refs, err := args.stringList(key)
	if err != nil || len(refs) == 0 {
		return nil, err
	}
	if err := d.Policy.Require(feature); err != nil {
		return nil, err
	}
	if len(refs) > 16 {
		return nil, invalidArgf("at most 16 %ss may be named", what)
	}
	seen := map[string]bool{}
	for i, ref := range refs {
		if refs[i], err = d.Policy.ResourceRef(what, ref); err != nil {
			return nil, err
		}
		if seen[refs[i]] {
			return nil, invalidArgf("the %s %q is named twice", what, sanitizeLine(refs[i], 60))
		}
		seen[refs[i]] = true
	}
	return refs, nil
}

// matchOne finds the one resource a reference means: an id, else a name. A
// name that several resources have is a conflict that lists their ids, never a
// pick.
func matchOne[T any](what, ref string, list []T, idOf, nameOf func(T) string) (T, error) {
	var zero T
	for _, item := range list {
		if idOf(item) == ref {
			return item, nil
		}
	}
	var matches []T
	for _, item := range list {
		if nameOf(item) == ref {
			matches = append(matches, item)
		}
	}
	switch len(matches) {
	case 0:
		return zero, notFoundf("no %s has the id or the name %s", what, sanitizeLine(ref, 60))
	case 1:
		return matches[0], nil
	}
	ids := make([]string, len(matches))
	for i, m := range matches {
		ids[i] = idOf(m)
	}
	sort.Strings(ids)
	return zero, conflictf("%d %ss are named %s: use the id (%s)", len(matches), what, sanitizeLine(ref, 60), strings.Join(ids, ", "))
}

func portID(p devstack.Port) string     { return p.ID }
func portName(p devstack.Port) string   { return p.Name }
func volumeID(v devstack.Volume) string { return v.ID }
func volName(v devstack.Volume) string  { return v.Name }

// resolvePorts finds the ports a plan names and checks them against the
// policy: allowed networks, allowed ports. It does not check that they are free.
func (d Deps) resolvePorts(ctx context.Context, refs []string, networks []devstack.Network) ([]devstack.Port, error) {
	if len(refs) == 0 {
		return nil, nil
	}
	all, err := d.Client.Ports(ctx)
	if err != nil {
		return nil, err
	}
	var out []devstack.Port
	for _, ref := range refs {
		p, err := matchOne("port", ref, all, portID, portName)
		if err != nil {
			return nil, err
		}
		if slices.ContainsFunc(out, func(o devstack.Port) bool { return o.ID == p.ID }) {
			return nil, invalidArgf("the port %s is named twice", p.ID)
		}
		if !d.managedPort(p) {
			if err := d.Policy.Require(config.FeatureServerExistingPorts); err != nil {
				return nil, err
			}
		} else if err := d.mayChange(tagMark(p.Tags)); err != nil {
			return nil, err
		}
		if !d.managedPort(p) && !d.Policy.AllowsPort(p.ID, p.Name) {
			return nil, &policy.Error{Code: policy.CodeDenied, Rule: "allowed_ports", Message: "the port " + p.ID + " is not one the policy lets you attach"}
		}
		network, found := byName(networks, p.NetworkID, func(n devstack.Network) string { return n.ID })
		if !found {
			return nil, &policy.Error{Code: policy.CodeDenied, Rule: "allowed_networks", Message: "the port " + p.ID + " is on a network this server does not know"}
		}
		if err := d.Policy.Network(network.Name); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// resolveVolumes finds the volumes a plan names and checks them against the policy.
func (d Deps) resolveVolumes(ctx context.Context, refs []string) ([]devstack.Volume, error) {
	if len(refs) == 0 {
		return nil, nil
	}
	all, err := d.Client.Volumes(ctx)
	if err != nil {
		return nil, err
	}
	var out []devstack.Volume
	for _, ref := range refs {
		v, err := matchOne("volume", ref, all, volumeID, volName)
		if err != nil {
			return nil, err
		}
		if slices.ContainsFunc(out, func(o devstack.Volume) bool { return o.ID == v.ID }) {
			return nil, invalidArgf("the volume %s is named twice", v.ID)
		}
		if !d.managedVolume(v) {
			if err := d.Policy.Require(config.FeatureServerExistingVolumes); err != nil {
				return nil, err
			}
		} else if err := d.mayChange(v.Metadata[policy.UserKey]); err != nil {
			return nil, err
		}
		if !d.managedVolume(v) && !d.Policy.AllowsVolume(v.ID, v.Name) {
			return nil, &policy.Error{Code: policy.CodeDenied, Rule: "allowed_volumes", Message: "the volume " + v.ID + " is not one the policy lets you attach"}
		}
		out = append(out, v)
	}
	return out, nil
}

// freePorts refuses a port that something is bound to.
func freePorts(ports []devstack.Port) error {
	for _, p := range ports {
		if !p.Free() {
			return conflictf("the port %s is not free (status %s, bound to a device: %t)", p.ID, sanitizeLine(p.Status, 20), p.DeviceID != "" || p.DeviceOwner != "")
		}
	}
	return nil
}

// freeVolumes refuses a volume that cannot be attached as a data disk.
func freeVolumes(volumes []devstack.Volume) error {
	for _, v := range volumes {
		switch {
		case v.Bootable:
			return conflictf("the volume %s is bootable: a system disk is not attached as a data disk", v.ID)
		case v.Multiattach:
			return conflictf("the volume %s allows several attachments: it is shared, and is not attached by this server", v.ID)
		case !v.Free():
			return conflictf("the volume %s is %s and attached %d time(s): only an available, unattached volume can be attached", v.ID, sanitizeLine(v.Status, 20), v.Attached)
		}
	}
	return nil
}

func portIDs(ports []devstack.Port) []string {
	out := make([]string, len(ports))
	for i, p := range ports {
		out[i] = p.ID
	}
	return out
}

func volumeIDs(volumes []devstack.Volume) []string {
	out := make([]string, len(volumes))
	for i, v := range volumes {
		out[i] = v.ID
	}
	return out
}

// idList is how a server records ids in its metadata: sorted, comma separated.
func idList(ids []string) string {
	sorted := slices.Clone(ids)
	sort.Strings(sorted)
	return strings.Join(sorted, ",")
}

// metadataIDs reads what idList wrote.
func metadataIDs(s devstack.Server, key string) []string {
	if s.Metadata[key] == "" {
		return nil
	}
	return strings.Split(s.Metadata[key], ",")
}

// lockExisting takes the locks of the ports and volumes a plan names, by id and
// in a fixed order, so that two calls in this process that name the same one
// are serialised and the second sees what the first did. A reference that does
// not resolve is left for resolve to report.
func (d Deps) lockExisting(ctx context.Context, plan *createPlan) (func(), error) {
	var keys []string
	if len(plan.portRefs) > 0 {
		all, err := d.Client.Ports(ctx)
		if err != nil {
			return nil, err
		}
		for _, ref := range plan.portRefs {
			if p, err := matchOne("port", ref, all, portID, portName); err == nil {
				keys = append(keys, "port:"+p.ID)
			}
		}
	}
	if len(plan.volumeRefs) > 0 {
		all, err := d.Client.Volumes(ctx)
		if err != nil {
			return nil, err
		}
		for _, ref := range plan.volumeRefs {
			if v, err := matchOne("volume", ref, all, volumeID, volName); err == nil {
				keys = append(keys, "volume:"+v.ID)
			}
		}
	}
	sort.Strings(keys)
	keys = slices.Compact(keys)
	unlocks := make([]func(), 0, len(keys))
	for _, key := range keys {
		unlocks = append(unlocks, d.locks.lock(key))
	}
	return func() {
		for i := len(unlocks) - 1; i >= 0; i-- {
			unlocks[i]()
		}
	}, nil
}

// explainAttachFailure turns the cloud's refusal of a boot request into what
// happened, when the cause is that a port or a volume was taken by somebody
// else between the check and the boot: a conflict, not a mystery.
func (d Deps) explainAttachFailure(ctx context.Context, res *resolved, cause error) error {
	if len(res.ports) == 0 && len(res.volumes) == 0 {
		return cause
	}
	rctx := context.WithoutCancel(ctx)
	var taken []string
	if ports, err := d.Client.Ports(rctx); err == nil {
		for _, want := range res.ports {
			if p, err := matchOne("port", want.ID, ports, portID, portName); err == nil && !p.Free() {
				taken = append(taken, "port "+p.ID)
			}
		}
	}
	if volumes, err := d.Client.Volumes(rctx); err == nil {
		for _, want := range res.volumes {
			if v, err := matchOne("volume", want.ID, volumes, volumeID, volName); err == nil && !v.Free() {
				taken = append(taken, "volume "+v.ID)
			}
		}
	}
	if len(taken) == 0 {
		return cause
	}
	return conflictf("%s was taken by somebody else before the server could be built on it", strings.Join(taken, ", "))
}

// ---- the read tools -------------------------------------------------------------

var (
	portFeatures   = []string{config.FeatureServerExistingPorts, config.FeaturePortCreate, config.FeaturePortDelete, config.FeaturePortAttach, config.FeaturePortDetach}
	volumeFeatures = []string{config.FeatureServerExistingVolumes, config.FeatureVolumeCreate, config.FeatureVolumeDelete, config.FeatureVolumeAttach, config.FeatureVolumeDetach}
)

func (d Deps) usesAny(features []string) bool { return slices.ContainsFunc(features, d.Policy.Enabled) }

// visiblePort and visibleVolume say what the agent is shown.
func (d Deps) visiblePort(p devstack.Port) bool {
	return d.managedPort(p) || (d.Policy.Enabled(config.FeatureServerExistingPorts) && d.Policy.AllowsPort(p.ID, p.Name))
}

func (d Deps) visibleVolume(v devstack.Volume) bool {
	return d.managedVolume(v) || (d.Policy.Enabled(config.FeatureServerExistingVolumes) && d.Policy.AllowsVolume(v.ID, v.Name))
}

func (d Deps) existingTools() []entry {
	var tools []entry
	if d.usesAny(portFeatures) {
		tools = append(tools, read(readOnly("list_ports", "Lists the network ports you may use (those this server created, and existing ones the policy allows): id, network, addresses and whether the port is free. By default only free ones. "+untrustedNote,
			mcp.WithBoolean("free_only", mcp.Description("Only the ports nothing is bound to (default true)."))), d.listPorts))
	}
	if d.usesAny(volumeFeatures) {
		tools = append(tools, read(readOnly("list_volumes", "Lists the volumes you may use as data disks (those this server created, and existing ones the policy allows): id, size, type, status and whether the volume is free. By default only free ones. "+untrustedNote,
			mcp.WithBoolean("free_only", mcp.Description("Only the volumes that can be attached now (default true)."))), d.listVolumes))
	}
	return tools
}

func (d Deps) listPorts(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := argsOf(req)
	if err := args.only("free_only"); err != nil {
		return fail(ctx, err), nil
	}
	freeOnly, err := args.flag("free_only", true)
	if err != nil {
		return fail(ctx, err), nil
	}
	ports, err := d.Client.Ports(ctx)
	if err != nil {
		return fail(ctx, err), nil
	}
	networks, err := d.Client.Networks(ctx)
	if err != nil {
		return fail(ctx, err), nil
	}
	out := []map[string]any{}
	for _, p := range ports {
		network, found := byName(networks, p.NetworkID, func(n devstack.Network) string { return n.ID })
		if !found || !d.Policy.AllowsNetwork(network.Name) || !d.visiblePort(p) || (freeOnly && !p.Free()) {
			continue
		}
		addresses := make([]string, len(p.FixedIPs))
		for i, ip := range p.FixedIPs {
			addresses[i] = sanitizeLine(ip, 64)
		}
		out = append(out, map[string]any{
			"id": sanitizeLine(p.ID, 64), "network": sanitizeLine(network.Name, maxName), "fixed_ips": addresses,
			"mac": sanitizeLine(p.MAC, 32), "status": sanitizeLine(p.Status, 32), "free": p.Free(), "managed": d.managedPort(p), "owner": d.ownerOf(tagMark(p.Tags)),
			"untrusted": map[string]any{"name": sanitizeLine(p.Name, maxName), "tags": userTags(portMetadata(p.Tags))},
		})
	}
	return ok(ctx, map[string]any{"ports": out, "note": untrustedNote})
}

func (d Deps) listVolumes(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := argsOf(req)
	if err := args.only("free_only"); err != nil {
		return fail(ctx, err), nil
	}
	freeOnly, err := args.flag("free_only", true)
	if err != nil {
		return fail(ctx, err), nil
	}
	volumes, err := d.Client.Volumes(ctx)
	if err != nil {
		return fail(ctx, err), nil
	}
	out := []map[string]any{}
	for _, v := range volumes {
		if !d.visibleVolume(v) || (freeOnly && !v.Free()) {
			continue
		}
		out = append(out, map[string]any{
			"id": sanitizeLine(v.ID, 64), "size_gb": v.SizeGB, "type": sanitizeLine(v.Type, maxName), "status": sanitizeLine(v.Status, 32),
			"bootable": v.Bootable, "free": v.Free(), "managed": d.managedVolume(v), "owner": d.ownerOf(v.Metadata[policy.UserKey]),
			"untrusted": map[string]any{"name": sanitizeLine(v.Name, maxName), "tags": userTags(v.Metadata)},
		})
	}
	return ok(ctx, map[string]any{"volumes": out, "note": untrustedNote})
}

// attachedCounts counts the existing ports and volumes the managed servers hold.
func (d Deps) attachedCounts(servers []devstack.Server) (ports, volumes int) {
	for _, s := range servers {
		if d.managed(s) {
			ports += len(metadataIDs(s, portsMetadata))
			volumes += len(metadataIDs(s, volumesMetadata))
		}
	}
	return ports, volumes
}
