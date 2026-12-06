package tools

// The ports and volumes the agent creates, and the tags.

import (
	"context"
	"maps"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/dihedron/devstack-mcp-server/internal/config"
	"github.com/dihedron/devstack-mcp-server/internal/devstack"
	"github.com/dihedron/devstack-mcp-server/internal/policy"
	"github.com/mark3labs/mcp-go/mcp"
)

// managedTag is the ownership tag of a port.
const managedTag = policy.ManagedByKey + "=" + policy.ManagedByValue

// managedPort and managedVolume report whether this server created a resource:
// the ownership tag and a name it could have given, as for servers.
func (d Deps) managedPort(p devstack.Port) bool {
	return slices.Contains(p.Tags, managedTag) && d.Policy.MatchesPrefix(p.Name)
}

func (d Deps) managedVolume(v devstack.Volume) bool {
	return v.Metadata[policy.ManagedByKey] == policy.ManagedByValue && d.Policy.MatchesPrefix(v.Name)
}

// userTags are the tags of metadata that are not the server's own.
func userTags(metadata map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range metadata {
		if !policy.ReservedTag(k) {
			out[sanitizeLine(k, 64)] = sanitizeLine(v, 255)
		}
	}
	return out
}

// portMetadata reads the "key=value" tags of a port; a tag without "=" is a key.
func portMetadata(tags []string) map[string]string {
	out := map[string]string{}
	for _, tag := range tags {
		k, v, _ := strings.Cut(tag, "=")
		out[k] = v
	}
	return out
}

func (d Deps) portTags(tags map[string]string) []string {
	out := d.markTags([]string{managedTag})
	for k, v := range tags {
		out = append(out, k+"="+v)
	}
	sort.Strings(out)
	return out
}

func (d Deps) resourceTools() []entry {
	tags := mcp.WithObject("tags", mcp.Description("Up to 10 key: value tags; 'managed-by' and keys starting with 'mcp-' are reserved."))
	var tools []entry
	offer := func(feature string, e entry) {
		if d.Policy.Enabled(feature) {
			tools = append(tools, e)
		}
	}
	offer(config.FeaturePortCreate, entry{tool: mutatingTool("create_port",
		"Creates a network port. The name gets the policy's prefix; port security stays on.", false, true,
		mcp.WithString("name", mcp.Required(), mcp.Description("The name: lower case letters, digits and '-'.")),
		mcp.WithString("network", mcp.Required(), mcp.Description("The name of the network (see list_networks).")),
		mcp.WithString("fixed_ip", mcp.Description("The address to take, inside the ranges the policy allows. Without it the cloud chooses.")),
		mcp.WithArray("security_groups", mcp.WithStringItems(), mcp.Description("Security groups of the port (see list_security_groups), replacing the SSH group: name it too if you want SSH. Without them, the policy's SSH group.")),
		tags), handler: d.mutate("create_port", d.createPort)})
	offer(config.FeaturePortDelete, entry{tool: mutatingTool("delete_port",
		"Deletes a free port this server created. confirm_name must repeat its name. A port that is already gone is a success.", true, true,
		mcp.WithString("port", mcp.Required(), mcp.Description("The name or id of the port.")),
		mcp.WithString("confirm_name", mcp.Required(), mcp.Description("The name of the port, to confirm."))),
		handler: d.mutate("delete_port", d.deletePort)})
	offer(config.FeatureVolumeCreate, entry{tool: mutatingTool("create_volume",
		"Creates an empty data volume and waits until it is available. The name gets the policy's prefix.", false, true,
		mcp.WithString("name", mcp.Required(), mcp.Description("The name: lower case letters, digits and '-'.")),
		mcp.WithNumber("size_gb", mcp.Required(), mcp.Description("The size in GB.")),
		mcp.WithString("type", mcp.Description("A volume type the policy allows. Without it, the cloud's default.")),
		tags), handler: d.mutate("create_volume", d.createVolume), timeout: d.waitTimeout()})
	offer(config.FeatureVolumeDelete, entry{tool: mutatingTool("delete_volume",
		"Deletes a free volume this server created, and its data. confirm_name must repeat its name. A volume that is already gone is a success.", true, true,
		mcp.WithString("volume", mcp.Required(), mcp.Description("The name or id of the volume.")),
		mcp.WithString("confirm_name", mcp.Required(), mcp.Description("The name of the volume, to confirm."))),
		handler: d.mutate("delete_volume", d.deleteVolume)})
	offer(config.FeatureTagWrite, entry{tool: mutatingTool("tag_resource",
		"Sets and removes tags of a server, port or volume this server created. Other tags are left as they are.", false, true,
		mcp.WithString("kind", mcp.Required(), mcp.Enum("server", "port", "volume")),
		mcp.WithString("resource", mcp.Required(), mcp.Description("The name or id.")),
		mcp.WithObject("set", mcp.Description("key: value tags to set.")),
		mcp.WithArray("remove", mcp.WithStringItems(), mcp.Description("Keys to remove."))),
		handler: d.mutate("tag_resource", d.tagResource)})
	return tools
}

// ---- finding ------------------------------------------------------------------

// findResource resolves an id, a name, or a name without the policy's prefix.
func findResource[T any](d Deps, what, ref string, list []T, idOf, nameOf func(T) string) (T, error) {
	item, err := matchOne(what, ref, list, idOf, nameOf)
	if cloudErr, isCloud := err.(*devstack.Error); isCloud && cloudErr.Code == devstack.CodeNotFound {
		if prefixed, nameErr := d.Policy.ServerName(ref); nameErr == nil && prefixed != ref {
			if found, retry := matchOne(what, prefixed, list, idOf, nameOf); retry == nil {
				return found, nil
			}
		}
	}
	return item, err
}

// reference reads an argument that names a resource, checked before use.
func (d Deps) reference(args arguments, key, what string) (string, error) {
	ref, err := args.text(key, true)
	if err != nil {
		return "", err
	}
	return d.Policy.ResourceRef(what, ref)
}

func isNotFound(err error) bool {
	cloudErr, isCloud := err.(*devstack.Error)
	return isCloud && cloudErr.Code == devstack.CodeNotFound
}

// ---- usage --------------------------------------------------------------------

// resourceUsage adds the ports and volumes this server created to the usage.
func (d Deps) resourceUsage(ctx context.Context, use *policy.Usage) error {
	if d.Policy.Enabled(config.FeatureVolumeCreate) {
		volumes, err := d.Client.Volumes(ctx)
		if err != nil {
			return err
		}
		for _, v := range volumes {
			if d.managedVolume(v) {
				use.Volumes++
				use.VolumeGB += v.SizeGB
			}
		}
	}
	if d.Policy.Enabled(config.FeaturePortCreate) {
		ports, err := d.Client.Ports(ctx)
		if err != nil {
			return err
		}
		for _, p := range ports {
			// the port a server is made with is bounded by max_servers
			if d.managedPort(p) && portOwner(p) == "" {
				use.Ports++
			}
		}
	}
	return nil
}

// ---- ports --------------------------------------------------------------------

type portPlan struct {
	name, network string
	fixedIP       netip.Addr
	groups        []string
	tags          map[string]string
	// ensureSSH says that no group was named: the policy's SSH group is used.
	ensureSSH bool
}

func (d Deps) parsePort(args arguments) (*portPlan, error) {
	var plan portPlan
	name, err := args.text("name", true)
	if err != nil {
		return nil, err
	}
	if plan.name, err = d.Policy.ServerName(name); err != nil {
		return nil, err
	}
	if plan.network, err = args.text("network", true); err != nil {
		return nil, err
	}
	if err := d.Policy.Network(plan.network); err != nil {
		return nil, err
	}
	ip, err := args.text("fixed_ip", false)
	if err != nil {
		return nil, err
	}
	if ip != "" {
		if plan.fixedIP, err = d.Policy.FixedIP(ip); err != nil {
			return nil, err
		}
	}
	if plan.groups, err = args.stringList("security_groups"); err != nil {
		return nil, err
	}
	if def := d.Config.Defaults.SecurityGroup; len(plan.groups) == 0 && def != "" {
		plan.groups, plan.ensureSSH = []string{def}, true
	}
	if plan.tags, err = args.strings("tags"); err != nil {
		return nil, err
	}
	return &plan, d.Policy.Tags(plan.tags)
}

// checkSubnet refuses an address outside the subnets of its network.
func checkSubnet(addr netip.Addr, network devstack.Network) error {
	for _, cidr := range network.CIDRs {
		if prefix, err := netip.ParsePrefix(cidr); err == nil && prefix.Contains(addr) {
			return nil
		}
	}
	return invalidArgf("%s is in no subnet of the network", addr)
}

func portAnswer(p devstack.Port, network string, already bool) map[string]any {
	return map[string]any{
		"id": p.ID, "name": sanitizeLine(p.Name, maxName), "network": sanitizeLine(network, maxName), "fixed_ips": p.FixedIPs,
		"already_existed": already, "untrusted": map[string]any{"tags": userTags(portMetadata(p.Tags))},
	}
}

// ensurePort checks that a port can be made and makes it, unless the same one
// is already there. A dry run returns a nil port.
func (d Deps) ensurePort(ctx context.Context, plan *portPlan, dry bool, m *mutation) (*devstack.Port, bool, error) {
	networks, err := d.Client.Networks(ctx)
	if err != nil {
		return nil, false, err
	}
	network, found := byName(networks, plan.network, func(n devstack.Network) string { return n.Name })
	if !found {
		return nil, false, notFoundf("no network is named %s: see list_networks", sanitizeLine(plan.network, 60))
	}
	if plan.fixedIP.IsValid() {
		if err := checkSubnet(plan.fixedIP, network); err != nil {
			return nil, false, err
		}
	}
	same, err := d.samePort(ctx, plan, network.ID)
	if err != nil || same != nil {
		return same, same != nil, err
	}
	var use policy.Usage
	if err := d.resourceUsage(ctx, &use); err != nil {
		return nil, false, err
	}
	if err := d.Policy.NewPorts(use, 1); err != nil {
		return nil, false, err
	}
	groupIDs, err := d.portGroups(ctx, plan, dry, m)
	if err != nil || dry {
		return nil, false, err
	}
	opts := devstack.CreatePortOptions{Name: plan.name, NetworkID: network.ID, SecurityGroupIDs: groupIDs, Tags: d.portTags(plan.tags)}
	if plan.fixedIP.IsValid() {
		opts.FixedIP = plan.fixedIP.String()
	}
	created, err := d.Client.CreatePort(ctx, opts)
	if created != nil {
		m.did("port", created.ID)
	}
	if err != nil {
		return nil, false, err
	}
	return created, false, nil
}

// samePort is the port that already is what the plan describes, if any; another
// one with its name is a conflict.
func (d Deps) samePort(ctx context.Context, plan *portPlan, networkID string) (*devstack.Port, error) {
	existing, err := d.Client.Ports(ctx)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(existing, func(p devstack.Port) bool { return p.Name == plan.name })
	if i < 0 {
		return nil, nil
	}
	p := existing[i]
	if !d.managedPort(p) || d.mayChange(tagMark(p.Tags)) != nil || p.NetworkID != networkID || (plan.fixedIP.IsValid() && !slices.Contains(p.FixedIPs, plan.fixedIP.String())) {
		return nil, conflictf("a port named %s already exists (%s) and it is not the one these arguments describe", plan.name, p.ID)
	}
	if !plan.ensureSSH && len(plan.groups) > 0 {
		ids, _, err := d.attachableGroups(ctx, plan.groups)
		if err != nil {
			return nil, err
		}
		if !slices.Equal(ids, slices.Sorted(slices.Values(p.SecurityGroups))) {
			return nil, conflictf("a port named %s already exists (%s) with other security groups", plan.name, p.ID)
		}
	}
	return &p, nil
}

// portGroups are the ids of the security groups of a new port: the ones named,
// else the SSH group, which is made if needed (not by a dry run).
func (d Deps) portGroups(ctx context.Context, plan *portPlan, dry bool, m *mutation) ([]string, error) {
	if !plan.ensureSSH {
		ids, _, err := d.attachableGroups(ctx, plan.groups)
		return ids, err
	}
	if dry {
		return nil, nil
	}
	access, err := d.Client.EnsureSSHAccess(ctx, plan.groups[0], d.Policy.SSHSources())
	if err != nil {
		return nil, err
	}
	if access.GroupCreated {
		m.did(kindSecurityGroup, access.GroupID)
	}
	return []string{access.GroupID}, nil
}

func (d Deps) createPort(ctx context.Context, req mcp.CallToolRequest, m *mutation) (*mcp.CallToolResult, error) {
	args := argsOf(req)
	if err := args.only("name", "network", "fixed_ip", "security_groups", "tags", "dry_run"); err != nil {
		return fail(ctx, err), nil
	}
	dry, err := args.flag("dry_run", false)
	if err != nil {
		return fail(ctx, err), nil
	}
	plan, err := d.parsePort(args)
	if err != nil {
		return fail(ctx, err), nil
	}
	defer d.locks.lock("port:" + plan.name)()
	port, already, err := d.ensurePort(ctx, plan, dry, m)
	if err != nil {
		return fail(ctx, err), nil
	}
	if port == nil {
		return ok(ctx, map[string]any{"dry_run": true, "would_create": map[string]any{"port": plan.name, "network": plan.network}})
	}
	return ok(ctx, portAnswer(*port, plan.network, already))
}

func (d Deps) deletePort(ctx context.Context, req mcp.CallToolRequest, m *mutation) (*mcp.CallToolResult, error) {
	args := argsOf(req)
	if err := args.only("port", "confirm_name", "dry_run"); err != nil {
		return fail(ctx, err), nil
	}
	ref, err := d.reference(args, "port", "port")
	if err != nil {
		return fail(ctx, err), nil
	}
	confirm, err := args.text("confirm_name", false)
	if err != nil {
		return fail(ctx, err), nil
	}
	dry, err := args.flag("dry_run", false)
	if err != nil {
		return fail(ctx, err), nil
	}
	list, err := d.Client.Ports(ctx)
	if err != nil {
		return fail(ctx, err), nil
	}
	p, err := findResource(d, "port", ref, list, portID, portName)
	if isNotFound(err) {
		return ok(ctx, map[string]any{"port": ref, "already_absent": true})
	}
	if err != nil {
		return fail(ctx, err), nil
	}
	defer d.locks.lock("port:" + p.ID)()
	if err := d.mayAct(d.managedPort(p), tagMark(p.Tags)); err != nil {
		return fail(ctx, err), nil
	}
	if err := d.Policy.Confirm(confirm, p.Name); err != nil {
		return fail(ctx, err), nil
	}
	if !p.Free() {
		return fail(ctx, conflictf("the port %s is bound to a device: detach it first", p.ID)), nil
	}
	if dry {
		return ok(ctx, map[string]any{"dry_run": true, "would_delete": p.ID})
	}
	if err := d.Client.DeletePort(ctx, p.ID); err != nil {
		return fail(ctx, err), nil
	}
	m.did("port", p.ID)
	return ok(ctx, map[string]any{"id": p.ID, "name": sanitizeLine(p.Name, maxName), "deleted": true})
}

// ---- volumes ------------------------------------------------------------------

type volumePlan struct {
	name, volumeType string
	sizeGB           int
	tags             map[string]string
}

// waitVolume polls a volume until done says so, within the policy's limit.
func (d Deps) waitVolume(ctx context.Context, id string, done func(devstack.Volume) bool) (*devstack.Volume, error) {
	ctx, cancel := context.WithTimeout(ctx, d.Policy.Wait(0))
	defer cancel()
	for {
		v, err := d.Client.Volume(ctx, id)
		if err != nil {
			return nil, err
		}
		if done(*v) {
			return v, nil
		}
		select {
		case <-ctx.Done():
			return v, &devstack.Error{Code: devstack.CodeTimeout, Message: "the volume " + id + " is still " + sanitizeLine(v.Status, 20)}
		case <-time.After(d.PollInterval):
		}
	}
}

// newVolume creates a volume and waits until it is available; one that fails
// is removed.
func (d Deps) newVolume(ctx context.Context, plan volumePlan, m *mutation) (*devstack.Volume, error) {
	metadata := maps.Clone(plan.tags)
	if metadata == nil {
		metadata = map[string]string{}
	}
	metadata[policy.ManagedByKey] = policy.ManagedByValue
	d.withMark(metadata)
	created, err := d.Client.CreateVolume(ctx, plan.name, plan.sizeGB, plan.volumeType, metadata)
	if err != nil {
		return nil, err
	}
	m.did("volume", created.ID)
	v, err := d.waitVolume(ctx, created.ID, func(v devstack.Volume) bool { return v.Status != "creating" && v.Status != "downloading" })
	if err == nil && v.Status != "available" {
		err = &devstack.Error{Code: devstack.CodeCloudError, Message: "the new volume went to " + sanitizeLine(v.Status, 20)}
	}
	if err != nil {
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
		defer cancel()
		if undo := d.Client.DeleteVolume(rctx, created.ID); undo != nil {
			return nil, rolledBackNote(err, nil, []string{"volume " + created.ID})
		}
		m.rolledBack = append(m.rolledBack, "volume "+plan.name)
		return nil, err
	}
	return v, nil
}

func volumeAnswer(v devstack.Volume, already bool) map[string]any {
	return map[string]any{
		"id": v.ID, "name": sanitizeLine(v.Name, maxName), "size_gb": v.SizeGB, "type": sanitizeLine(v.Type, maxName), "status": sanitizeLine(v.Status, 32),
		"already_existed": already, "untrusted": map[string]any{"tags": userTags(v.Metadata)},
	}
}

func (d Deps) createVolume(ctx context.Context, req mcp.CallToolRequest, m *mutation) (*mcp.CallToolResult, error) {
	args := argsOf(req)
	if err := args.only("name", "size_gb", "type", "tags", "dry_run"); err != nil {
		return fail(ctx, err), nil
	}
	var plan volumePlan
	name, err := args.text("name", true)
	if err != nil {
		return fail(ctx, err), nil
	}
	if plan.name, err = d.Policy.ServerName(name); err != nil {
		return fail(ctx, err), nil
	}
	if plan.sizeGB, err = args.integer("size_gb", 0); err != nil {
		return fail(ctx, err), nil
	}
	if plan.sizeGB <= 0 {
		return fail(ctx, invalidArgf("size_gb must be a positive number of GB")), nil
	}
	if plan.volumeType, err = args.text("type", false); err != nil {
		return fail(ctx, err), nil
	}
	if err := d.Policy.VolumeType(plan.volumeType); err != nil {
		return fail(ctx, err), nil
	}
	if plan.tags, err = args.strings("tags"); err != nil {
		return fail(ctx, err), nil
	}
	if err := d.Policy.Tags(plan.tags); err != nil {
		return fail(ctx, err), nil
	}
	dry, err := args.flag("dry_run", false)
	if err != nil {
		return fail(ctx, err), nil
	}
	defer d.locks.lock("volume:" + plan.name)()
	list, err := d.Client.Volumes(ctx)
	if err != nil {
		return fail(ctx, err), nil
	}
	for _, v := range list {
		if v.Name != plan.name {
			continue
		}
		if !d.managedVolume(v) || d.mayChange(v.Metadata[policy.UserKey]) != nil || v.SizeGB != plan.sizeGB || (plan.volumeType != "" && v.Type != plan.volumeType) {
			return fail(ctx, conflictf("a volume named %s already exists (%s) and it is not the one these arguments describe", plan.name, v.ID)), nil
		}
		return ok(ctx, volumeAnswer(v, true))
	}
	use, err := d.totalUsage(ctx)
	if err != nil {
		return fail(ctx, err), nil
	}
	if err := d.Policy.NewVolumes(use, 1, plan.sizeGB); err != nil {
		return fail(ctx, err), nil
	}
	if dry {
		return ok(ctx, map[string]any{"dry_run": true, "would_create": map[string]any{"volume": plan.name, "size_gb": plan.sizeGB}})
	}
	v, err := d.newVolume(ctx, plan, m)
	if err != nil {
		return fail(ctx, err), nil
	}
	return ok(ctx, volumeAnswer(*v, false))
}

// totalUsage is what this server's servers, ports and volumes use.
func (d Deps) totalUsage(ctx context.Context) (policy.Usage, error) {
	servers, err := d.Client.Servers(ctx)
	if err != nil {
		return policy.Usage{}, err
	}
	use := d.usageOf(servers)
	return use, d.resourceUsage(ctx, &use)
}

func (d Deps) deleteVolume(ctx context.Context, req mcp.CallToolRequest, m *mutation) (*mcp.CallToolResult, error) {
	args := argsOf(req)
	if err := args.only("volume", "confirm_name", "dry_run"); err != nil {
		return fail(ctx, err), nil
	}
	ref, err := d.reference(args, "volume", "volume")
	if err != nil {
		return fail(ctx, err), nil
	}
	confirm, err := args.text("confirm_name", false)
	if err != nil {
		return fail(ctx, err), nil
	}
	dry, err := args.flag("dry_run", false)
	if err != nil {
		return fail(ctx, err), nil
	}
	list, err := d.Client.Volumes(ctx)
	if err != nil {
		return fail(ctx, err), nil
	}
	v, err := findResource(d, "volume", ref, list, volumeID, volName)
	if isNotFound(err) {
		return ok(ctx, map[string]any{"volume": ref, "already_absent": true})
	}
	if err != nil {
		return fail(ctx, err), nil
	}
	defer d.locks.lock("volume:" + v.ID)()
	if err := d.mayAct(d.managedVolume(v), v.Metadata[policy.UserKey]); err != nil {
		return fail(ctx, err), nil
	}
	if err := d.Policy.Confirm(confirm, v.Name); err != nil {
		return fail(ctx, err), nil
	}
	if v.Attached > 0 || (v.Status != "available" && v.Status != "error") {
		return fail(ctx, conflictf("the volume %s is %s: only an unattached one can be deleted", v.ID, sanitizeLine(v.Status, 20))), nil
	}
	if dry {
		return ok(ctx, map[string]any{"dry_run": true, "would_delete": v.ID})
	}
	if err := d.Client.DeleteVolume(ctx, v.ID); err != nil {
		return fail(ctx, err), nil
	}
	m.did("volume", v.ID)
	return ok(ctx, map[string]any{"id": v.ID, "name": sanitizeLine(v.Name, maxName), "deleted": true})
}

// ---- tags ---------------------------------------------------------------------

// tagged is a resource whose tags are changed.
type tagged struct {
	id, name string
	managed  bool
	owner    string
	tags     map[string]string
	apply    func(ctx context.Context, set map[string]string, remove []string) error
}

func (d Deps) findTagged(ctx context.Context, kind, ref string) (*tagged, error) {
	switch kind {
	case "server":
		return d.taggedServer(ctx, ref)
	case "volume":
		return d.taggedVolume(ctx, ref)
	case "port":
		return d.taggedPort(ctx, ref)
	}
	return nil, invalidArgf("the kind must be server, port or volume")
}

func (d Deps) taggedServer(ctx context.Context, ref string) (*tagged, error) {
	s, err := d.findServer(ctx, ref)
	if err != nil {
		return nil, err
	}
	return &tagged{s.ID, s.Name, d.managed(*s), s.Metadata[policy.UserKey], s.Metadata, func(ctx context.Context, set map[string]string, remove []string) error {
		return d.Client.ChangeServerMetadata(ctx, s.ID, set, remove)
	}}, nil
}

func (d Deps) taggedVolume(ctx context.Context, ref string) (*tagged, error) {
	list, err := d.Client.Volumes(ctx)
	if err != nil {
		return nil, err
	}
	v, err := findResource(d, "volume", ref, list, volumeID, volName)
	if err != nil {
		return nil, err
	}
	return &tagged{v.ID, v.Name, d.managedVolume(v), v.Metadata[policy.UserKey], v.Metadata, func(ctx context.Context, set map[string]string, remove []string) error {
		all := maps.Clone(v.Metadata)
		if all == nil {
			all = map[string]string{}
		}
		for _, k := range remove {
			delete(all, k)
		}
		maps.Copy(all, set)
		return d.Client.SetVolumeMetadata(ctx, v.ID, all)
	}}, nil
}

func (d Deps) taggedPort(ctx context.Context, ref string) (*tagged, error) {
	list, err := d.Client.Ports(ctx)
	if err != nil {
		return nil, err
	}
	p, err := findResource(d, "port", ref, list, portID, portName)
	if err != nil {
		return nil, err
	}
	return &tagged{p.ID, p.Name, d.managedPort(p), tagMark(p.Tags), portMetadata(p.Tags), func(ctx context.Context, set map[string]string, remove []string) error {
		add, drop := portTagChanges(p.Tags, set, remove)
		return d.Client.ChangePortTags(ctx, p.ID, add, drop)
	}}, nil
}

// portTagChanges are the "key=value" tags of a port to add and to drop, to set
// and remove the keys asked for.
func portTagChanges(tags []string, set map[string]string, remove []string) (add, drop []string) {
	for _, tag := range tags {
		k, v, _ := strings.Cut(tag, "=")
		if newValue, replaced := set[k]; slices.Contains(remove, k) || (replaced && newValue != v) {
			drop = append(drop, tag)
		}
	}
	for k, v := range set {
		if !slices.Contains(tags, k+"="+v) {
			add = append(add, k+"="+v)
		}
	}
	sort.Strings(add)
	return add, drop
}

func (d Deps) tagResource(ctx context.Context, req mcp.CallToolRequest, m *mutation) (*mcp.CallToolResult, error) {
	args := argsOf(req)
	if err := args.only("kind", "resource", "set", "remove", "dry_run"); err != nil {
		return fail(ctx, err), nil
	}
	kind, err := args.text("kind", true)
	if err != nil {
		return fail(ctx, err), nil
	}
	ref, err := d.reference(args, "resource", "resource")
	if err != nil {
		return fail(ctx, err), nil
	}
	set, err := args.strings("set")
	if err != nil {
		return fail(ctx, err), nil
	}
	remove, err := args.stringList("remove")
	if err != nil {
		return fail(ctx, err), nil
	}
	dry, err := args.flag("dry_run", false)
	if err != nil {
		return fail(ctx, err), nil
	}
	if len(set)+len(remove) == 0 {
		return fail(ctx, invalidArgf("give tags to set or keys to remove")), nil
	}
	if err := d.Policy.Tags(set); err != nil {
		return fail(ctx, err), nil
	}
	for _, key := range remove {
		if err := d.Policy.TagKey(key); err != nil {
			return fail(ctx, err), nil
		}
		if _, both := set[key]; both {
			return fail(ctx, invalidArgf("the tag %q is both set and removed", sanitizeLine(key, 64))), nil
		}
	}
	defer d.locks.lock("tags:" + kind + ":" + ref)()
	r, err := d.findTagged(ctx, kind, ref)
	if err != nil {
		return fail(ctx, err), nil
	}
	if err := d.mayAct(r.managed, r.owner); err != nil {
		return fail(ctx, err), nil
	}
	result := userTags(r.tags)
	before := maps.Clone(result)
	for _, k := range remove {
		delete(result, k)
	}
	maps.Copy(result, set)
	if len(result) > policy.MaxTags {
		return fail(ctx, invalidArgf("a resource holds at most %d tags", policy.MaxTags)), nil
	}
	answer := map[string]any{"kind": kind, "id": r.id, "changed": !maps.Equal(before, result), "untrusted": map[string]any{"tags": result}}
	if dry || maps.Equal(before, result) {
		answer["dry_run"] = dry
		return ok(ctx, answer)
	}
	if err := r.apply(ctx, set, remove); err != nil {
		return fail(ctx, err), nil
	}
	m.did(kind, r.id)
	return ok(ctx, answer)
}
