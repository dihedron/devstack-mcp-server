package tools

import (
	"context"
	"github.com/dihedron/devstack-mcp-server/internal/policy"
	"strings"
	"time"

	"github.com/dihedron/devstack-mcp-server/internal/devstack"
	"github.com/mark3labs/mcp-go/mcp"
)

// Bounds of the console log tool.
const (
	defaultConsoleLines = 50
	maxConsoleLines     = 500
)

// read is the entry of a read-only tool.
func read(tool mcp.Tool, h handler) entry { return entry{tool: tool, handler: h} }

func (d Deps) readTools() []entry {
	return []entry{
		read(readOnly("list_images", "Lists the images the policy lets you boot, with the login name of each when it is known.",
			mcp.WithString("name", mcp.Description("Only the image with this exact name."))), d.listImages),
		read(readOnly("list_flavors", "Lists the flavors (sizes) the policy lets you use: vCPUs, RAM and disk."), d.listFlavors),
		read(readOnly("list_networks", "Lists the networks the policy lets you attach to, with the CIDRs of their subnets and whether they are external."), d.listNetworks),
		read(readOnly("list_keypairs", "Lists the key pairs of the project: name, type and fingerprint, never the key; 'managed' says whether this server created it."), d.listKeypairs),
		read(readOnly("list_servers", "Lists servers. By default only those this server created; "+untrustedNote,
			mcp.WithBoolean("managed_only", mcp.Description("Only the servers this server created (default true).")),
			mcp.WithString("status", mcp.Description("Only the servers in this status, such as ACTIVE, BUILD, SHUTOFF or ERROR.")),
			mcp.WithString("tag", mcp.Description("Only the servers with this tag: 'key' or 'key=value'."))), d.listServers),
		read(readOnly("get_server", "Describes one server by name or id: status, addresses, floating IP, flavor, image, key pair, security groups. "+untrustedNote,
			mcp.WithString("server", mcp.Required(), mcp.Description("The name (with or without the policy's prefix) or the id of the server."))), d.getServer),
		read(readOnly("get_console_log", "Returns the last lines of a server's console, to see why it does not boot or answer. "+untrustedNote,
			mcp.WithString("server", mcp.Required(), mcp.Description("The name or the id of the server.")),
			mcp.WithNumber("lines", mcp.Description("How many lines from the end (default 50, at most 500)."))), d.getConsoleLog),
		read(readOnly("get_quota", "Returns the cloud's limits for the project and the limits of the policy, each with what is used."), d.getQuota),
		read(readOnly("get_ansible_inventory", "Returns an Ansible inventory of the servers this server created: address, login name and, for key pairs it generated, the private key file.",
			mcp.WithString("format", mcp.Enum("yaml", "ini"), mcp.Description("yaml (default) or ini."))), d.getInventory),
	}
}

// ---- lists ------------------------------------------------------------------

func (d Deps) listImages(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := argsOf(req)
	if err := args.only("name"); err != nil {
		return fail(ctx, err), nil
	}
	name, err := args.text("name", false)
	if err != nil {
		return fail(ctx, err), nil
	}
	images, err := d.Client.Images(ctx)
	if err != nil {
		return fail(ctx, err), nil
	}
	type view struct {
		Name      string `json:"name"`
		ID        string `json:"id"`
		Status    string `json:"status"`
		MinDiskGB int    `json:"min_disk_gb"`
		MinRAMMB  int    `json:"min_ram_mb"`
		SSHUser   string `json:"ssh_user,omitempty"`
	}
	out := []view{}
	for _, i := range images {
		if !d.Policy.AllowsImage(i.Name) || (name != "" && i.Name != name) {
			continue
		}
		out = append(out, view{sanitizeLine(i.Name, maxName), i.ID, sanitizeLine(i.Status, 32), i.MinDiskGB, i.MinRAMMB, d.sshUser(i.Name, i.AdminUser)})
	}
	return ok(ctx, map[string]any{"images": out})
}

func (d Deps) listFlavors(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	if err := argsOf(req).only(); err != nil {
		return fail(ctx, err), nil
	}
	flavors, err := d.Client.Flavors(ctx)
	if err != nil {
		return fail(ctx, err), nil
	}
	type view struct {
		Name   string `json:"name"`
		ID     string `json:"id"`
		VCPUs  int    `json:"vcpus"`
		RAMMB  int    `json:"ram_mb"`
		DiskGB int    `json:"disk_gb"`
	}
	out := []view{}
	for _, f := range flavors {
		if d.Policy.AllowsFlavor(f.Name) {
			out = append(out, view{sanitizeLine(f.Name, maxName), f.ID, f.VCPUs, f.RAMMB, f.DiskGB})
		}
	}
	return ok(ctx, map[string]any{"flavors": out})
}

func (d Deps) listNetworks(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	if err := argsOf(req).only(); err != nil {
		return fail(ctx, err), nil
	}
	networks, err := d.Client.Networks(ctx)
	if err != nil {
		return fail(ctx, err), nil
	}
	type view struct {
		Name     string   `json:"name"`
		ID       string   `json:"id"`
		External bool     `json:"external"`
		Subnets  []string `json:"subnets"`
	}
	out := []view{}
	for _, n := range networks {
		if d.Policy.AllowsNetwork(n.Name) {
			subnets := []string{}
			for _, cidr := range n.CIDRs {
				subnets = append(subnets, sanitizeLine(cidr, 64))
			}
			out = append(out, view{sanitizeLine(n.Name, maxName), n.ID, n.External, subnets})
		}
	}
	return ok(ctx, map[string]any{"networks": out})
}

func (d Deps) listKeypairs(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	if err := argsOf(req).only(); err != nil {
		return fail(ctx, err), nil
	}
	keypairs, err := d.Client.Keypairs(ctx)
	if err != nil {
		return fail(ctx, err), nil
	}
	type view struct {
		Name        string `json:"name"`
		Type        string `json:"type"`
		Fingerprint string `json:"fingerprint"`
		Managed     bool   `json:"managed"`
	}
	out := []view{}
	for _, k := range keypairs {
		out = append(out, view{sanitizeLine(k.Name, maxName), sanitizeLine(k.Type, 32), sanitizeLine(k.Fingerprint, 128), d.Policy.IsManagedName(k.Name)})
	}
	return ok(ctx, map[string]any{"keypairs": out})
}

// ---- servers ----------------------------------------------------------------

// serverView is how a server is shown. Names are sanitised; the text that other
// users of the cloud can put in a server (fault, metadata) is not here but under
// "untrusted".
type serverView struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Status         string   `json:"status"`
	Addresses      []string `json:"addresses"`
	FloatingIP     string   `json:"floating_ip,omitempty"`
	Flavor         string   `json:"flavor,omitempty"`
	Image          string   `json:"image,omitempty"`
	KeyName        string   `json:"key_name,omitempty"`
	Created        string   `json:"created,omitempty"`
	Managed        bool     `json:"managed"`
	Owner          string   `json:"owner"`
	SecurityGroups []string `json:"security_groups,omitempty"`
	// Untrusted holds the tags, which others can write.
	Untrusted map[string]any `json:"untrusted,omitempty"`
}

func (d Deps) view(s devstack.Server, detailed bool) serverView {
	v := serverView{
		ID: sanitizeLine(s.ID, 64), Name: sanitizeLine(s.Name, maxName), Status: sanitizeLine(s.Status, 32),
		Addresses: []string{}, Flavor: sanitizeLine(s.FlavorName, maxName), Image: sanitizeLine(s.ImageName, maxName),
		KeyName: sanitizeLine(s.KeyName, maxName), Managed: d.managed(s), Owner: d.ownerOf(s.Metadata[policy.UserKey]),
	}
	if !s.Created.IsZero() {
		v.Created = s.Created.UTC().Format(time.RFC3339)
	}
	for _, a := range s.Addresses {
		v.Addresses = append(v.Addresses, sanitizeLine(a.Addr, 64))
		if a.Floating && v.FloatingIP == "" {
			v.FloatingIP = sanitizeLine(a.Addr, 64)
		}
	}
	if tags := userTags(s.Metadata); len(tags) > 0 {
		v.Untrusted = map[string]any{"tags": tags}
	}
	if detailed {
		for _, g := range s.SecurityGroups {
			v.SecurityGroups = append(v.SecurityGroups, sanitizeLine(g, maxName))
		}
	}
	return v
}

func (d Deps) listServers(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := argsOf(req)
	if err := args.only("managed_only", "status", "tag"); err != nil {
		return fail(ctx, err), nil
	}
	managedOnly, err := args.flag("managed_only", true)
	if err != nil {
		return fail(ctx, err), nil
	}
	status, err := args.text("status", false)
	if err != nil {
		return fail(ctx, err), nil
	}
	tag, err := args.text("tag", false)
	if err != nil {
		return fail(ctx, err), nil
	}
	servers, err := d.Client.Servers(ctx)
	if err != nil {
		return fail(ctx, err), nil
	}
	out := []serverView{}
	for _, s := range servers {
		if (managedOnly && !d.managed(s)) || (status != "" && !strings.EqualFold(s.Status, status)) || !hasTag(s.Metadata, tag) {
			continue
		}
		out = append(out, d.view(s, false))
	}
	return ok(ctx, map[string]any{"servers": out})
}

// findServer resolves what the agent calls a server: an id, a name, or a name
// without the prefix the policy puts in front.
func (d Deps) findServer(ctx context.Context, ref string) (*devstack.Server, error) {
	server, err := d.Client.FindServer(ctx, ref)
	if cloudErr, isCloud := err.(*devstack.Error); isCloud && cloudErr.Code == devstack.CodeNotFound {
		if prefixed, nameErr := d.Policy.ServerName(strings.TrimSpace(ref)); nameErr == nil && prefixed != strings.TrimSpace(ref) {
			if found, retryErr := d.Client.FindServer(ctx, prefixed); retryErr == nil {
				return found, nil
			}
		}
	}
	return server, err
}

func (d Deps) getServer(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := argsOf(req)
	if err := args.only("server"); err != nil {
		return fail(ctx, err), nil
	}
	ref, err := args.text("server", true)
	if err != nil {
		return fail(ctx, err), nil
	}
	server, err := d.findServer(ctx, ref)
	if err != nil {
		return fail(ctx, err), nil
	}
	answer := map[string]any{"server": d.view(*server, true)}
	if d.managed(*server) {
		networks, err := d.Client.Networks(ctx)
		if err != nil {
			return fail(ctx, err), nil
		}
		ports, volumes, warnings := d.attachmentsAnswer(ctx, *server, networks)
		if len(ports) > 0 {
			answer["ports"] = ports
		}
		if len(volumes) > 0 {
			answer["volumes"] = volumes
		}
		if len(warnings) > 0 {
			answer["warnings"] = warnings
		}
	}
	untrusted := map[string]any{}
	if server.Fault != "" {
		untrusted["fault"] = sanitizeLine(server.Fault, 300)
	}
	if len(server.Metadata) > 0 {
		metadata := map[string]string{}
		for k, v := range server.Metadata {
			metadata[sanitizeLine(k, 64)] = sanitizeLine(v, 255)
		}
		untrusted["metadata"] = metadata
	}
	if len(untrusted) > 0 {
		answer["untrusted"] = untrusted
		answer["note"] = untrustedNote
	}
	return ok(ctx, answer)
}

func (d Deps) getConsoleLog(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := argsOf(req)
	if err := args.only("server", "lines"); err != nil {
		return fail(ctx, err), nil
	}
	ref, err := args.text("server", true)
	if err != nil {
		return fail(ctx, err), nil
	}
	lines, err := args.integer("lines", defaultConsoleLines)
	if err != nil {
		return fail(ctx, err), nil
	}
	if lines < 1 {
		return fail(ctx, invalidArgf("the argument %q must be at least 1", "lines")), nil
	}
	capped := lines > maxConsoleLines
	lines = min(lines, maxConsoleLines)

	server, err := d.findServer(ctx, ref)
	if err != nil {
		return fail(ctx, err), nil
	}
	log, err := d.Client.ConsoleLog(ctx, server.ID, lines)
	if err != nil {
		return fail(ctx, err), nil
	}
	text := sanitizeText(log, lines, maxConsoleBytes)
	count := 0
	if text != "" {
		count = strings.Count(text, "\n") + 1
	}
	return ok(ctx, struct {
		Server    string            `json:"server"`
		Lines     int               `json:"lines"`
		Capped    bool              `json:"capped,omitempty"`
		Untrusted map[string]string `json:"untrusted"`
		Note      string            `json:"note"`
	}{sanitizeLine(server.Name, maxName), count, capped, map[string]string{"console_log": text}, untrustedNote})
}

// ---- quota --------------------------------------------------------------------

type quotaView struct {
	Used int  `json:"used"`
	Max  *int `json:"max"` // null: no limit
}

// cloudLimit is a quota of the cloud: negative means no limit, zero means none
// may be used.
func cloudLimit(used, max int) quotaView {
	if max < 0 {
		return quotaView{Used: used}
	}
	return quotaView{Used: used, Max: &max}
}

// policyLimit is a limit of the policy: zero means no limit.
func policyLimit(used, max int) quotaView {
	if max <= 0 {
		return quotaView{Used: used}
	}
	return quotaView{Used: used, Max: &max}
}

func (d Deps) getQuota(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	if err := argsOf(req).only(); err != nil {
		return fail(ctx, err), nil
	}
	limits, err := d.Client.Limits(ctx)
	if err != nil {
		return fail(ctx, err), nil
	}
	servers, err := d.Client.Servers(ctx)
	if err != nil {
		return fail(ctx, err), nil
	}
	use := d.usageOf(servers)
	pol := d.Config.Policy
	attachedPorts, attachedVolumes := d.attachedCounts(servers)
	// the cloud reports an unlimited quota as -1
	return ok(ctx, map[string]any{
		"cloud": map[string]quotaView{
			"instances":    cloudLimit(limits.Instances.Used, limits.Instances.Max),
			"cores":        cloudLimit(limits.Cores.Used, limits.Cores.Max),
			"ram_mb":       cloudLimit(limits.RAMMB.Used, limits.RAMMB.Max),
			"floating_ips": cloudLimit(limits.FloatingIPs.Used, limits.FloatingIPs.Max),
		},
		"policy": map[string]quotaView{
			"servers":   policyLimit(use.Servers, pol.MaxServers),
			"vcpus":     policyLimit(use.VCPUs, pol.MaxVCPUs),
			"ram_mb":    policyLimit(use.RAMMB, pol.MaxRAMMB),
			"volume_gb": policyLimit(use.VolumeGB, pol.MaxVolumeGB),
		},
		// existing resources the managed servers hold: not counted in the limits above
		"attached_existing": map[string]int{"ports": attachedPorts, "volumes": attachedVolumes},
	})
}

// hasTag reports whether metadata matches a filter "key" or "key=value"; an
// empty filter matches all.
func hasTag(metadata map[string]string, filter string) bool {
	if filter == "" {
		return true
	}
	key, value, exact := strings.Cut(filter, "=")
	got, found := metadata[key]
	return found && (!exact || got == value)
}
