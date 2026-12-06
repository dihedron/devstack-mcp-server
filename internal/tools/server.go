package tools

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/dihedron/devstack-mcp-server/internal/cloudinit"
	"github.com/dihedron/devstack-mcp-server/internal/config"
	"github.com/dihedron/devstack-mcp-server/internal/devstack"
	"github.com/dihedron/devstack-mcp-server/internal/keys"
	"github.com/dihedron/devstack-mcp-server/internal/policy"
	"github.com/mark3labs/mcp-go/mcp"
)

// rollbackTimeout bounds the undoing of a failed call; it runs on a context
// of its own so that a cancelled call still cleans up after itself.
const rollbackTimeout = 60 * time.Second

func (d Deps) waitTimeout() time.Duration { return d.Policy.Wait(0) + 30*time.Second }

// longTimeout bounds the calls that wait several times: create and delete.
func (d Deps) longTimeout() time.Duration { return 3*d.Policy.Wait(0) + rollbackTimeout }

func (d Deps) serverTools() []entry {
	wait := mcp.WithBoolean("wait", mcp.Description("Wait until the server has reached its state (default true), up to the policy's limit."))
	server := mcp.WithString("server", mcp.Required(), mcp.Description("The name (with or without the policy's prefix) or the id of a server this server created."))
	create := mutatingTool("create_server",
		"Creates a VM and the way to log into it: a key pair (an existing one, an imported public key, or one generated here), an SSH-only security group, the server and, if asked, a floating IP. Everything is checked against the policy and the quotas first; if a step fails, what this call created is removed. Returns the address, the login name, the ssh command and an Ansible inventory entry.",
		false, true,
		mcp.WithString("name", mcp.Required(), mcp.Description("The name of the server: lower case letters, digits and '-'. The policy's prefix is put in front.")),
		mcp.WithString("image", mcp.Description("The name of the image (default from the policy file).")),
		mcp.WithString("flavor", mcp.Description("The name of the flavor (default from the policy file).")),
		mcp.WithString("network", mcp.Description("The name of the network (default from the policy file).")),
		mcp.WithObject("key", mcp.Required(), mcp.Description(`How you will log in. Exactly one of {"existing": "<key pair name>"}, {"import": {"name": "...", "public_key": "ssh-ed25519 ..."}} or {"generate": {"name": "...", "type": "ed25519"}}.`)),
		mcp.WithArray("security_groups", mcp.WithStringItems(), mcp.Description("Up to 5 security groups for the new port, besides the SSH group it always gets: groups made with create_security_group or allowed by the policy (see list_security_groups).")),
		mcp.WithString("ssh_source_cidr", mcp.Description("Open SSH to this CIDR only (inside the policy's allowed sources).")),
		mcp.WithBoolean("floating_ip", mcp.Description("Give the server a floating IP (needs the policy's permission and wait).")),
		mcp.WithNumber("volume_gb", mcp.Description("Boot from a new volume of this many GB, deleted with the server.")),
		mcp.WithString("user_data", mcp.Description("cloud-init user data; refused unless the policy allows it.")),
		mcp.WithObject("tags", mcp.Description("Up to 10 key: value tags; 'managed-by' and keys starting with 'mcp-' are reserved.")),
		wait)
	// the arguments of the existing resources are offered only when the policy allows them
	if d.Policy.Enabled(config.FeatureServerExistingPorts) || d.Policy.Enabled(config.FeaturePortCreate) {
		mcp.WithArray("ports", mcp.WithStringItems(), mcp.Description("Existing free network ports to boot the server on, by id or name (see list_ports). The ports are attached as they are. Without 'network', no new port is made."))(&create)
	}
	if d.Policy.Enabled(config.FeatureServerExistingVolumes) || d.Policy.Enabled(config.FeatureVolumeCreate) {
		mcp.WithArray("volumes", mcp.Items(map[string]any{"type": "object", "properties": map[string]any{
			"volume": map[string]any{"type": "string"}, "size_gb": map[string]any{"type": "integer"}, "type": map[string]any{"type": "string"},
			"mount_point": map[string]any{"type": "string"}, "filesystem": map[string]any{"type": "string", "enum": cloudinit.Filesystems},
		}, "additionalProperties": false}), mcp.Description(`Data disks, in order. Each is {"volume": "<id or name>"} for an existing one (see list_volumes; it stays when the server is deleted) or {"size_gb": 10, "type": "..."} for a new one (deleted with the server unless kept). Add "mount_point" to have it mounted at first boot (a blank volume gets a filesystem, one with data is never formatted).`))(&create)
	}
	var tools []entry
	offer := func(feature string, e entry) {
		if d.Policy.Enabled(feature) {
			tools = append(tools, e)
		}
	}
	offer(config.FeatureServerCreate, entry{tool: create, handler: d.mutate("create_server", d.createServer), timeout: d.longTimeout()})
	tools = append(tools, d.lifecycleTools(server, wait)...)
	if d.Policy.Enabled(config.FeatureServerDelete) {
		tools = append(tools, entry{tool: mutatingTool("delete_server",
			"Deletes a server this server created, by default with its floating IP and the ports and volumes made for it (and their data). Ports and volumes that existed before are never deleted. If something is to be kept or released, the server is stopped and it is detached first. confirm_name must repeat the server's name. A server that is already gone is a success.",
			true, true, server,
			mcp.WithString("confirm_name", mcp.Required(), mcp.Description("The exact name of the server, to confirm.")),
			mcp.WithBoolean("delete_floating_ip", mcp.Description("Release the floating IP this server allocated for it (default true).")),
			mcp.WithBoolean("delete_keypair", mcp.Description("Also delete its key pair if this server created it and no other server uses it (default false).")),
			mcp.WithBoolean("keep_ports", mcp.Description("Keep the ports made for this server (default false).")),
			mcp.WithBoolean("keep_volumes", mcp.Description("Keep the volumes made for this server, with their data (default false)."))),
			handler: d.mutate("delete_server", d.deleteServer), timeout: d.longTimeout()})
	}
	if d.Policy.Enabled(config.FeatureServerFloatingIP) {
		tools = append(tools,
			entry{tool: mutatingTool("attach_floating_ip", "Gives a server this server created a floating IP.", false, true, server),
				handler: d.mutate("attach_floating_ip", d.attachFloatingIP)},
			entry{tool: mutatingTool("detach_floating_ip", "Takes the floating IP off a server this server created; the address is released only if this server allocated it.", true, true, server),
				handler: d.mutate("detach_floating_ip", d.detachFloatingIP)})
	}
	return tools
}

// ---- create_server --------------------------------------------------------------

type keyPlan struct {
	mode   string // existing, import or generate
	name   string // existing: as given; import and generate: with the prefix
	typ    keys.Type
	public *keys.PublicKey
}

type createPlan struct {
	name, image, flavor, network string
	// portRefs and volumeRefs are the existing ports and volumes the agent named.
	portRefs, volumeRefs []string
	// volumes are all the data disks, existing and new, in order.
	volumes []volumeSpec
	// freshNIC says that a new port is made, on network.
	freshNIC bool
	key      keyPlan
	// sshGroup is the policy's SSH group, empty if no new port is made; groups
	// are the others the agent named for it.
	sshGroup  string
	groups    []string
	sources   []netip.Prefix
	floating  bool
	volumeGB  int
	userData  string
	metadata  map[string]string
	wait, dry bool
}

// defaultOr is the agent's value, else the configured default.
func defaultOr(given, def, what, setting string) (string, error) {
	switch {
	case given != "":
		return given, nil
	case def != "":
		return def, nil
	}
	return "", invalidArgf("no %s was given and none is configured (defaults.%s)", what, setting)
}

// parseCreate reads and checks the arguments against the policy, without
// touching the cloud.
func (d Deps) parseCreate(args arguments) (*createPlan, error) {
	if err := args.only("name", "image", "flavor", "network", "key", "security_groups", "ssh_source_cidr", "floating_ip", "volume_gb", "user_data", "tags", "ports", "volumes", "wait", "dry_run"); err != nil {
		return nil, err
	}
	var plan createPlan
	name, err := args.text("name", true)
	if err != nil {
		return nil, err
	}
	if plan.name, err = d.Policy.ServerName(name); err != nil {
		return nil, err
	}
	// the order matters: it decides which of several errors is reported
	for _, parse := range []func(arguments, *createPlan) error{
		d.parseDisks, d.parsePlacement, d.parseLogin, d.parseAccess, d.parseExtras, d.parseRun,
	} {
		if err := parse(args, &plan); err != nil {
			return nil, err
		}
	}
	return &plan, nil
}

// parseDisks reads the existing ports and the data volumes.
func (d Deps) parseDisks(args arguments, plan *createPlan) (err error) {
	if plan.portRefs, err = d.parseRefs(args, "ports", "port", d.eitherFeature(config.FeatureServerExistingPorts, config.FeaturePortCreate)); err != nil {
		return err
	}
	if plan.volumes, err = d.parseVolumes(args); err != nil {
		return err
	}
	for _, v := range plan.volumes {
		if v.ref != "" {
			plan.volumeRefs = append(plan.volumeRefs, v.ref)
		}
	}
	return nil
}

// parsePlacement reads the image, the flavor and the network.
func (d Deps) parsePlacement(args arguments, plan *createPlan) error {
	for _, f := range []struct {
		key, def string
		into     *string
		check    func(string) error
	}{
		{"image", d.Config.Defaults.Image, &plan.image, d.Policy.Image},
		{"flavor", d.Config.Defaults.Flavor, &plan.flavor, d.Policy.Flavor},
		{"network", d.Config.Defaults.Network, &plan.network, d.Policy.Network},
	} {
		given, err := args.text(f.key, false)
		if err != nil {
			return err
		}
		if f.key == "network" && given == "" && len(plan.portRefs) > 0 {
			continue // the existing ports are the NICs: no new port from the default network
		}
		if *f.into, err = defaultOr(given, f.def, f.key, f.key); err != nil {
			return err
		}
		if err := f.check(*f.into); err != nil {
			return err
		}
	}
	plan.freshNIC = plan.network != ""
	nics := len(plan.portRefs)
	if plan.freshNIC {
		nics++
	}
	return d.Policy.Attachments(nics, len(plan.volumes))
}

func (d Deps) parseLogin(args arguments, plan *createPlan) (err error) {
	plan.key, err = d.parseKey(args)
	return err
}

// parseAccess reads which security groups the new port gets and from where SSH
// is opened.
func (d Deps) parseAccess(args arguments, plan *createPlan) (err error) {
	if plan.groups, err = args.stringList("security_groups"); err != nil {
		return err
	}
	if len(plan.groups) > maxServerGroups {
		return invalidArgf("a server gets at most %d security groups", maxServerGroups)
	}
	cidr, err := args.text("ssh_source_cidr", false)
	if err != nil {
		return err
	}
	if !plan.freshNIC {
		// only existing ports: their security groups are theirs, none is made
		if len(plan.groups) > 0 {
			return invalidArgf("security_groups apply to a new port: the existing ports keep their own (give 'network' for a new one)")
		}
		if cidr != "" {
			_, err = d.Policy.SSHSource(cidr)
		}
		return err
	}
	if plan.sshGroup = d.Config.Defaults.SecurityGroup; plan.sshGroup == "" {
		return invalidArgf("no SSH security group is configured (defaults.security_group)")
	}
	plan.sources, err = d.sshSources(cidr)
	return err
}

// sshSources is the CIDR the agent asked for, else those of the policy.
func (d Deps) sshSources(cidr string) ([]netip.Prefix, error) {
	if cidr != "" {
		prefix, err := d.Policy.SSHSource(cidr)
		if err != nil {
			return nil, err
		}
		return []netip.Prefix{prefix}, nil
	}
	sources := d.Policy.SSHSources()
	if len(sources) == 0 {
		return nil, &policy.Error{Code: policy.CodeDenied, Rule: "ssh_source_cidrs", Message: "no source is configured for SSH rules"}
	}
	return sources, nil
}

// parseExtras reads the floating IP, the boot volume, the user data and the
// tags.
func (d Deps) parseExtras(args arguments, plan *createPlan) (err error) {
	if plan.floating, err = args.flag("floating_ip", false); err != nil {
		return err
	}
	if plan.floating {
		if err := d.Policy.Require(config.FeatureServerFloatingIP); err != nil {
			return err
		}
		if d.Config.Defaults.FloatingIPNetwork == "" {
			return invalidArgf("no floating IP network is configured (defaults.floating_ip_network)")
		}
	}
	if plan.volumeGB, err = args.integer("volume_gb", 0); err != nil {
		return err
	}
	if plan.volumeGB < 0 {
		return invalidArgf("volume_gb must not be negative")
	}
	if err := d.parseUserData(args, plan); err != nil {
		return err
	}
	if plan.metadata, err = args.strings("tags"); err != nil {
		return err
	}
	return d.Policy.Tags(plan.metadata)
}

func (d Deps) parseUserData(args arguments, plan *createPlan) (err error) {
	if plan.userData, err = args.text("user_data", false); err != nil {
		return err
	}
	if args["user_data"] == nil {
		return nil
	}
	if err := d.Policy.UserData(plan.userData); err != nil {
		return err
	}
	if slices.ContainsFunc(plan.volumes, func(v volumeSpec) bool { return v.mount != "" }) {
		return invalidArgf("mount_point and user_data cannot be combined: the mounts are done by user data this server writes")
	}
	return nil
}

// parseRun reads how the call is to be carried out.
func (d Deps) parseRun(args arguments, plan *createPlan) (err error) {
	if plan.wait, err = args.flag("wait", true); err != nil {
		return err
	}
	if plan.floating && !plan.wait {
		return invalidArgf("floating_ip needs wait: true (the address goes on the server's port, which exists once it is built); use attach_floating_ip afterwards")
	}
	plan.dry, err = args.flag("dry_run", false)
	return err
}

// parseKey reads the key argument: exactly one of the three ways of giving the
// user a way in.
func (d Deps) parseKey(args arguments) (keyPlan, error) {
	object, err := args.object("key")
	if err != nil {
		return keyPlan{}, err
	}
	if len(object) == 1 {
		for mode, value := range object {
			switch mode {
			case "existing":
				name, isText := value.(string)
				if !isText || strings.TrimSpace(name) == "" {
					return keyPlan{}, invalidArgf(`key.existing must be the name of a key pair`)
				}
				return keyPlan{mode: mode, name: name}, nil
			case "import":
				return d.parseImportKey(value)
			case "generate":
				return d.parseGenerateKey(value)
			}
		}
	}
	return keyPlan{}, invalidArgf(`key must hold exactly one of "existing", "import" and "generate"`)
}

func (d Deps) parseImportKey(value any) (keyPlan, error) {
	if err := d.Policy.Require(config.FeatureKeypairImport); err != nil {
		return keyPlan{}, err
	}
	inner, isObject := value.(map[string]any)
	if !isObject {
		return keyPlan{}, invalidArgf(`key.import must be an object with name and public_key`)
	}
	fields := sub(inner)
	if err := fields.only("name", "public_key"); err != nil {
		return keyPlan{}, err
	}
	name, err := fields.text("name", true)
	if err != nil {
		return keyPlan{}, err
	}
	text, err := fields.text("public_key", true)
	if err != nil {
		return keyPlan{}, err
	}
	full, err := d.Policy.KeypairName(name)
	if err != nil {
		return keyPlan{}, err
	}
	public, err := keys.ParsePublicKey(text)
	if err != nil {
		return keyPlan{}, invalidArgf("%s", err.Error())
	}
	return keyPlan{mode: "import", name: full, public: public}, nil
}

func (d Deps) parseGenerateKey(value any) (keyPlan, error) {
	if d.CallerUID != nil {
		return keyPlan{}, notAsService("key.generate")
	}
	if err := d.Policy.Require(config.FeatureKeypairCreate); err != nil {
		return keyPlan{}, err
	}
	inner, isObject := value.(map[string]any)
	if !isObject {
		return keyPlan{}, invalidArgf(`key.generate must be an object with name and optionally type`)
	}
	fields := sub(inner)
	if err := fields.only("name", "type"); err != nil {
		return keyPlan{}, err
	}
	name, err := fields.text("name", true)
	if err != nil {
		return keyPlan{}, err
	}
	kind, err := fields.text("type", false)
	if err != nil {
		return keyPlan{}, err
	}
	typ := keys.Ed25519
	switch kind {
	case "", "ed25519":
	case "rsa-4096":
		typ = keys.RSA4096
	default:
		return keyPlan{}, invalidArgf("the key type must be ed25519 or rsa-4096")
	}
	full, err := d.Policy.KeypairName(name)
	if err != nil {
		return keyPlan{}, err
	}
	return keyPlan{mode: "generate", name: full, typ: typ}, nil
}

// resolved is what the cloud says about a plan.
type resolved struct {
	image    devstack.Image
	flavor   devstack.Flavor
	network  devstack.Network
	floatNet devstack.Network
	servers  []devstack.Server
	ports    []devstack.Port
	volumes  []devstack.Volume
	networks []devstack.Network
	keyName  string
	// groupIDs and groupNames are the groups named for the new port.
	groupIDs, groupNames []string
	// ownSizes are the sizes of the volumes made for existing.
	ownSizes []int
	// existing is the managed server that already has the name and the spec.
	existing *devstack.Server
}

func byName[T any](list []T, name string, nameOf func(T) string) (T, bool) {
	for _, item := range list {
		if nameOf(item) == name {
			return item, true
		}
	}
	var zero T
	return zero, false
}

// resolve reads the cloud and checks what only the cloud can tell: that the
// names exist, that the server is not a duplicate, that the key pair is as
// the mode needs and that the quotas have room. It changes nothing.
func (d Deps) resolve(ctx context.Context, plan *createPlan) (*resolved, error) {
	var res resolved
	if err := d.resolveImageFlavor(ctx, plan, &res); err != nil {
		return nil, err
	}
	if err := d.resolveAttachments(ctx, plan, &res); err != nil {
		return nil, err
	}
	keypairs, err := d.Client.Keypairs(ctx)
	if err != nil {
		return nil, err
	}
	if res.keyName, err = d.resolveKeyName(plan, keypairs); err != nil {
		return nil, err
	}
	if res.servers, err = d.Client.Servers(ctx); err != nil {
		return nil, err
	}
	if err := d.resolveExisting(ctx, plan, &res); err != nil {
		return nil, err
	}
	if res.existing != nil {
		return &res, nil
	}
	if err := d.checkUnused(plan, &res, keypairs); err != nil {
		return nil, err
	}
	if err := d.checkPolicyRoom(ctx, plan, &res); err != nil {
		return nil, err
	}
	if err := d.checkCloudRoom(ctx, plan, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

func (d Deps) resolveImageFlavor(ctx context.Context, plan *createPlan, res *resolved) error {
	images, err := d.Client.Images(ctx)
	if err != nil {
		return err
	}
	image, found := byName(images, plan.image, func(i devstack.Image) string { return i.Name })
	if !found {
		return notFoundf("no image is named %s: see list_images", sanitizeLine(plan.image, 60))
	}
	if !strings.EqualFold(image.Status, "active") {
		return conflictf("the image %s is %s, not active", sanitizeLine(plan.image, 60), sanitizeLine(image.Status, 20))
	}
	res.image = image
	flavors, err := d.Client.Flavors(ctx)
	if err != nil {
		return err
	}
	if res.flavor, found = byName(flavors, plan.flavor, func(f devstack.Flavor) string { return f.Name }); !found {
		return notFoundf("no flavor is named %s: see list_flavors", sanitizeLine(plan.flavor, 60))
	}
	return nil
}

// resolveAttachments looks up what the server is connected to: networks,
// existing ports and volumes, floating IP network and security group.
func (d Deps) resolveAttachments(ctx context.Context, plan *createPlan, res *resolved) error {
	networks, err := d.Client.Networks(ctx)
	if err != nil {
		return err
	}
	res.networks = networks
	networkName := func(n devstack.Network) string { return n.Name }
	var found bool
	if plan.freshNIC {
		if res.network, found = byName(networks, plan.network, networkName); !found {
			return notFoundf("no network is named %s: see list_networks", sanitizeLine(plan.network, 60))
		}
	}
	if res.ports, err = d.resolvePorts(ctx, plan.portRefs, networks); err != nil {
		return err
	}
	if res.volumes, err = d.resolveVolumes(ctx, plan.volumeRefs); err != nil {
		return err
	}
	if plan.floating {
		name := d.Config.Defaults.FloatingIPNetwork
		if res.floatNet, found = byName(networks, name, networkName); !found || !res.floatNet.External {
			return notFoundf("the floating IP network %s does not exist or is not external", sanitizeLine(name, 60))
		}
	}
	res.groupIDs, res.groupNames, err = d.attachableGroups(ctx, plan.groups)
	return err
}

// resolveKeyName is the name of the key pair in the cloud: an existing one may
// be named without the policy's prefix.
func (d Deps) resolveKeyName(plan *createPlan, keypairs []devstack.Keypair) (string, error) {
	if plan.key.mode != "existing" || keypairExists(keypairs, plan.key.name) {
		return plan.key.name, nil
	}
	prefixed, err := d.Policy.KeypairName(plan.key.name)
	if err != nil || !keypairExists(keypairs, prefixed) {
		return "", notFoundf("no key pair is named %s: see list_keypairs", sanitizeLine(plan.key.name, 60))
	}
	return prefixed, nil
}

// resolveExisting looks at the name: a managed server with the same spec is
// the answer, anything else with that name is a conflict.
func (d Deps) resolveExisting(ctx context.Context, plan *createPlan, res *resolved) error {
	i := slices.IndexFunc(res.servers, func(s devstack.Server) bool { return s.Name == plan.name })
	if i < 0 {
		return nil
	}
	s := res.servers[i]
	managed := d.managed(s)
	if managed {
		volumes, err := d.Client.Volumes(ctx)
		if err != nil {
			return err
		}
		for _, v := range volumes {
			if d.ownVolume(v, s.Name) {
				res.ownSizes = append(res.ownSizes, v.SizeGB)
			}
		}
	}
	if !managed || d.mayChange(s.Metadata[policy.UserKey]) != nil || !d.sameSpec(s, plan, res) {
		return conflictf("a server named %s already exists (%s) and it is not the one these arguments describe", plan.name, s.ID)
	}
	res.existing = &res.servers[i]
	return nil
}

// checkUnused checks that what the call will take is not taken already.
func (d Deps) checkUnused(plan *createPlan, res *resolved, keypairs []devstack.Keypair) error {
	if err := freePorts(res.ports); err != nil {
		return err
	}
	if err := freeVolumes(res.volumes); err != nil {
		return err
	}
	if plan.key.mode != "existing" && keypairExists(keypairs, res.keyName) {
		return conflictf("a key pair named %s already exists: use it with key.existing", res.keyName)
	}
	if plan.key.mode == "generate" && d.localKeyExists(res.keyName) {
		return conflictf("a key file named %s is already in the key directory: it is never overwritten", res.keyName)
	}
	return nil
}

// checkPolicyRoom checks the limits of the policy.
func (d Deps) checkPolicyRoom(ctx context.Context, plan *createPlan, res *resolved) error {
	use := d.usageOf(res.servers)
	sizes := newSizes(plan)
	newGB := 0
	for _, size := range sizes {
		newGB += size
	}
	if plan.volumeGB > 0 || len(sizes) > 0 {
		if err := d.resourceUsage(ctx, &use); err != nil {
			return err
		}
	}
	if err := d.Policy.NewVolumes(use, len(sizes), newGB); err != nil {
		return err
	}
	return d.Policy.Capacity(use, policy.Request{VCPUs: res.flavor.VCPUs, RAMMB: res.flavor.RAMMB, VolumeGB: plan.volumeGB + newGB})
}

// checkCloudRoom checks the quotas of the cloud.
func (d Deps) checkCloudRoom(ctx context.Context, plan *createPlan, res *resolved) error {
	limits, err := d.Client.Limits(ctx)
	if err != nil {
		return err
	}
	floating := 0
	if plan.floating {
		floating = 1
	}
	for _, q := range []struct {
		what  string
		quota devstack.Quota
		add   int
	}{
		{"instances", limits.Instances, 1}, {"cores", limits.Cores, res.flavor.VCPUs}, {"RAM (MB)", limits.RAMMB, res.flavor.RAMMB},
		{"floating IPs", limits.FloatingIPs, floating},
	} {
		if q.quota.Max >= 0 && q.quota.Used+q.add > q.quota.Max {
			return &policy.Error{Code: policy.CodeQuota, Rule: "cloud_quota", Message: fmt.Sprintf("the cloud's limit on %s: %d in use, %d requested, limit %d", q.what, q.quota.Used, q.add, q.quota.Max)}
		}
	}
	return nil
}

// newSizes are the sizes of the volumes to be made, sorted.
func newSizes(plan *createPlan) []int {
	var out []int
	for _, v := range plan.volumes {
		if v.ref == "" {
			out = append(out, v.sizeGB)
		}
	}
	slices.Sort(out)
	return out
}

// sameSpec reports whether a server is what a plan describes, for the
// idempotent answer: image, flavor, key pair and network.
func (d Deps) sameSpec(s devstack.Server, plan *createPlan, res *resolved) bool {
	if s.FlavorName != plan.flavor || s.KeyName != res.keyName {
		return false
	}
	if idList(portIDs(res.ports)) != idList(metadataIDs(s, portsMetadata)) || idList(volumeIDs(res.volumes)) != idList(metadataIDs(s, volumesMetadata)) {
		return false
	}
	slices.Sort(res.ownSizes)
	var mounts []string
	for _, v := range plan.volumes {
		if v.mount != "" {
			mounts = append(mounts, v.mount)
		}
	}
	slices.Sort(mounts)
	if !slices.Equal(res.ownSizes, newSizes(plan)) || !slices.Equal(mounts, mountPaths(s)) {
		return false
	}
	if plan.freshNIC && idList(res.groupIDs) != idList(metadataIDs(s, groupsMetadata)) {
		return false
	}
	if s.ImageID != "" && s.ImageName != plan.image {
		return false
	}
	if plan.freshNIC && len(s.Addresses) > 0 && !slices.ContainsFunc(s.Addresses, func(a devstack.Address) bool { return a.Network == plan.network }) {
		return false
	}
	return true
}

// undoStep is one thing to take back.
type undoStep struct {
	what string
	run  func(context.Context) error
}

// rolledBackNote adds to an error what was undone and what could not be.
func rolledBackNote(cause error, undone, stuck []string) error {
	code, _, message := describe(cause)
	if len(undone) > 0 {
		message += "; rolled back: " + strings.Join(undone, ", ")
	}
	if len(stuck) > 0 {
		message += "; COULD NOT BE UNDONE, remove by hand: " + strings.Join(stuck, ", ")
	}
	return &devstack.Error{Code: devstack.Code(code), Message: message}
}

func (d Deps) createServer(ctx context.Context, req mcp.CallToolRequest, m *mutation) (*mcp.CallToolResult, error) {
	plan, err := d.parseCreate(argsOf(req))
	if err != nil {
		return fail(ctx, err), nil
	}
	defer d.locks.lock(serverLock + plan.name)()
	unlockExisting, err := d.lockExisting(ctx, plan)
	if err != nil {
		return fail(ctx, err), nil
	}
	defer unlockExisting()
	res, err := d.resolve(ctx, plan)
	if err != nil {
		return fail(ctx, err), nil
	}
	if res.existing != nil {
		answer, err := d.createdAnswer(ctx, *res.existing, res, d.existingKey(plan, res.keyName), true, nil)
		if err != nil {
			return fail(ctx, err), nil
		}
		return ok(ctx, answer)
	}
	if plan.dry {
		return ok(ctx, map[string]any{"dry_run": true, "would_create": map[string]any{
			"server": plan.name, "image": plan.image, "flavor": plan.flavor, "network": plan.network,
			"key": map[string]any{"mode": plan.key.mode, "name": res.keyName}, "ssh_group": plan.sshGroup, "security_groups": res.groupNames,
			"floating_ip": plan.floating, "volume_gb": plan.volumeGB,
			"existing_ports": portIDs(res.ports), "existing_volumes": volumeIDs(res.volumes), "new_volumes_gb": newSizes(plan), "new_port": plan.freshNIC,
		}, "verdict": "allowed by the policy and the quotas"})
	}
	c := &creation{d: d, plan: plan, res: res, m: m, report: progressReporter(ctx, req)}
	return c.run(ctx)
}

// creation is a create_server call that is changing the cloud.
type creation struct {
	d      Deps
	plan   *createPlan
	res    *resolved
	m      *mutation
	report func(string)
	// undos take back, in reverse order, what was made so far.
	undos []undoStep
}

func (c *creation) undo(what string, run func(context.Context) error) {
	c.undos = append(c.undos, undoStep{what, run})
}

// rollback undoes what was made and answers with the cause.
func (c *creation) rollback(ctx context.Context, cause error) *mcp.CallToolResult {
	if len(c.undos) == 0 {
		return fail(ctx, cause)
	}
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
	defer cancel()
	var undone, stuck []string
	for i := len(c.undos) - 1; i >= 0; i-- {
		step := c.undos[i]
		if err := step.run(rctx); err != nil {
			slog.Error("a rollback step failed", "what", step.what, "error", err)
			stuck = append(stuck, step.what)
			continue
		}
		undone = append(undone, step.what)
		c.m.rolledBack = append(c.m.rolledBack, step.what)
	}
	return fail(ctx, rolledBackNote(cause, undone, stuck))
}

// run makes the key pair, the security group, the port, the volumes, the
// server and the floating IP, in this order.
func (c *creation) run(ctx context.Context) (*mcp.CallToolResult, error) {
	keyInfo, err := c.keyPair(ctx)
	if err != nil {
		return c.rollback(ctx, err), nil
	}
	groupIDs, err := c.securityGroups(ctx)
	if err != nil {
		return c.rollback(ctx, err), nil
	}
	portList, err := c.port(ctx, groupIDs)
	if err != nil {
		return c.rollback(ctx, err), nil
	}
	volumeList, mounts, err := c.volumes(ctx)
	if err != nil {
		return c.rollback(ctx, err), nil
	}
	id, metadata, err := c.boot(ctx, portList, volumeList, mounts)
	if err != nil {
		return c.rollback(ctx, err), nil
	}
	server, warnings, err := c.await(ctx, id)
	if errors.Is(err, errCallCancelled) {
		// the client went away: the server stays, and the audit log says so
		return fail(ctx, &devstack.Error{Code: devstack.CodeTimeout, Message: fmt.Sprintf("the call was cancelled; the server %s (%s) was created and may still be building: see get_server", c.plan.name, id)}), nil
	}
	if err != nil {
		return c.rollback(ctx, err), nil
	}
	if server == nil {
		server = &devstack.Server{ID: id, Name: c.plan.name, Status: "BUILD", ImageID: c.res.image.ID, ImageName: c.res.image.Name, FlavorName: c.res.flavor.Name, KeyName: c.res.keyName, Metadata: metadata}
		warnings = append(warnings, "the server is still building (wait was false): use get_server to see when it is ACTIVE")
	}
	if c.plan.floating && server.Status == "ACTIVE" {
		if server, err = c.floatingIP(ctx, server, portList); err != nil {
			return c.rollback(ctx, err), nil
		}
	}
	answer, err := c.d.createdAnswer(ctx, *server, c.res, keyInfo, false, warnings)
	if err != nil {
		return fail(ctx, err), nil
	}
	return ok(ctx, answer)
}

// importKey registers the public key as the call's key pair.
func (c *creation) importKey(ctx context.Context, public string) error {
	name := c.res.keyName
	if err := c.d.Client.ImportKeypair(ctx, name, public); err != nil {
		return err
	}
	c.m.did("keypair", name)
	c.undo("key pair "+name, func(rctx context.Context) error { return c.d.Client.DeleteKeypair(rctx, name) })
	return nil
}

func (c *creation) keyPair(ctx context.Context) (keyReport, error) {
	name := c.res.keyName
	switch c.plan.key.mode {
	case "import":
		c.report("importing the key pair")
		if err := c.importKey(ctx, c.plan.key.public.Line); err != nil {
			return keyReport{}, err
		}
		return keyReport{Name: name, Fingerprint: c.plan.key.public.Fingerprint}, nil
	case "generate":
		c.report("generating the key pair")
		pair, err := c.d.Keys.Create(name, c.plan.key.typ)
		if err != nil {
			return keyReport{}, fmt.Errorf("creating the key: %w", err)
		}
		c.m.did("key-files", name)
		c.undo("key files "+name, func(context.Context) error { return c.d.Keys.Remove(name) })
		if err := c.importKey(ctx, pair.PublicKey); err != nil {
			return keyReport{}, err
		}
		return keyReport{Name: name, Fingerprint: pair.Fingerprint, PrivateKeyPath: pair.PrivateKeyPath}, nil
	}
	return c.d.existingKey(c.plan, name), nil
}

// securityGroups are the ids of the groups of the new port, the SSH group
// among them: only a new port has a use for any.
func (c *creation) securityGroups(ctx context.Context) ([]string, error) {
	if !c.plan.freshNIC {
		return nil, nil
	}
	c.report("preparing the SSH security group")
	access, err := c.d.Client.EnsureSSHAccess(ctx, c.plan.sshGroup, c.plan.sources)
	if access != nil && (access.GroupCreated || len(access.RuleIDs) > 0) {
		if access.GroupCreated {
			c.m.did(kindSecurityGroup, access.GroupID)
		}
		for _, id := range access.RuleIDs {
			c.m.did(kindRule, id)
		}
		c.undo("SSH access in security group "+c.plan.sshGroup, func(rctx context.Context) error { return c.d.Client.RemoveSSHAccess(rctx, access) })
	}
	if err != nil {
		return nil, err
	}
	ids := append([]string{access.GroupID}, c.res.groupIDs...)
	slices.Sort(ids)
	return slices.Compact(ids), nil
}

// The port and the volumes made for the server are created here and not by
// Nova, so that they can be kept, which Nova's own cannot.

// port returns the ports of the server: the existing ones and the new one.
func (c *creation) port(ctx context.Context, groupIDs []string) ([]string, error) {
	list := portIDs(c.res.ports)
	if !c.plan.freshNIC {
		return list, nil
	}
	c.report("creating the port")
	port, err := c.d.Client.CreatePort(ctx, devstack.CreatePortOptions{
		Name: c.plan.name + "-nic0", NetworkID: c.res.network.ID, SecurityGroupIDs: groupIDs,
		Tags: c.d.portTags(map[string]string{ownerKey: c.plan.name}),
	})
	if port != nil {
		c.m.did("port", port.ID)
		c.undo("port "+port.ID, func(rctx context.Context) error { return c.d.Client.DeletePort(rctx, port.ID) })
		list = append(list, port.ID)
	}
	return list, err
}

// volumes returns the data disks of the server, in the order of the plan, and
// those to be mounted.
func (c *creation) volumes(ctx context.Context) (list []string, mounts []cloudinit.Mount, err error) {
	existing, created := 0, 0
	for _, spec := range c.plan.volumes {
		var id string
		if spec.ref != "" {
			id = c.res.volumes[existing].ID
			existing++
		} else {
			c.report("creating a volume")
			v, err := c.d.newVolume(ctx, volumePlan{
				name: fmt.Sprintf("%s-vol%d", c.plan.name, created), volumeType: spec.volumeType, sizeGB: spec.sizeGB,
				tags: map[string]string{ownerKey: c.plan.name},
			}, c.m)
			if err != nil {
				return nil, nil, err
			}
			created++
			id = v.ID
			c.undo("volume "+v.ID, func(rctx context.Context) error { return c.d.removeVolume(rctx, v.ID) })
		}
		list = append(list, id)
		if spec.mount != "" {
			mounts = append(mounts, cloudinit.Mount{VolumeID: id, Path: spec.mount, Filesystem: spec.filesystem})
		}
	}
	return list, mounts, nil
}

// serverMetadata is the metadata of the new server: the agent's tags and what
// this server needs to know of it later.
func (d Deps) serverMetadata(plan *createPlan, res *resolved, mounts []cloudinit.Mount) map[string]string {
	metadata := d.withMark(map[string]string{})
	maps.Copy(metadata, plan.metadata)
	metadata[policy.ManagedByKey] = policy.ManagedByValue
	if plan.volumeGB > 0 {
		metadata[volumeMetadata] = fmt.Sprint(plan.volumeGB)
	}
	if len(res.ports) > 0 {
		metadata[portsMetadata] = idList(portIDs(res.ports))
	}
	if len(res.volumes) > 0 {
		metadata[volumesMetadata] = idList(volumeIDs(res.volumes))
	}
	if len(res.groupIDs) > 0 {
		metadata[groupsMetadata] = idList(res.groupIDs)
	}
	for i, mount := range mounts {
		metadata[fmt.Sprint(mountMetadata, i)] = mount.VolumeID + ":" + mount.Path
	}
	return metadata
}

// boot creates the server and returns its id and metadata.
func (c *creation) boot(ctx context.Context, portList, volumeList []string, mounts []cloudinit.Mount) (string, map[string]string, error) {
	userData := c.plan.userData
	if len(mounts) > 0 {
		var err error
		if userData, err = cloudinit.UserData(mounts); err != nil {
			return "", nil, err
		}
	}
	c.report("creating the server")
	metadata := c.d.serverMetadata(c.plan, c.res, mounts)
	id, err := c.d.Client.CreateServer(ctx, devstack.CreateServerOptions{
		Name: c.plan.name, ImageID: c.res.image.ID, FlavorID: c.res.flavor.ID, KeyName: c.res.keyName,
		AvailabilityZone: c.d.Config.Defaults.AvailabilityZone, UserData: userData,
		Metadata: metadata, BootVolumeGB: c.plan.volumeGB, PortIDs: portList, VolumeIDs: volumeList,
	})
	if err != nil {
		return "", nil, c.d.explainAttachFailure(ctx, c.res, err)
	}
	c.m.did("server", id)
	label := "server " + c.plan.name
	if len(c.res.ports)+len(c.res.volumes) > 0 {
		label += " (its existing ports and volumes are released, not deleted)"
	}
	c.undo(label, func(rctx context.Context) error {
		if err := c.d.Client.DeleteServer(rctx, id); err != nil {
			return err
		}
		return c.d.waitGone(rctx, id) // its ports and volumes are free only then
	})
	return id, metadata, nil
}

// errCallCancelled says that the caller went away while a server was building.
var errCallCancelled = errors.New("the call was cancelled")

// await waits, if asked, for the server to be ACTIVE. The server is nil if
// nothing is known of it.
func (c *creation) await(ctx context.Context, id string) (*devstack.Server, []string, error) {
	if !c.plan.wait {
		return nil, nil, nil
	}
	waitCtx, cancel := context.WithTimeout(ctx, c.d.Policy.Wait(0))
	defer cancel()
	last, err := c.d.Client.Wait(waitCtx, id, c.d.PollInterval, func(s devstack.Server) bool { return s.Status == "ACTIVE" },
		func(s devstack.Server) { c.report("the server is " + s.Status) })
	switch {
	case err != nil && ctx.Err() != nil:
		return nil, nil, errCallCancelled
	case err != nil && waitCtx.Err() != nil:
		return last, []string{fmt.Sprintf("the server was still building after %d seconds (the policy's limit): check get_server before using it", int(c.d.Policy.Wait(0).Seconds()))}, nil
	case err != nil:
		return nil, nil, err
	case last.Status == "ERROR":
		fault := sanitizeLine(last.Fault, 200)
		return nil, nil, &devstack.Error{Code: devstack.CodeCloudError, Message: "the server went to ERROR (the cloud's fault text, untrusted: " + fault + ")"}
	}
	return last, nil, nil
}

// floatingIP gives the server its floating IP and returns the server with it.
func (c *creation) floatingIP(ctx context.Context, server *devstack.Server, portList []string) (*devstack.Server, error) {
	c.report("allocating the floating IP")
	// the address goes on the first existing port, else on the new one
	port := ""
	if len(portList) > 0 {
		port = portList[0]
	}
	fip, err := c.d.Client.AttachFloatingIP(ctx, c.res.floatNet.ID, server.ID, port)
	if err != nil {
		return nil, err
	}
	c.m.did(kindFloatingIP, fip.ID)
	if refreshed, err := c.d.Client.FindServer(ctx, server.ID); err == nil {
		server = refreshed
	}
	// Nova lists a new floating IP only once its network cache has caught up
	if !slices.ContainsFunc(server.Addresses, func(a devstack.Address) bool { return a.Addr == fip.Address }) {
		server.Addresses = append(server.Addresses, devstack.Address{Addr: fip.Address, Floating: true})
	}
	return server, nil
}

// keyReport is what the answer says of the key pair.
type keyReport struct {
	Name           string `json:"name"`
	Fingerprint    string `json:"fingerprint,omitempty"`
	PrivateKeyPath string `json:"private_key_path,omitempty"`
}

// existingKey is the report on a key pair that was already there (or whose
// private half this server may hold).
func (d Deps) existingKey(plan *createPlan, name string) keyReport {
	report := keyReport{Name: name}
	if plan.key.public != nil {
		report.Fingerprint = plan.key.public.Fingerprint
	}
	if keys.ValidateName(name) == nil && d.localKeyExists(name) {
		report.PrivateKeyPath = d.Keys.Dir() + "/" + name
	}
	return report
}

// createdAnswer describes a server for create_server: where it is, how to
// log in, and the inventory entry for it.
func (d Deps) createdAnswer(ctx context.Context, s devstack.Server, res *resolved, key keyReport, already bool, warnings []string) (map[string]any, error) {
	out := map[string]any{"id": s.ID, "name": s.Name, "status": s.Status, "already_existed": already, "keypair": key}
	addressAnswer(out, s.Addresses)
	if s.ImageName == "" {
		s.ImageName = res.image.Name
	}
	warnings = append(warnings, d.loginAnswer(out, s, res.image.AdminUser)...)
	ports, volumes, more := d.attachmentsAnswer(ctx, s, res.networks)
	if len(ports) > 0 {
		out["ports"] = ports
	}
	if len(volumes) > 0 {
		out["volumes"] = volumes
	}
	warnings = append(warnings, more...)
	if len(res.ports) > 0 {
		warnings = append(warnings, "the existing ports are attached as they are: their security groups and addresses are not changed by this server, so security_groups and ssh_source_cidr do not apply to them")
	}
	if len(mountsOf(s)) > 0 {
		warnings = append(warnings, "the volumes are mounted by cloud-init at first boot: ACTIVE does not mean mounted; get_console_log shows the outcome")
	}
	if len(warnings) > 0 {
		out["warnings"] = warnings
	}
	return out, nil
}

// addressAnswer adds the fixed address and the one to use: the floating one,
// if there is one.
func addressAnswer(out map[string]any, addresses []devstack.Address) {
	var fixed, floating string
	for _, a := range addresses {
		switch {
		case a.Floating && floating == "":
			floating = a.Addr
		case !a.Floating && fixed == "":
			fixed = a.Addr
		}
	}
	if fixed != "" {
		out["fixed_ip"] = fixed
		out["address"] = fixed
	}
	if floating != "" {
		out["address"] = floating
	}
}

// loginAnswer adds the login name, the ssh command and the inventory entry.
func (d Deps) loginAnswer(out map[string]any, s devstack.Server, advertisedUser string) (warnings []string) {
	host, reason := d.inventoryHost(s, advertisedUser)
	if reason != "" {
		if s.Status == "ACTIVE" {
			warnings = append(warnings, "no inventory entry: "+reason)
		}
		return warnings
	}
	entry := map[string]any{"ansible_host": host.address}
	if host.user != "" {
		entry["ansible_user"] = host.user
		out["ssh_user"] = host.user
	} else {
		warnings = append(warnings, "the login name of this image is not known: ask the user for it, do not guess")
	}
	command := "ssh"
	if host.keyFile != "" {
		entry["ansible_ssh_private_key_file"] = host.keyFile
		command += " -i " + host.keyFile
	}
	if host.user != "" {
		out["ssh_command"] = command + " " + host.user + "@" + host.address
	}
	out["ansible_inventory"] = map[string]any{host.alias: entry}
	return warnings
}

// ---- the other tools ----------------------------------------------------------

// managedServer finds the server a tool is about and refuses one that is not
// this server's.
func (d Deps) managedServer(ctx context.Context, args arguments) (*devstack.Server, error) {
	ref, err := args.text("server", true)
	if err != nil {
		return nil, err
	}
	s, err := d.findServer(ctx, ref)
	if err != nil {
		return nil, err
	}
	if err := d.mayAct(d.managed(*s), s.Metadata[policy.UserKey]); err != nil {
		return nil, err
	}
	return s, nil
}

func describeMessage(err error) string {
	_, _, message := describe(err)
	return message
}

// keyInUse reports whether a server other than s uses the key pair of s.
func (d Deps) keyInUse(ctx context.Context, s *devstack.Server) bool {
	all, err := d.Client.Servers(ctx)
	if err != nil {
		return true // unknown: do not delete
	}
	return slices.ContainsFunc(all, func(o devstack.Server) bool { return o.ID != s.ID && o.KeyName == s.KeyName })
}

func (d Deps) attachFloatingIP(ctx context.Context, req mcp.CallToolRequest, m *mutation) (*mcp.CallToolResult, error) {
	args := argsOf(req)
	if err := args.only("server", "dry_run"); err != nil {
		return fail(ctx, err), nil
	}
	dry, err := args.flag("dry_run", false)
	if err != nil {
		return fail(ctx, err), nil
	}
	if err := d.Policy.Require(config.FeatureServerFloatingIP); err != nil {
		return fail(ctx, err), nil
	}
	name := d.Config.Defaults.FloatingIPNetwork
	if name == "" {
		return fail(ctx, invalidArgf("no floating IP network is configured (defaults.floating_ip_network)")), nil
	}
	s, err := d.managedServer(ctx, args)
	if err != nil {
		return fail(ctx, err), nil
	}
	defer d.locks.lock(serverLock + s.Name)()
	if s.Status != "ACTIVE" {
		return fail(ctx, conflictf("a server in status %s cannot get a floating IP yet", sanitizeLine(s.Status, 20))), nil
	}
	current, err := d.Client.ServerFloatingIP(ctx, s.ID)
	if err != nil {
		return fail(ctx, err), nil
	}
	if current != nil {
		return ok(ctx, map[string]any{"id": s.ID, "name": s.Name, "address": current.Address, "changed": false})
	}
	networks, err := d.Client.Networks(ctx)
	if err != nil {
		return fail(ctx, err), nil
	}
	network, found := byName(networks, name, func(n devstack.Network) string { return n.Name })
	if !found || !network.External {
		return fail(ctx, notFoundf("the floating IP network %s does not exist or is not external", sanitizeLine(name, 60))), nil
	}
	if dry {
		return ok(ctx, map[string]any{"dry_run": true, "would_attach_floating_ip_from": name, "server": s.Name})
	}
	fip, err := d.Client.AttachFloatingIP(ctx, network.ID, s.ID, "")
	if err != nil {
		return fail(ctx, err), nil
	}
	m.did(kindFloatingIP, fip.ID)
	return ok(ctx, map[string]any{"id": s.ID, "name": s.Name, "address": fip.Address, "changed": true})
}

func (d Deps) detachFloatingIP(ctx context.Context, req mcp.CallToolRequest, m *mutation) (*mcp.CallToolResult, error) {
	args := argsOf(req)
	if err := args.only("server", "dry_run"); err != nil {
		return fail(ctx, err), nil
	}
	dry, err := args.flag("dry_run", false)
	if err != nil {
		return fail(ctx, err), nil
	}
	s, err := d.managedServer(ctx, args)
	if err != nil {
		return fail(ctx, err), nil
	}
	defer d.locks.lock(serverLock + s.Name)()
	current, err := d.Client.ServerFloatingIP(ctx, s.ID)
	if err != nil {
		return fail(ctx, err), nil
	}
	if current == nil {
		return ok(ctx, map[string]any{"id": s.ID, "name": s.Name, "changed": false})
	}
	if dry {
		return ok(ctx, map[string]any{"dry_run": true, "would_detach": current.Address, "would_release": current.Managed})
	}
	if err := d.Client.DetachFloatingIP(ctx, *current, current.Managed); err != nil {
		return fail(ctx, err), nil
	}
	m.did(kindFloatingIP, current.ID)
	return ok(ctx, map[string]any{"id": s.ID, "name": s.Name, "address": current.Address, "released": current.Managed, "changed": true})
}

// eitherFeature is the first of two features if neither is on, so that a
// refusal names it, and whichever is on otherwise.
func (d Deps) eitherFeature(first, second string) string {
	if d.Policy.Enabled(second) {
		return second
	}
	return first
}
