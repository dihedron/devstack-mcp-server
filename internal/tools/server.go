package tools

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/dihedron/devstack-mcp-server/internal/devstack"
	"github.com/dihedron/devstack-mcp-server/internal/keys"
	"github.com/dihedron/devstack-mcp-server/internal/policy"
	"github.com/mark3labs/mcp-go/mcp"
)

// rollbackTimeout bounds the undoing of a failed call; it runs on a context
// of its own so that a cancelled call still cleans up after itself.
const rollbackTimeout = 60 * time.Second

func (d Deps) waitTimeout() time.Duration { return d.Policy.Wait(0) + 30*time.Second }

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
		mcp.WithString("security_group", mcp.Description("An existing security group to use as it is. Without it, the policy's SSH group is created if needed and opened to the allowed sources.")),
		mcp.WithString("ssh_source_cidr", mcp.Description("Open SSH to this CIDR only (inside the policy's allowed sources). Not with security_group.")),
		mcp.WithBoolean("floating_ip", mcp.Description("Give the server a floating IP (needs the policy's permission and wait).")),
		mcp.WithNumber("volume_gb", mcp.Description("Boot from a new volume of this many GB, deleted with the server.")),
		mcp.WithString("user_data", mcp.Description("cloud-init user data; refused unless the policy allows it.")),
		mcp.WithObject("metadata", mcp.Description("Up to 10 string pairs; 'managed-by' and keys starting with 'mcp-' are reserved.")),
		wait)
	// the arguments of the existing resources are offered only when the policy allows them
	if d.Policy.ExistingPorts() == nil {
		mcp.WithArray("ports", mcp.WithStringItems(), mcp.Description("Existing free network ports to boot the server on, by id or name (see list_ports). The ports are attached as they are. Without 'network', no new port is made."))(&create)
	}
	if d.Policy.ExistingVolumes() == nil {
		mcp.WithArray("volumes", mcp.WithStringItems(), mcp.Description("Existing free volumes to attach as data disks, by id or name (see list_volumes). They are attached, not formatted or mounted, and they stay when the server is deleted."))(&create)
	}
	tools := []entry{
		{tool: create, handler: d.mutate("create_server", d.createServer), timeout: d.waitTimeout()},
		{tool: mutatingTool("start_server", "Starts a stopped server this server created. Starting a running server is not an error.", false, true, server, wait),
			handler: d.mutate("start_server", d.power("start")), timeout: d.waitTimeout()},
		{tool: mutatingTool("stop_server", "Stops a running server this server created. Stopping a stopped server is not an error.", false, true, server, wait),
			handler: d.mutate("stop_server", d.power("stop")), timeout: d.waitTimeout()},
		{tool: mutatingTool("reboot_server", "Reboots a running server this server created.", false, false, server, wait,
			mcp.WithBoolean("hard", mcp.Description("Power-cycle instead of asking the guest to restart."))),
			handler: d.mutate("reboot_server", d.power("reboot")), timeout: d.waitTimeout()},
	}
	if d.Policy.DeleteEnabled() {
		tools = append(tools, entry{tool: mutatingTool("delete_server",
			"Deletes a server this server created, and by default its floating IP. confirm_name must repeat the server's name. A server that is already gone is a success.",
			true, true, server,
			mcp.WithString("confirm_name", mcp.Required(), mcp.Description("The exact name of the server, to confirm.")),
			mcp.WithBoolean("delete_floating_ip", mcp.Description("Release the floating IP this server allocated for it (default true).")),
			mcp.WithBoolean("delete_keypair", mcp.Description("Also delete its key pair if this server created it and no other server uses it (default false)."))),
			handler: d.mutate("delete_server", d.deleteServer)})
	}
	if d.Policy.FloatingIP() == nil {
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
	// freshNIC says that a new port is made, on network.
	freshNIC      bool
	key           keyPlan
	group         string
	explicitGroup bool
	sources       []netip.Prefix
	floating      bool
	volumeGB      int
	userData      string
	metadata      map[string]string
	wait, dry     bool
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
	if err := args.only("name", "image", "flavor", "network", "key", "security_group", "ssh_source_cidr", "floating_ip", "volume_gb", "user_data", "metadata", "ports", "volumes", "wait", "dry_run"); err != nil {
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
	if plan.portRefs, err = d.parseRefs(args, "ports", "port", d.Policy.ExistingPorts); err != nil {
		return nil, err
	}
	if plan.volumeRefs, err = d.parseRefs(args, "volumes", "volume", d.Policy.ExistingVolumes); err != nil {
		return nil, err
	}
	for _, f := range []struct {
		key, def, what, setting string
		into                    *string
		check                   func(string) error
	}{
		{"image", d.Config.Defaults.Image, "image", "image", &plan.image, d.Policy.Image},
		{"flavor", d.Config.Defaults.Flavor, "flavor", "flavor", &plan.flavor, d.Policy.Flavor},
		{"network", d.Config.Defaults.Network, "network", "network", &plan.network, d.Policy.Network},
	} {
		given, err := args.text(f.key, false)
		if err != nil {
			return nil, err
		}
		if f.key == "network" && given == "" && len(plan.portRefs) > 0 {
			continue // the existing ports are the NICs: no new port from the default network
		}
		if *f.into, err = defaultOr(given, f.def, f.what, f.setting); err != nil {
			return nil, err
		}
		if err := f.check(*f.into); err != nil {
			return nil, err
		}
	}
	plan.freshNIC = plan.network != ""
	nics := len(plan.portRefs)
	if plan.freshNIC {
		nics++
	}
	if err := d.Policy.Attachments(nics, len(plan.volumeRefs)); err != nil {
		return nil, err
	}
	if plan.key, err = d.parseKey(args); err != nil {
		return nil, err
	}

	group, err := args.text("security_group", false)
	if err != nil {
		return nil, err
	}
	cidr, err := args.text("ssh_source_cidr", false)
	if err != nil {
		return nil, err
	}
	switch {
	case group != "" && cidr != "":
		return nil, invalidArgf("ssh_source_cidr opens the policy's SSH group: it cannot be combined with security_group, which is used as it is")
	case group != "":
		plan.group, plan.explicitGroup = group, true
	case !plan.freshNIC:
		// only existing ports: their security groups are theirs, none is made
		if cidr != "" {
			if _, err := d.Policy.SSHSource(cidr); err != nil {
				return nil, err
			}
		}
	default:
		if plan.group = d.Config.Defaults.SecurityGroup; plan.group == "" {
			return nil, invalidArgf("no security_group was given and none is configured (defaults.security_group)")
		}
		if cidr != "" {
			prefix, err := d.Policy.SSHSource(cidr)
			if err != nil {
				return nil, err
			}
			plan.sources = []netip.Prefix{prefix}
		} else if plan.sources = d.Policy.SSHSources(); len(plan.sources) == 0 {
			return nil, &policy.Error{Code: policy.CodeDenied, Rule: "ssh_source_cidrs", Message: "no source is configured for SSH rules"}
		}
	}
	plan.explicitGroup = plan.explicitGroup && plan.freshNIC

	if plan.floating, err = args.flag("floating_ip", false); err != nil {
		return nil, err
	}
	if plan.floating {
		if err := d.Policy.FloatingIP(); err != nil {
			return nil, err
		}
		if d.Config.Defaults.FloatingIPNetwork == "" {
			return nil, invalidArgf("no floating IP network is configured (defaults.floating_ip_network)")
		}
	}
	if plan.volumeGB, err = args.integer("volume_gb", 0); err != nil {
		return nil, err
	}
	if plan.volumeGB < 0 {
		return nil, invalidArgf("volume_gb must not be negative")
	}
	if plan.userData, err = args.text("user_data", false); err != nil {
		return nil, err
	}
	if args["user_data"] != nil {
		if err := d.Policy.UserData(plan.userData); err != nil {
			return nil, err
		}
	}
	if plan.metadata, err = args.strings("metadata"); err != nil {
		return nil, err
	}
	if err := d.Policy.Metadata(plan.metadata); err != nil {
		return nil, err
	}
	if plan.wait, err = args.flag("wait", true); err != nil {
		return nil, err
	}
	if plan.floating && !plan.wait {
		return nil, invalidArgf("floating_ip needs wait: true (the address goes on the server's port, which exists once it is built); use attach_floating_ip afterwards")
	}
	if plan.dry, err = args.flag("dry_run", false); err != nil {
		return nil, err
	}
	return &plan, nil
}

// parseKey reads the key argument: exactly one of the three ways of giving the
// user a way in.
func (d Deps) parseKey(args arguments) (keyPlan, error) {
	object, err := args.object("key")
	if err != nil {
		return keyPlan{}, err
	}
	if len(object) != 1 {
		return keyPlan{}, invalidArgf(`key must hold exactly one of "existing", "import" and "generate"`)
	}
	for mode, value := range object {
		switch mode {
		case "existing":
			name, isText := value.(string)
			if !isText || strings.TrimSpace(name) == "" {
				return keyPlan{}, invalidArgf(`key.existing must be the name of a key pair`)
			}
			return keyPlan{mode: mode, name: name}, nil
		case "import":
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
			return keyPlan{mode: mode, name: full, public: public}, nil
		case "generate":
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
			return keyPlan{mode: mode, name: full, typ: typ}, nil
		}
	}
	return keyPlan{}, invalidArgf(`key must hold exactly one of "existing", "import" and "generate"`)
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
	images, err := d.Client.Images(ctx)
	if err != nil {
		return nil, err
	}
	image, found := byName(images, plan.image, func(i devstack.Image) string { return i.Name })
	if !found {
		return nil, notFoundf("no image is named %s: see list_images", sanitizeLine(plan.image, 60))
	}
	if !strings.EqualFold(image.Status, "active") {
		return nil, conflictf("the image %s is %s, not active", sanitizeLine(plan.image, 60), sanitizeLine(image.Status, 20))
	}
	res.image = image
	flavors, err := d.Client.Flavors(ctx)
	if err != nil {
		return nil, err
	}
	if res.flavor, found = byName(flavors, plan.flavor, func(f devstack.Flavor) string { return f.Name }); !found {
		return nil, notFoundf("no flavor is named %s: see list_flavors", sanitizeLine(plan.flavor, 60))
	}
	networks, err := d.Client.Networks(ctx)
	if err != nil {
		return nil, err
	}
	res.networks = networks
	if plan.freshNIC {
		if res.network, found = byName(networks, plan.network, func(n devstack.Network) string { return n.Name }); !found {
			return nil, notFoundf("no network is named %s: see list_networks", sanitizeLine(plan.network, 60))
		}
	}
	if res.ports, err = d.resolvePorts(ctx, plan.portRefs, networks); err != nil {
		return nil, err
	}
	if res.volumes, err = d.resolveVolumes(ctx, plan.volumeRefs); err != nil {
		return nil, err
	}
	if plan.floating {
		name := d.Config.Defaults.FloatingIPNetwork
		if res.floatNet, found = byName(networks, name, func(n devstack.Network) string { return n.Name }); !found || !res.floatNet.External {
			return nil, notFoundf("the floating IP network %s does not exist or is not external", sanitizeLine(name, 60))
		}
	}
	if plan.explicitGroup {
		exists, err := d.Client.SecurityGroupExists(ctx, plan.group)
		if err != nil {
			return nil, err
		}
		if !exists {
			return nil, notFoundf("no security group is named %s", sanitizeLine(plan.group, 60))
		}
	}

	keypairs, err := d.Client.Keypairs(ctx)
	if err != nil {
		return nil, err
	}
	switch plan.key.mode {
	case "existing":
		res.keyName = plan.key.name
		if !keypairExists(keypairs, res.keyName) {
			prefixed, nameErr := d.Policy.KeypairName(plan.key.name)
			if nameErr != nil || !keypairExists(keypairs, prefixed) {
				return nil, notFoundf("no key pair is named %s: see list_keypairs", sanitizeLine(plan.key.name, 60))
			}
			res.keyName = prefixed
		}
	default:
		res.keyName = plan.key.name
	}

	if res.servers, err = d.Client.Servers(ctx); err != nil {
		return nil, err
	}
	// the name: a managed server with the same spec is the answer, anything
	// else with that name is a conflict
	for i, s := range res.servers {
		if s.Name != plan.name {
			continue
		}
		if !d.managed(s) || !d.sameSpec(s, plan, &res) {
			return nil, conflictf("a server named %s already exists (%s) and it is not the one these arguments describe", plan.name, s.ID)
		}
		res.existing = &res.servers[i]
		return &res, nil
	}

	if err := freePorts(res.ports); err != nil {
		return nil, err
	}
	if err := freeVolumes(res.volumes); err != nil {
		return nil, err
	}
	if plan.key.mode != "existing" && keypairExists(keypairs, res.keyName) {
		return nil, conflictf("a key pair named %s already exists: use it with key.existing", res.keyName)
	}
	if plan.key.mode == "generate" && d.localKeyExists(res.keyName) {
		return nil, conflictf("a key file named %s is already in the key directory: it is never overwritten", res.keyName)
	}

	if err := d.Policy.Capacity(d.usageOf(res.servers), policy.Request{VCPUs: res.flavor.VCPUs, RAMMB: res.flavor.RAMMB, VolumeGB: plan.volumeGB}); err != nil {
		return nil, err
	}
	limits, err := d.Client.Limits(ctx)
	if err != nil {
		return nil, err
	}
	for _, q := range []struct {
		what  string
		quota devstack.Quota
		add   int
	}{
		{"instances", limits.Instances, 1}, {"cores", limits.Cores, res.flavor.VCPUs}, {"RAM (MB)", limits.RAMMB, res.flavor.RAMMB},
		{"floating IPs", limits.FloatingIPs, map[bool]int{true: 1}[plan.floating]},
	} {
		if q.quota.Max >= 0 && q.quota.Used+q.add > q.quota.Max {
			return nil, &policy.Error{Code: policy.CodeQuota, Rule: "cloud_quota", Message: fmt.Sprintf("the cloud's limit on %s: %d in use, %d requested, limit %d", q.what, q.quota.Used, q.add, q.quota.Max)}
		}
	}
	return &res, nil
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
	defer d.locks.lock("server:" + plan.name)()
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
			"key": map[string]any{"mode": plan.key.mode, "name": res.keyName}, "security_group": plan.group,
			"floating_ip": plan.floating, "volume_gb": plan.volumeGB,
			"existing_ports": portIDs(res.ports), "existing_volumes": volumeIDs(res.volumes), "new_port": plan.freshNIC,
		}, "verdict": "allowed by the policy and the quotas"})
	}

	report := progressReporter(ctx, req)
	var undos []undoStep
	rollback := func(cause error) *mcp.CallToolResult {
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
		defer cancel()
		var undone, stuck []string
		for i := len(undos) - 1; i >= 0; i-- {
			if err := undos[i].run(rctx); err != nil {
				slog.Error("a rollback step failed", "what", undos[i].what, "error", err)
				stuck = append(stuck, undos[i].what)
				continue
			}
			undone = append(undone, undos[i].what)
			m.rolledBack = append(m.rolledBack, undos[i].what)
		}
		return fail(ctx, rolledBackNote(cause, undone, stuck))
	}

	// the key pair
	var keyInfo keyReport
	switch plan.key.mode {
	case "existing":
		keyInfo = d.existingKey(plan, res.keyName)
	case "import":
		report("importing the key pair")
		if err := d.Client.ImportKeypair(ctx, res.keyName, plan.key.public.Line); err != nil {
			return fail(ctx, err), nil
		}
		m.did("keypair", res.keyName)
		undos = append(undos, undoStep{"key pair " + res.keyName, func(c context.Context) error { return d.Client.DeleteKeypair(c, res.keyName) }})
		keyInfo = keyReport{Name: res.keyName, Fingerprint: plan.key.public.Fingerprint}
	case "generate":
		report("generating the key pair")
		pair, err := d.Keys.Create(res.keyName, plan.key.typ)
		if err != nil {
			return fail(ctx, fmt.Errorf("creating the key: %w", err)), nil
		}
		m.did("key-files", res.keyName)
		undos = append(undos, undoStep{"key files " + res.keyName, func(context.Context) error { return d.Keys.Remove(res.keyName) }})
		if err := d.Client.ImportKeypair(ctx, res.keyName, pair.PublicKey); err != nil {
			return rollback(err), nil
		}
		m.did("keypair", res.keyName)
		undos = append(undos, undoStep{"key pair " + res.keyName, func(c context.Context) error { return d.Client.DeleteKeypair(c, res.keyName) }})
		keyInfo = keyReport{Name: res.keyName, Fingerprint: pair.Fingerprint, PrivateKeyPath: pair.PrivateKeyPath}
	}

	// the security group: only a new port has a use for it
	if plan.freshNIC && !plan.explicitGroup {
		report("preparing the SSH security group")
		access, err := d.Client.EnsureSSHAccess(ctx, plan.group, plan.sources)
		if access != nil && (access.GroupCreated || len(access.RuleIDs) > 0) {
			if access.GroupCreated {
				m.did("security-group", access.GroupID)
			}
			for _, id := range access.RuleIDs {
				m.did("security-group-rule", id)
			}
			undos = append(undos, undoStep{"SSH access in security group " + plan.group, func(c context.Context) error { return d.Client.RemoveSSHAccess(c, access) }})
		}
		if err != nil {
			return rollback(err), nil
		}
	}

	// the server
	report("creating the server")
	metadata := map[string]string{}
	for k, v := range plan.metadata {
		metadata[k] = v
	}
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
	options := devstack.CreateServerOptions{
		Name: plan.name, ImageID: res.image.ID, FlavorID: res.flavor.ID, KeyName: res.keyName,
		AvailabilityZone: d.Config.Defaults.AvailabilityZone, UserData: plan.userData,
		Metadata: metadata, BootVolumeGB: plan.volumeGB, PortIDs: portIDs(res.ports), VolumeIDs: volumeIDs(res.volumes),
	}
	if plan.freshNIC {
		options.NetworkID, options.SecurityGroup = res.network.ID, plan.group
	}
	id, err := d.Client.CreateServer(ctx, options)
	if err != nil {
		return rollback(d.explainAttachFailure(ctx, res, err)), nil
	}
	m.did("server", id)
	label := "server " + plan.name
	if len(res.ports)+len(res.volumes) > 0 {
		label += " (its existing ports and volumes are released, not deleted)"
	}
	undos = append(undos, undoStep{label, func(c context.Context) error { return d.Client.DeleteServer(c, id) }})
	var warnings []string
	var server *devstack.Server
	if plan.wait {
		waitCtx, cancel := context.WithTimeout(ctx, d.Policy.Wait(0))
		last, err := d.Client.Wait(waitCtx, id, d.PollInterval, func(s devstack.Server) bool { return s.Status == "ACTIVE" },
			func(s devstack.Server) { report("the server is " + s.Status) })
		cancel()
		switch {
		case err != nil && ctx.Err() != nil:
			// the client went away: the server stays, and the audit log says so
			return fail(ctx, &devstack.Error{Code: devstack.CodeTimeout, Message: fmt.Sprintf("the call was cancelled; the server %s (%s) was created and may still be building: see get_server", plan.name, id)}), nil
		case err != nil && waitCtx.Err() != nil:
			warnings = append(warnings, fmt.Sprintf("the server was still building after %d seconds (the policy's limit): check get_server before using it", int(d.Policy.Wait(0).Seconds())))
			server = last
		case err != nil:
			return rollback(err), nil
		case last.Status == "ERROR":
			fault := sanitizeLine(last.Fault, 200)
			return rollback(&devstack.Error{Code: devstack.CodeCloudError, Message: "the server went to ERROR (the cloud's fault text, untrusted: " + fault + ")"}), nil
		default:
			server = last
		}
	}
	if server == nil {
		server = &devstack.Server{ID: id, Name: plan.name, Status: "BUILD", ImageID: res.image.ID, ImageName: res.image.Name, FlavorName: res.flavor.Name, KeyName: res.keyName, Metadata: metadata}
		warnings = append(warnings, "the server is still building (wait was false): use get_server to see when it is ACTIVE")
	}

	if plan.floating && server.Status == "ACTIVE" {
		report("allocating the floating IP")
		port := ""
		if len(res.ports) > 0 {
			port = res.ports[0].ID // the first existing port is the one the address goes on
		}
		fip, err := d.Client.AttachFloatingIP(ctx, res.floatNet.ID, id, port)
		if err != nil {
			return rollback(err), nil
		}
		m.did("floating-ip", fip.ID)
		if refreshed, err := d.Client.FindServer(ctx, id); err == nil {
			server = refreshed
		}
		// Nova lists a new floating IP only once its network cache has caught up
		if !slices.ContainsFunc(server.Addresses, func(a devstack.Address) bool { return a.Addr == fip.Address }) {
			server.Addresses = append(server.Addresses, devstack.Address{Addr: fip.Address, Floating: true})
		}
	}

	answer, err := d.createdAnswer(ctx, *server, res, keyInfo, false, warnings)
	if err != nil {
		return fail(ctx, err), nil
	}
	return ok(ctx, answer)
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
	image := res.image
	out := map[string]any{"id": s.ID, "name": s.Name, "status": s.Status, "already_existed": already, "keypair": key}
	var fixed, floating string
	for _, a := range s.Addresses {
		switch {
		case a.Floating && floating == "":
			floating = a.Addr
		case !a.Floating && fixed == "":
			fixed = a.Addr
		}
	}
	if fixed != "" {
		out["fixed_ip"] = fixed
	}
	if floating != "" {
		out["address"] = floating
	} else if fixed != "" {
		out["address"] = fixed
	}
	if s.ImageName == "" {
		s.ImageName = image.Name
	}
	if host, reason := d.inventoryHost(s, image.AdminUser); reason != "" {
		if s.Status == "ACTIVE" {
			warnings = append(warnings, "no inventory entry: "+reason)
		}
	} else {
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
	}
	sizes := map[string]int{}
	for _, v := range res.volumes {
		sizes[v.ID] = v.SizeGB
	}
	ports, volumes, more := d.attachmentsAnswer(ctx, s.ID, portIDs(res.ports), volumeIDs(res.volumes), sizes, res.networks)
	if len(ports) > 0 {
		out["ports"] = ports
	}
	if len(volumes) > 0 {
		out["volumes"] = volumes
	}
	warnings = append(warnings, more...)
	if len(res.ports) > 0 {
		warnings = append(warnings, "the existing ports are attached as they are: their security groups and addresses are not changed by this server, so security_group and ssh_source_cidr do not apply to them")
	}
	if len(warnings) > 0 {
		out["warnings"] = warnings
	}
	return out, nil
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
	if err := d.Policy.Managed(d.managed(*s)); err != nil {
		return nil, err
	}
	return s, nil
}

// power is start, stop and reboot.
func (d Deps) power(verb string) mutateFunc {
	return func(ctx context.Context, req mcp.CallToolRequest, m *mutation) (*mcp.CallToolResult, error) {
		args := argsOf(req)
		allowed := []string{"server", "wait", "dry_run"}
		if verb == "reboot" {
			allowed = append(allowed, "hard")
		}
		if err := args.only(allowed...); err != nil {
			return fail(ctx, err), nil
		}
		wait, err := args.flag("wait", true)
		if err != nil {
			return fail(ctx, err), nil
		}
		dry, err := args.flag("dry_run", false)
		if err != nil {
			return fail(ctx, err), nil
		}
		hard, err := args.flag("hard", false)
		if err != nil {
			return fail(ctx, err), nil
		}
		s, err := d.managedServer(ctx, args)
		if err != nil {
			return fail(ctx, err), nil
		}
		defer d.locks.lock("server:" + s.Name)()
		if s, err = d.Client.FindServer(ctx, s.ID); err != nil {
			return fail(ctx, err), nil
		}

		action, target := devstack.Action(verb), "ACTIVE"
		switch {
		case verb == "start" && s.Status == "ACTIVE", verb == "stop" && s.Status == "SHUTOFF":
			return ok(ctx, map[string]any{"id": s.ID, "name": s.Name, "status": s.Status, "changed": false})
		case verb == "start" && s.Status == "SHUTOFF":
		case verb == "stop" && s.Status == "ACTIVE":
			target = "SHUTOFF"
		case verb == "reboot" && s.Status == "ACTIVE":
			if hard {
				action = devstack.ActionHardReboot
			}
		default:
			return fail(ctx, conflictf("a server in status %s cannot be asked to %s", sanitizeLine(s.Status, 20), verb)), nil
		}
		if dry {
			return ok(ctx, map[string]any{"dry_run": true, "would": verb, "server": s.Name})
		}
		if err := d.Client.Do(ctx, s.ID, action); err != nil {
			return fail(ctx, err), nil
		}
		m.did("server", s.ID)
		answer := map[string]any{"id": s.ID, "name": s.Name, "status": s.Status, "changed": true}
		if wait {
			report := progressReporter(ctx, req)
			waitCtx, cancel := context.WithTimeout(ctx, d.Policy.Wait(0))
			last, err := d.Client.Wait(waitCtx, s.ID, d.PollInterval, func(s devstack.Server) bool { return s.Status == target },
				func(s devstack.Server) { report("the server is " + s.Status) })
			cancel()
			switch {
			case err != nil && ctx.Err() != nil:
				return fail(ctx, err), nil
			case err != nil && waitCtx.Err() != nil:
				answer["warnings"] = []string{"the server had not reached " + target + " when the policy's wait limit ended: check get_server"}
			case err != nil:
				return fail(ctx, err), nil
			default:
				answer["status"] = last.Status
			}
		}
		return ok(ctx, answer)
	}
}

func (d Deps) deleteServer(ctx context.Context, req mcp.CallToolRequest, m *mutation) (*mcp.CallToolResult, error) {
	args := argsOf(req)
	if err := args.only("server", "confirm_name", "delete_floating_ip", "delete_keypair", "dry_run"); err != nil {
		return fail(ctx, err), nil
	}
	confirm, err := args.text("confirm_name", true)
	if err != nil {
		return fail(ctx, err), nil
	}
	releaseFloating, err := args.flag("delete_floating_ip", true)
	if err != nil {
		return fail(ctx, err), nil
	}
	deleteKey, err := args.flag("delete_keypair", false)
	if err != nil {
		return fail(ctx, err), nil
	}
	dry, err := args.flag("dry_run", false)
	if err != nil {
		return fail(ctx, err), nil
	}
	s, err := d.managedServer(ctx, args)
	if cloudErr, isCloud := err.(*devstack.Error); isCloud && cloudErr.Code == devstack.CodeNotFound {
		return ok(ctx, map[string]any{"deleted": false, "already_absent": true})
	}
	if err != nil {
		return fail(ctx, err), nil
	}
	if err := d.Policy.Confirm(confirm, s.Name); err != nil {
		return fail(ctx, err), nil
	}
	defer d.locks.lock("server:" + s.Name)()
	if dry {
		return ok(ctx, map[string]any{"dry_run": true, "would_delete": map[string]any{"server": s.Name, "id": s.ID}})
	}

	answer := map[string]any{"id": s.ID, "name": s.Name}
	var warnings []string
	if releaseFloating && d.Policy.FloatingIP() == nil {
		fip, err := d.Client.ServerFloatingIP(ctx, s.ID)
		if err != nil {
			return fail(ctx, err), nil
		}
		if fip != nil && fip.Managed {
			if err := d.Client.DetachFloatingIP(ctx, *fip, true); err != nil {
				return fail(ctx, err), nil
			}
			m.did("floating-ip", fip.ID)
			answer["released_floating_ip"] = fip.Address
		}
	}
	if err := d.Client.DeleteServer(ctx, s.ID); err != nil {
		return fail(ctx, err), nil
	}
	m.did("server", s.ID)
	answer["deleted"] = true
	if released := metadataIDs(*s, portsMetadata); len(released) > 0 {
		answer["released_ports"] = released
	}
	if released := metadataIDs(*s, volumesMetadata); len(released) > 0 {
		answer["released_volumes"] = released
	}

	if deleteKey && s.KeyName != "" {
		switch {
		case !d.Policy.IsManagedName(s.KeyName):
			warnings = append(warnings, "the key pair "+sanitizeLine(s.KeyName, 64)+" was not created by this server: kept")
		case d.keyInUse(ctx, s):
			warnings = append(warnings, "the key pair "+sanitizeLine(s.KeyName, 64)+" is used by another server: kept")
		default:
			if err := d.Client.DeleteKeypair(ctx, s.KeyName); err != nil {
				warnings = append(warnings, "the key pair could not be deleted: "+describeMessage(err))
				break
			}
			m.did("keypair", s.KeyName)
			answer["deleted_keypair"] = s.KeyName
			if keys.ValidateName(s.KeyName) == nil && d.localKeyExists(s.KeyName) {
				if err := d.Keys.Remove(s.KeyName); err != nil {
					warnings = append(warnings, "the local key files could not be removed")
				} else {
					m.did("key-files", s.KeyName)
				}
			}
		}
	}
	if len(warnings) > 0 {
		answer["warnings"] = warnings
	}
	return ok(ctx, answer)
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
	if err := d.Policy.FloatingIP(); err != nil {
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
	defer d.locks.lock("server:" + s.Name)()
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
	m.did("floating-ip", fip.ID)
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
	defer d.locks.lock("server:" + s.Name)()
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
	m.did("floating-ip", current.ID)
	return ok(ctx, map[string]any{"id": s.ID, "name": s.Name, "address": current.Address, "released": current.Managed, "changed": true})
}
