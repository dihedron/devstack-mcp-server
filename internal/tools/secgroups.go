package tools

// Security groups: what a new server or port may have, and the tools that make
// and change the groups this server created. Groups of others are never
// written, manage.unmanaged or not: they decide who reaches other machines.

import (
	"context"
	"log/slog"
	"slices"
	"strings"

	"github.com/dihedron/devstack-mcp-server/internal/config"
	"github.com/dihedron/devstack-mcp-server/internal/devstack"
	"github.com/dihedron/devstack-mcp-server/internal/policy"
	"github.com/mark3labs/mcp-go/mcp"
)

const (
	// securityGroupLock serialises every change of the security groups: rules
	// refer to other groups.
	securityGroupLock = "security-groups"
	// maxServerGroups bounds the groups named for a server, which its
	// metadata records.
	maxServerGroups = 5

	kindSecurityGroup = "security-group"
	kindRule          = "security-group-rule"
	groupDescription  = "created by devstack-mcp-server"
)

func (d Deps) securityGroupTools() []entry {
	changes := []string{config.FeatureSecurityGroupCreate, config.FeatureSecurityGroupDelete, config.FeatureSecurityGroupRules}
	var tools []entry
	if d.usesAny(append(changes, config.FeatureServerCreate, config.FeaturePortCreate)) {
		tools = append(tools, read(readOnly("list_security_groups", "Lists the security groups you may give a server or a port, with their ingress rules: those this server created (the only ones you can change), the SSH group and the ones the policy allows. "+untrustedNote), d.listSecurityGroups))
	}
	group := mcp.WithString("group", mcp.Required(), mcp.Description("A security group this server created, by name (with or without the policy's prefix) or id."))
	ruleHelp := `A rule is {"port": "8080" or "8000-8999", "protocol": "tcp" (default), "udp" or "icmp" (no port), and exactly one of "source_cidr": "10.0.0.0/8" or "source_group": "<name of a group this server created, or the group itself>"}. A source_group rule admits traffic from the FIXED addresses of that group's servers.`
	offer := func(feature string, e entry) {
		if d.Policy.Enabled(feature) {
			tools = append(tools, e)
		}
	}
	offer(config.FeatureSecurityGroupCreate, entry{tool: mutatingTool("create_security_group",
		"Creates a security group with its ingress rules, all or nothing, within what the policy allows to be opened. "+ruleHelp, false, true,
		mcp.WithString("name", mcp.Required(), mcp.Description("The name: lower case letters, digits and '-'. The policy's prefix is put in front.")),
		mcp.WithArray("rules", mcp.Items(map[string]any{"type": "object"}), mcp.Description("The ingress rules."))),
		handler: d.mutate("create_security_group", d.createSecurityGroup)})
	offer(config.FeatureSecurityGroupRules, entry{tool: mutatingTool("add_security_group_rule",
		"Adds an ingress rule to a group this server created; it applies at once to every server of the group. "+ruleHelp, false, true,
		group, mcp.WithObject("rule", mcp.Required(), mcp.Description("The rule."))),
		handler: d.mutate("add_security_group_rule", d.addSecurityGroupRule)})
	offer(config.FeatureSecurityGroupRules, entry{tool: mutatingTool("remove_security_group_rule",
		"Removes an ingress rule of a group this server created.", true, true,
		group, mcp.WithString("rule_id", mcp.Required(), mcp.Description("The id of the rule, from list_security_groups."))),
		handler: d.mutate("remove_security_group_rule", d.removeSecurityGroupRule)})
	offer(config.FeatureSecurityGroupDelete, entry{tool: mutatingTool("delete_security_group",
		"Deletes a group this server created, once no port uses it and no other group's rule names it.", true, true,
		group, mcp.WithString("confirm_name", mcp.Required(), mcp.Description("The name of the group, to confirm."))),
		handler: d.mutate("delete_security_group", d.deleteSecurityGroup)})
	return tools
}

func (d Deps) managedGroup(g devstack.SecurityGroup) bool {
	return slices.Contains(g.Tags, managedTag) && d.Policy.MatchesPrefix(g.Name) && g.Name != d.Config.Defaults.SecurityGroup
}

// matchGroups are the groups a reference may mean: the id, else the exact
// name, else the managed group of that name with the policy's prefix.
func (d Deps) matchGroups(all []devstack.SecurityGroup, ref string) []devstack.SecurityGroup {
	var byName, prefixed []devstack.SecurityGroup
	full, err := d.Policy.ServerName(ref)
	for _, g := range all {
		switch {
		case g.ID == ref:
			return []devstack.SecurityGroup{g}
		case g.Name == ref:
			byName = append(byName, g)
		case err == nil && g.Name == full && d.managedGroup(g):
			prefixed = append(prefixed, g)
		}
	}
	if len(byName) > 0 {
		return byName
	}
	return prefixed
}

func oneGroup(found []devstack.SecurityGroup, ref string) (*devstack.SecurityGroup, error) {
	switch len(found) {
	case 0:
		return nil, notFoundf("no security group is named %s", sanitizeLine(ref, 60))
	case 1:
		return &found[0], nil
	}
	return nil, conflictf("several security groups are named %s: use the id", sanitizeLine(ref, 60))
}

// attachableGroups are the ids and names of the groups named for a new server
// or port: each one this server created, the configured one or one the policy
// lists. Both come sorted, without repetitions.
func (d Deps) attachableGroups(ctx context.Context, refs []string) (ids, names []string, err error) {
	if len(refs) == 0 {
		return nil, nil, nil
	}
	all, err := d.Client.SecurityGroups(ctx)
	if err != nil {
		return nil, nil, err
	}
	def := d.Config.Defaults.SecurityGroup
	for _, ref := range refs {
		found := d.matchGroups(all, ref)
		allowed := d.Policy.ListedSecurityGroup(ref, def)
		if len(found) == 1 {
			if d.managedGroup(found[0]) && !allowed {
				if err := d.mayChange(tagMark(found[0].Tags)); err != nil {
					return nil, nil, err
				}
				allowed = true
			}
			allowed = allowed || d.Policy.ListedSecurityGroup(found[0].Name, def)
		}
		if !allowed {
			return nil, nil, &policy.Error{Code: policy.CodeDenied, Rule: "allowed_security_groups", Message: "the security group " + sanitizeLine(ref, 60) + " is not one this server created or the policy allows"}
		}
		g, err := oneGroup(found, ref)
		if err != nil {
			return nil, nil, err
		}
		ids = append(ids, g.ID)
		names = append(names, sanitizeLine(g.Name, maxName))
	}
	slices.Sort(ids)
	slices.Sort(names)
	return slices.Compact(ids), slices.Compact(names), nil
}

// ownGroup finds a group that may be changed.
func (d Deps) ownGroup(all []devstack.SecurityGroup, ref string) (*devstack.SecurityGroup, error) {
	g, err := oneGroup(d.matchGroups(all, ref), ref)
	if err != nil {
		return nil, err
	}
	if !d.managedGroup(*g) {
		return nil, &policy.Error{Code: policy.CodeNotManaged, Rule: "security_group", Message: "the security group " + sanitizeLine(g.Name, 60) + " is not one this server created and may change"}
	}
	if err := d.mayChange(tagMark(g.Tags)); err != nil {
		return nil, err
	}
	return g, nil
}

// ---- rules --------------------------------------------------------------------

// ruleSpec is a rule the agent asked for.
type ruleSpec struct {
	ports  config.PortRange
	cidr   string
	source string // reference to a source group
}

// parseRule reads one rule and checks what needs no look at the cloud.
func (d Deps) parseRule(value any) (r ruleSpec, err error) {
	object, isObject := value.(map[string]any)
	if !isObject {
		return r, invalidArgf(`a rule is an object such as {"port": "8080", "source_cidr": "10.0.0.0/8"}`)
	}
	fields := sub(object)
	if err := fields.only("port", "protocol", "source_cidr", "source_group"); err != nil {
		return r, err
	}
	var protocol, port, cidr string
	for key, into := range map[string]*string{"protocol": &protocol, "port": &port, "source_cidr": &cidr, "source_group": &r.source} {
		if *into, err = fields.text(key, false); err != nil {
			return r, err
		}
	}
	if (cidr == "") == (r.source == "") {
		return r, invalidArgf("a rule has exactly one source: source_cidr or source_group")
	}
	if r.ports, err = d.Policy.IngressPorts(protocol, port); err != nil {
		return r, err
	}
	if cidr != "" {
		prefix, err := d.Policy.IngressSource(r.ports, cidr)
		if err != nil {
			return r, err
		}
		r.cidr = prefix.String()
	}
	return r, nil
}

// resolveRule turns the source group of a rule into its id. self is the group
// the rule is for; its id is empty while it is not made yet.
func (d Deps) resolveRule(all []devstack.SecurityGroup, spec ruleSpec, self devstack.SecurityGroup) (r devstack.SecurityRule, toSelf bool, err error) {
	r = devstack.SecurityRule{Protocol: spec.ports.Protocol, Min: spec.ports.Min, Max: spec.ports.Max, SourceCIDR: spec.cidr}
	if spec.source == "" {
		return r, false, nil
	}
	if full, nameErr := d.Policy.ServerName(spec.source); spec.source == self.Name || (self.ID != "" && spec.source == self.ID) || (nameErr == nil && full == self.Name) {
		r.SourceGroup = self.ID
		return r, true, nil
	}
	source, err := d.ownGroup(all, spec.source)
	if err != nil {
		return r, false, err
	}
	r.SourceGroup = source.ID
	return r, false, nil
}

// ruleKey is what makes two rules the same.
func ruleKey(r devstack.SecurityRule) string {
	return strings.Join([]string{r.Protocol, config.PortRange{Protocol: r.Protocol, Min: r.Min, Max: r.Max}.Ports(), r.SourceCIDR, r.SourceGroup}, "|")
}

func ruleKeys(list []devstack.SecurityRule) []string {
	out := make([]string, 0, len(list))
	for _, r := range list {
		out = append(out, ruleKey(r))
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// ---- the tools ----------------------------------------------------------------

func groupAnswer(g devstack.SecurityGroup, all []devstack.SecurityGroup) map[string]any {
	rules := []map[string]any{}
	for _, r := range g.Rules {
		rule := map[string]any{"id": r.ID, "protocol": sanitizeLine(r.Protocol, 10)}
		if r.Min != 0 || r.Max != 0 {
			rule["port"] = config.PortRange{Min: r.Min, Max: r.Max}.Ports()
		}
		if r.SourceCIDR != "" {
			rule["source_cidr"] = sanitizeLine(r.SourceCIDR, 50)
		}
		if r.SourceGroup != "" {
			name := r.SourceGroup
			if i := slices.IndexFunc(all, func(o devstack.SecurityGroup) bool { return o.ID == r.SourceGroup }); i >= 0 {
				name = all[i].Name
			}
			rule["source_group"] = sanitizeLine(name, maxName)
		}
		rules = append(rules, rule)
	}
	return map[string]any{"id": g.ID, "name": sanitizeLine(g.Name, maxName), "rules": rules}
}

func (d Deps) listSecurityGroups(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	if err := argsOf(req).only(); err != nil {
		return fail(ctx, err), nil
	}
	all, err := d.Client.SecurityGroups(ctx)
	if err != nil {
		return fail(ctx, err), nil
	}
	def := d.Config.Defaults.SecurityGroup
	list := []map[string]any{}
	for _, g := range all {
		managed := d.managedGroup(g)
		if !managed && !d.Policy.ListedSecurityGroup(g.Name, def) {
			continue
		}
		answer := groupAnswer(g, all)
		answer["managed"], answer["ssh_group"], answer["owner"] = managed, g.Name == def, d.ownerOf(tagMark(g.Tags))
		answer["untrusted"] = map[string]any{"description": sanitizeLine(g.Description, 200)}
		list = append(list, answer)
	}
	return ok(ctx, map[string]any{"security_groups": list, "note": untrustedNote})
}

// groupPlan is a group to be created, its rules checked.
type groupPlan struct {
	name  string
	rules []ruleSpec
	dry   bool
}

func (d Deps) parseGroup(args arguments) (p groupPlan, err error) {
	if err = args.only("name", "rules", "dry_run"); err != nil {
		return p, err
	}
	name, err := args.text("name", true)
	if err != nil {
		return p, err
	}
	if p.name, err = d.Policy.ServerName(name); err != nil {
		return p, err
	}
	if p.name == d.Config.Defaults.SecurityGroup {
		return p, invalidArgf("%s is the SSH group of the policy: choose another name", p.name)
	}
	list, isList := args["rules"].([]any)
	if args["rules"] != nil && !isList {
		return p, invalidArgf(`the argument "rules" must be a list of rules`)
	}
	if err := d.Policy.NewRules(0, len(list)); err != nil {
		return p, err
	}
	for _, item := range list {
		r, err := d.parseRule(item)
		if err != nil {
			return p, err
		}
		p.rules = append(p.rules, r)
	}
	p.dry, err = args.flag("dry_run", false)
	return p, err
}

func (d Deps) createSecurityGroup(ctx context.Context, req mcp.CallToolRequest, m *mutation) (*mcp.CallToolResult, error) {
	plan, err := d.parseGroup(argsOf(req))
	if err != nil {
		return fail(ctx, err), nil
	}
	defer d.locks.lock(securityGroupLock)()
	all, err := d.Client.SecurityGroups(ctx)
	if err != nil {
		return fail(ctx, err), nil
	}
	self := devstack.SecurityGroup{Name: plan.name}
	existing := slices.IndexFunc(all, func(g devstack.SecurityGroup) bool { return g.Name == plan.name })
	if existing >= 0 {
		self.ID = all[existing].ID
	}
	rules := make([]devstack.SecurityRule, len(plan.rules))
	toSelf := make([]bool, len(plan.rules))
	for i, spec := range plan.rules {
		if rules[i], toSelf[i], err = d.resolveRule(all, spec, self); err != nil {
			return fail(ctx, err), nil
		}
	}
	if existing >= 0 {
		g := all[existing]
		if !d.managedGroup(g) || d.mayChange(tagMark(g.Tags)) != nil || !slices.Equal(ruleKeys(g.Rules), ruleKeys(rules)) {
			return fail(ctx, conflictf("a security group named %s already exists (%s) and it is not the one these arguments describe", plan.name, g.ID)), nil
		}
		answer := groupAnswer(g, all)
		answer["already_existed"] = true
		return ok(ctx, answer)
	}
	if err := d.Policy.NewSecurityGroup(d.countGroups(all)); err != nil {
		return fail(ctx, err), nil
	}
	if plan.dry {
		return ok(ctx, map[string]any{"dry_run": true, "would_create": map[string]any{"security_group": plan.name, "rules": len(rules)}})
	}
	g, err := d.makeGroup(ctx, plan.name, rules, toSelf, m)
	if err != nil {
		return fail(ctx, err), nil
	}
	answer := groupAnswer(*g, append(all, *g))
	answer["already_existed"] = false
	return ok(ctx, answer)
}

// countGroups counts the groups this server created.
func (d Deps) countGroups(all []devstack.SecurityGroup) (n int) {
	for _, g := range all {
		if d.managedGroup(g) {
			n++
		}
	}
	return n
}

// makeGroup creates the group and its rules, or nothing.
func (d Deps) makeGroup(ctx context.Context, name string, rules []devstack.SecurityRule, toSelf []bool, m *mutation) (*devstack.SecurityGroup, error) {
	g, err := d.Client.CreateSecurityGroup(ctx, name, groupDescription, d.markTags([]string{managedTag}))
	if g != nil {
		m.did(kindSecurityGroup, g.ID)
	}
	if err != nil {
		return nil, err
	}
	g.Rules = nil // the group is new: only the rules added here are reported
	for i, r := range rules {
		if toSelf[i] {
			r.SourceGroup = g.ID
		}
		if r.ID, err = d.Client.AddIngressRule(ctx, g.ID, r); err != nil {
			return nil, d.removeNewGroup(ctx, *g, err, m)
		}
		m.did(kindRule, r.ID)
		g.Rules = append(g.Rules, r)
	}
	return g, nil
}

// removeNewGroup takes back a group whose rules could not all be added.
func (d Deps) removeNewGroup(ctx context.Context, g devstack.SecurityGroup, cause error, m *mutation) error {
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
	defer cancel()
	what := "security group " + g.Name
	if err := d.Client.DeleteSecurityGroup(rctx, g.ID); err != nil {
		slog.Error("a rollback step failed", "what", what, "error", err)
		return rolledBackNote(cause, nil, []string{what})
	}
	m.rolledBack = append(m.rolledBack, what)
	return rolledBackNote(cause, []string{what}, nil)
}

// changeGroup reads what the calls on an existing group share: the group
// reference, the dry run and, under the lock, all the groups.
func (d Deps) changeGroup(ctx context.Context, args arguments) (ref string, dry bool, all []devstack.SecurityGroup, unlock func(), err error) {
	if ref, err = d.reference(args, "group", "security group"); err != nil {
		return ref, false, nil, nil, err
	}
	if dry, err = args.flag("dry_run", false); err != nil {
		return ref, false, nil, nil, err
	}
	unlock = d.locks.lock(securityGroupLock)
	if all, err = d.Client.SecurityGroups(ctx); err != nil {
		unlock()
		return ref, false, nil, nil, err
	}
	return ref, dry, all, unlock, nil
}

func (d Deps) addSecurityGroupRule(ctx context.Context, req mcp.CallToolRequest, m *mutation) (*mcp.CallToolResult, error) {
	args := argsOf(req)
	if err := args.only("group", "rule", "dry_run"); err != nil {
		return fail(ctx, err), nil
	}
	spec, err := d.parseRule(args["rule"])
	if err != nil {
		return fail(ctx, err), nil
	}
	ref, dry, all, unlock, err := d.changeGroup(ctx, args)
	if err != nil {
		return fail(ctx, err), nil
	}
	defer unlock()
	g, err := d.ownGroup(all, ref)
	if err != nil {
		return fail(ctx, err), nil
	}
	rule, _, err := d.resolveRule(all, spec, *g)
	if err != nil {
		return fail(ctx, err), nil
	}
	if i := slices.IndexFunc(g.Rules, func(r devstack.SecurityRule) bool { return ruleKey(r) == ruleKey(rule) }); i >= 0 {
		return ok(ctx, map[string]any{"id": g.ID, "name": g.Name, "rule_id": g.Rules[i].ID, "changed": false})
	}
	if err := d.Policy.NewRules(len(g.Rules), 1); err != nil {
		return fail(ctx, err), nil
	}
	if dry {
		return ok(ctx, map[string]any{"dry_run": true, "would_add_rule_to": g.Name})
	}
	id, err := d.Client.AddIngressRule(ctx, g.ID, rule)
	if err != nil {
		return fail(ctx, err), nil
	}
	m.did(kindRule, id)
	return ok(ctx, map[string]any{"id": g.ID, "name": g.Name, "rule_id": id, "changed": true})
}

func (d Deps) removeSecurityGroupRule(ctx context.Context, req mcp.CallToolRequest, m *mutation) (*mcp.CallToolResult, error) {
	args := argsOf(req)
	if err := args.only("group", "rule_id", "dry_run"); err != nil {
		return fail(ctx, err), nil
	}
	ruleID, err := args.text("rule_id", true)
	if err != nil {
		return fail(ctx, err), nil
	}
	ref, dry, all, unlock, err := d.changeGroup(ctx, args)
	if err != nil {
		return fail(ctx, err), nil
	}
	defer unlock()
	g, err := d.ownGroup(all, ref)
	if err != nil {
		return fail(ctx, err), nil
	}
	// only a rule of this group: an id of another group's rule is not deleted
	if !slices.ContainsFunc(g.Rules, func(r devstack.SecurityRule) bool { return r.ID == ruleID }) {
		return ok(ctx, map[string]any{"id": g.ID, "name": g.Name, "changed": false})
	}
	if dry {
		return ok(ctx, map[string]any{"dry_run": true, "would_remove_rule_of": g.Name})
	}
	if err := d.Client.DeleteRule(ctx, ruleID); err != nil {
		return fail(ctx, err), nil
	}
	m.did(kindRule, ruleID)
	return ok(ctx, map[string]any{"id": g.ID, "name": g.Name, "changed": true})
}

// groupUsers are the ports that have the group and the other groups whose
// rules name it.
func (d Deps) groupUsers(ctx context.Context, g devstack.SecurityGroup, all []devstack.SecurityGroup) ([]string, error) {
	ports, err := d.Client.Ports(ctx)
	if err != nil {
		return nil, err
	}
	var users []string
	for _, p := range ports {
		if slices.Contains(p.SecurityGroups, g.ID) {
			users = append(users, "port "+p.ID)
		}
	}
	for _, other := range all {
		if other.ID != g.ID && slices.ContainsFunc(other.Rules, func(r devstack.SecurityRule) bool { return r.SourceGroup == g.ID }) {
			users = append(users, "a rule of "+sanitizeLine(other.Name, 60))
		}
	}
	return users, nil
}

func (d Deps) deleteSecurityGroup(ctx context.Context, req mcp.CallToolRequest, m *mutation) (*mcp.CallToolResult, error) {
	args := argsOf(req)
	if err := args.only("group", "confirm_name", "dry_run"); err != nil {
		return fail(ctx, err), nil
	}
	confirm, err := args.text("confirm_name", true)
	if err != nil {
		return fail(ctx, err), nil
	}
	ref, dry, all, unlock, err := d.changeGroup(ctx, args)
	if err != nil {
		return fail(ctx, err), nil
	}
	defer unlock()
	if len(d.matchGroups(all, ref)) == 0 {
		return ok(ctx, map[string]any{"deleted": false, "already_absent": true})
	}
	g, err := d.ownGroup(all, ref)
	if err != nil {
		return fail(ctx, err), nil
	}
	if err := d.Policy.Confirm(confirm, g.Name, ref); err != nil {
		return fail(ctx, err), nil
	}
	users, err := d.groupUsers(ctx, *g, all)
	if err != nil {
		return fail(ctx, err), nil
	}
	if len(users) > 0 {
		return fail(ctx, conflictf("the security group %s is still used by %s", g.Name, strings.Join(users[:min(len(users), 10)], ", "))), nil
	}
	if dry {
		return ok(ctx, map[string]any{"dry_run": true, "would_delete": g.Name})
	}
	if err := d.Client.DeleteSecurityGroup(ctx, g.ID); err != nil {
		return fail(ctx, err), nil
	}
	m.did(kindSecurityGroup, g.ID)
	return ok(ctx, map[string]any{"id": g.ID, "name": g.Name, "deleted": true})
}
