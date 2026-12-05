package devstack

// Security groups and their ingress rules.

import (
	"context"
	"net/netip"

	"github.com/gophercloud/gophercloud/v2"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/extensions/attributestags"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/extensions/security/groups"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/extensions/security/rules"
)

// SecurityGroup is a Neutron security group with its ingress rules.
type SecurityGroup struct {
	ID string
	// Name, Description and Tags are text of the cloud: untrusted.
	Name, Description string
	Tags              []string
	Rules             []SecurityRule
}

// SecurityRule is an ingress rule. It has a source CIDR or a source group, or
// neither, which means from anywhere. Min and Max are 0 for all ports.
type SecurityRule struct {
	ID, Protocol            string
	Min, Max                int
	SourceCIDR, SourceGroup string
}

func toSecurityGroup(g groups.SecGroup) SecurityGroup {
	out := SecurityGroup{ID: g.ID, Name: g.Name, Description: g.Description, Tags: g.Tags}
	for _, r := range g.Rules {
		if r.Direction == string(rules.DirIngress) {
			protocol := r.Protocol
			if protocol == "ipv6-icmp" || protocol == "icmpv6" {
				protocol = "icmp" // Neutron's names for icmp over IPv6
			}
			out.Rules = append(out.Rules, SecurityRule{ID: r.ID, Protocol: protocol, Min: r.PortRangeMin, Max: r.PortRangeMax, SourceCIDR: r.RemoteIPPrefix, SourceGroup: r.RemoteGroupID})
		}
	}
	return out
}

// SecurityGroups lists the security groups of the project.
func (c *Client) SecurityGroups(ctx context.Context) ([]SecurityGroup, error) {
	sc, err := c.network(ctx)
	if err != nil {
		return nil, err
	}
	pages, err := groups.List(sc, groups.ListOpts{}).AllPages(ctx)
	if err != nil {
		return nil, c.classify(ctx, "listing the security groups", err)
	}
	found, err := groups.ExtractGroups(pages)
	if err != nil {
		return nil, c.classify(ctx, "reading the security groups", err)
	}
	out := make([]SecurityGroup, 0, len(found))
	for _, g := range found {
		out = append(out, toSecurityGroup(g))
	}
	return out, nil
}

// CreateSecurityGroup creates a group and tags it. A group that cannot be
// tagged would be nobody's: it is removed again.
func (c *Client) CreateSecurityGroup(ctx context.Context, name, description string, tags []string) (*SecurityGroup, error) {
	sc, err := c.network(ctx)
	if err != nil {
		return nil, err
	}
	created, err := groups.Create(ctx, sc, groups.CreateOpts{Name: name, Description: description}).Extract()
	if err != nil {
		return nil, c.classify(ctx, "creating the security group", err)
	}
	group := toSecurityGroup(*created)
	set, err := attributestags.ReplaceAll(ctx, sc, "security-groups", group.ID, attributestags.ReplaceAllOpts{Tags: tags}).Extract()
	if err != nil {
		failure := c.classify(ctx, "tagging the security group", err)
		if undo := c.DeleteSecurityGroup(context.WithoutCancel(ctx), group.ID); undo != nil {
			return &group, failure
		}
		return nil, failure
	}
	group.Tags = set
	return &group, nil
}

// AddIngressRule adds a rule to a group and returns its id. The rule has a
// source CIDR or a source group.
func (c *Client) AddIngressRule(ctx context.Context, groupID string, r SecurityRule) (string, error) {
	sc, err := c.network(ctx)
	if err != nil {
		return "", err
	}
	opts := rules.CreateOpts{
		Direction: rules.DirIngress, EtherType: rules.EtherType4, Protocol: rules.RuleProtocol(r.Protocol),
		PortRangeMin: r.Min, PortRangeMax: r.Max, RemoteIPPrefix: r.SourceCIDR, RemoteGroupID: r.SourceGroup, SecGroupID: groupID,
	}
	if prefix, err := netip.ParsePrefix(r.SourceCIDR); err == nil {
		opts.EtherType = etherType(prefix)
	}
	created, err := rules.Create(ctx, sc, opts).Extract()
	if err != nil {
		return "", c.classify(ctx, "adding the rule", err)
	}
	return created.ID, nil
}

// DeleteRule removes a rule; one that is already gone is not an error.
func (c *Client) DeleteRule(ctx context.Context, id string) error {
	sc, err := c.network(ctx)
	if err != nil {
		return err
	}
	if err := rules.Delete(ctx, sc, id).ExtractErr(); err != nil && !gophercloud.ResponseCodeIs(err, 404) {
		return c.classify(ctx, "removing the rule", err)
	}
	return nil
}

// DeleteSecurityGroup deletes a group; one that is already gone is not an error.
func (c *Client) DeleteSecurityGroup(ctx context.Context, id string) error {
	sc, err := c.network(ctx)
	if err != nil {
		return err
	}
	if err := groups.Delete(ctx, sc, id).ExtractErr(); err != nil && !gophercloud.ResponseCodeIs(err, 404) {
		return c.classify(ctx, "deleting the security group", err)
	}
	return nil
}
