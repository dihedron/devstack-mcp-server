package devstack

import (
	"context"
	"net/netip"
	"time"

	"github.com/gophercloud/gophercloud/v2"
	"github.com/gophercloud/gophercloud/v2/openstack/compute/v2/keypairs"
	"github.com/gophercloud/gophercloud/v2/openstack/compute/v2/servers"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/extensions/layer3/floatingips"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/extensions/security/groups"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/extensions/security/rules"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/ports"
)

// floatingTag is what the description of a floating IP says when this server
// allocated it, followed by the id of the server it was made for.
const floatingTag = "managed-by=devstack-mcp-server server="

// ImportKeypair imports a public key as a key pair.
func (c *Client) ImportKeypair(ctx context.Context, name, publicKey string) error {
	sc, err := c.compute(ctx)
	if err != nil {
		return err
	}
	if _, err := keypairs.Create(ctx, sc, keypairs.CreateOpts{Name: name, PublicKey: publicKey}).Extract(); err != nil {
		return c.classify(ctx, "importing the key pair", err)
	}
	return nil
}

// DeleteKeypair deletes a key pair; one that is already gone is not an error.
func (c *Client) DeleteKeypair(ctx context.Context, name string) error {
	sc, err := c.compute(ctx)
	if err != nil {
		return err
	}
	if err := keypairs.Delete(ctx, sc, name, keypairs.DeleteOpts{}).ExtractErr(); err != nil && !gophercloud.ResponseCodeIs(err, 404) {
		return c.classify(ctx, "deleting the key pair", err)
	}
	return nil
}

// EnsureSSHAccess makes sure a security group exists with an ingress rule for
// TCP/22 from each source, creating what is missing and nothing else: a group
// or a rule that is already there is left as it is. The result says what this
// call created.
func (c *Client) EnsureSSHAccess(ctx context.Context, group string, sources []netip.Prefix) (*SSHAccess, error) {
	sc, err := c.network(ctx)
	if err != nil {
		return nil, err
	}
	access := &SSHAccess{GroupName: group}
	pages, err := groups.List(sc, groups.ListOpts{Name: group}).AllPages(ctx)
	if err != nil {
		return nil, c.classify(ctx, "listing the security groups", err)
	}
	found, err := groups.ExtractGroups(pages)
	if err != nil {
		return nil, c.classify(ctx, "reading the security groups", err)
	}
	var existing []rules.SecGroupRule
	for _, g := range found {
		if g.Name == group {
			access.GroupID, existing = g.ID, g.Rules
			break
		}
	}
	if access.GroupID == "" {
		created, err := groups.Create(ctx, sc, groups.CreateOpts{Name: group, Description: "SSH access, created by devstack-mcp-server"}).Extract()
		if err != nil {
			return nil, c.classify(ctx, "creating the security group", err)
		}
		access.GroupID, access.GroupCreated = created.ID, true
	}
	for _, source := range sources {
		if hasSSHRule(existing, source) {
			continue
		}
		rule, err := rules.Create(ctx, sc, rules.CreateOpts{
			Direction: rules.DirIngress, EtherType: etherType(source), Protocol: rules.ProtocolTCP,
			PortRangeMin: 22, PortRangeMax: 22, RemoteIPPrefix: source.String(), SecGroupID: access.GroupID,
		}).Extract()
		if err != nil {
			// what was done so far is for the caller to undo
			return access, c.classify(ctx, "adding the SSH rule", err)
		}
		access.RuleIDs = append(access.RuleIDs, rule.ID)
	}
	return access, nil
}

func etherType(p netip.Prefix) rules.RuleEtherType {
	if p.Addr().Is4() {
		return rules.EtherType4
	}
	return rules.EtherType6
}

func hasSSHRule(existing []rules.SecGroupRule, source netip.Prefix) bool {
	for _, r := range existing {
		if r.Direction != "ingress" || r.Protocol != "tcp" || r.PortRangeMin != 22 || r.PortRangeMax != 22 {
			continue
		}
		if prefix, err := netip.ParsePrefix(r.RemoteIPPrefix); err == nil && prefix.Masked() == source.Masked() {
			return true
		}
	}
	return false
}

// RemoveSSHAccess undoes EnsureSSHAccess: the rules this call added, and the
// group only if this call created it.
func (c *Client) RemoveSSHAccess(ctx context.Context, access *SSHAccess) error {
	if access == nil {
		return nil
	}
	sc, err := c.network(ctx)
	if err != nil {
		return err
	}
	var first error
	for _, id := range access.RuleIDs {
		if err := rules.Delete(ctx, sc, id).ExtractErr(); err != nil && !gophercloud.ResponseCodeIs(err, 404) && first == nil {
			first = c.classify(ctx, "removing the SSH rule", err)
		}
	}
	if access.GroupCreated {
		if err := groups.Delete(ctx, sc, access.GroupID).ExtractErr(); err != nil && !gophercloud.ResponseCodeIs(err, 404) && first == nil {
			first = c.classify(ctx, "removing the security group", err)
		}
	}
	return first
}

// SecurityGroupExists reports whether a security group of this name exists.
func (c *Client) SecurityGroupExists(ctx context.Context, name string) (bool, error) {
	sc, err := c.network(ctx)
	if err != nil {
		return false, err
	}
	pages, err := groups.List(sc, groups.ListOpts{Name: name}).AllPages(ctx)
	if err != nil {
		return false, c.classify(ctx, "listing the security groups", err)
	}
	found, err := groups.ExtractGroups(pages)
	if err != nil {
		return false, c.classify(ctx, "reading the security groups", err)
	}
	for _, g := range found {
		if g.Name == name {
			return true, nil
		}
	}
	return false, nil
}

// CreateServer asks Nova for a server and returns its id at once: the server
// is still building.
func (c *Client) CreateServer(ctx context.Context, o CreateServerOptions) (string, error) {
	sc, err := c.compute(ctx)
	if err != nil {
		return "", err
	}
	opts := servers.CreateOpts{
		Name: o.Name, FlavorRef: o.FlavorID, Metadata: o.Metadata, AvailabilityZone: o.AvailabilityZone,
	}
	var networks []servers.Network
	for _, id := range o.PortIDs {
		networks = append(networks, servers.Network{Port: id})
	}
	opts.Networks = networks
	if o.UserData != "" {
		opts.UserData = []byte(o.UserData)
	}
	if o.BootVolumeGB > 0 {
		opts.BlockDevice = []servers.BlockDevice{{
			UUID: o.ImageID, SourceType: servers.SourceImage, DestinationType: servers.DestinationVolume,
			VolumeSize: o.BootVolumeGB, BootIndex: 0, DeleteOnTermination: true,
		}}
	} else {
		opts.ImageRef = o.ImageID
		if len(o.VolumeIDs) > 0 {
			// with data volumes Nova wants the image's disk in the mapping too
			opts.BlockDevice = []servers.BlockDevice{{
				UUID: o.ImageID, SourceType: servers.SourceImage, DestinationType: servers.DestinationLocal,
				BootIndex: 0, DeleteOnTermination: true,
			}}
		}
	}
	// data volumes: this server, not Nova, decides what is deleted
	for _, id := range o.VolumeIDs {
		opts.BlockDevice = append(opts.BlockDevice, servers.BlockDevice{
			UUID: id, SourceType: servers.SourceVolume, DestinationType: servers.DestinationVolume, BootIndex: -1, DeleteOnTermination: false,
		})
	}
	var builder servers.CreateOptsBuilder = opts
	if o.KeyName != "" {
		builder = keypairs.CreateOptsExt{CreateOptsBuilder: opts, KeyName: o.KeyName}
	}
	created, err := servers.Create(ctx, sc, builder, nil).Extract()
	if err != nil {
		return "", c.classify(ctx, "creating the server", err)
	}
	return created.ID, nil
}

// DeleteServer deletes a server; one that is already gone is not an error.
func (c *Client) DeleteServer(ctx context.Context, id string) error {
	sc, err := c.compute(ctx)
	if err != nil {
		return err
	}
	if err := servers.Delete(ctx, sc, id).ExtractErr(); err != nil && !gophercloud.ResponseCodeIs(err, 404) {
		return c.classify(ctx, "deleting the server", err)
	}
	return nil
}

// Action is something a server can be told to do.
type Action string

// The actions.
const (
	ActionStart      Action = "start"
	ActionStop       Action = "stop"
	ActionSoftReboot Action = "reboot"
	ActionHardReboot Action = "hard-reboot"
	ActionPause      Action = "pause"
	ActionUnpause    Action = "unpause"
	ActionShelve     Action = "shelve"
	ActionUnshelve   Action = "unshelve"
)

// Do tells a server to start, stop or reboot.
func (c *Client) Do(ctx context.Context, id string, action Action) error {
	sc, err := c.compute(ctx)
	if err != nil {
		return err
	}
	switch action {
	case ActionStart:
		err = servers.Start(ctx, sc, id).ExtractErr()
	case ActionStop:
		err = servers.Stop(ctx, sc, id).ExtractErr()
	case ActionSoftReboot:
		err = servers.Reboot(ctx, sc, id, servers.RebootOpts{Type: servers.SoftReboot}).ExtractErr()
	case ActionHardReboot:
		err = servers.Reboot(ctx, sc, id, servers.RebootOpts{Type: servers.HardReboot}).ExtractErr()
	case ActionPause:
		err = servers.Pause(ctx, sc, id).ExtractErr()
	case ActionUnpause:
		err = servers.Unpause(ctx, sc, id).ExtractErr()
	case ActionShelve:
		err = servers.Shelve(ctx, sc, id).ExtractErr()
	case ActionUnshelve:
		err = servers.Unshelve(ctx, sc, id, servers.UnshelveOpts{}).ExtractErr()
	default:
		return &Error{Code: CodeInvalidArgument, Message: "unknown action " + string(action)}
	}
	if err != nil {
		return c.classify(ctx, "asking the server to "+string(action), err)
	}
	return nil
}

// Wait polls a server until done says so or it is in ERROR, calling progress
// after each look. It returns the last state it saw; running out of time is a
// timeout error, with that state too.
func (c *Client) Wait(ctx context.Context, id string, interval time.Duration, done func(Server) bool, progress func(Server)) (*Server, error) {
	var last *Server
	for {
		s, err := c.FindServer(ctx, id)
		if err != nil {
			return last, err
		}
		last = s
		if progress != nil {
			progress(*s)
		}
		if s.Status == "ERROR" || done(*s) {
			return s, nil
		}
		select {
		case <-ctx.Done():
			return last, c.classify(ctx, "waiting for the server", ctx.Err())
		case <-time.After(interval):
		}
	}
}

// serverPort returns the first port of a server.
func (c *Client) serverPort(ctx context.Context, serverID string) (string, error) {
	sc, err := c.network(ctx)
	if err != nil {
		return "", err
	}
	pages, err := ports.List(sc, ports.ListOpts{DeviceID: serverID}).AllPages(ctx)
	if err != nil {
		return "", c.classify(ctx, "listing the ports", err)
	}
	listed, err := ports.ExtractPorts(pages)
	if err != nil {
		return "", c.classify(ctx, "reading the ports", err)
	}
	if len(listed) == 0 {
		return "", &Error{Code: CodeConflict, Message: "the server has no network port yet"}
	}
	return listed[0].ID, nil
}

// AttachFloatingIP allocates a floating IP on a network and associates it with
// the server. The address is tagged as this server's, so that only it is
// released later.
// A portID, if given, is the port to put it on; else the first port of the server.
func (c *Client) AttachFloatingIP(ctx context.Context, networkID, serverID, portID string) (*FloatingIP, error) {
	port := portID
	if port == "" {
		var err error
		if port, err = c.serverPort(ctx, serverID); err != nil {
			return nil, err
		}
	}
	sc, err := c.network(ctx)
	if err != nil {
		return nil, err
	}
	created, err := floatingips.Create(ctx, sc, floatingips.CreateOpts{FloatingNetworkID: networkID, PortID: port, Description: floatingTag + serverID}).Extract()
	if err != nil {
		return nil, c.classify(ctx, "allocating the floating IP", err)
	}
	return toFloating(*created), nil
}

// ServerFloatingIP returns the floating IP of a server, or nil.
func (c *Client) ServerFloatingIP(ctx context.Context, serverID string) (*FloatingIP, error) {
	port, err := c.serverPort(ctx, serverID)
	if err != nil {
		if cloudErr, isCloud := err.(*Error); isCloud && cloudErr.Code == CodeConflict {
			return nil, nil //nolint:nilnil // a server without a port has no floating IP
		}
		return nil, err
	}
	sc, err := c.network(ctx)
	if err != nil {
		return nil, err
	}
	pages, err := floatingips.List(sc, floatingips.ListOpts{PortID: port}).AllPages(ctx)
	if err != nil {
		return nil, c.classify(ctx, "listing the floating IPs", err)
	}
	listed, err := floatingips.ExtractFloatingIPs(pages)
	if err != nil {
		return nil, c.classify(ctx, "reading the floating IPs", err)
	}
	if len(listed) == 0 {
		return nil, nil //nolint:nilnil // no floating IP is an answer, not an error
	}
	return toFloating(listed[0]), nil
}

// DetachFloatingIP dissociates a floating IP from its server and, if release
// is true, deletes it.
func (c *Client) DetachFloatingIP(ctx context.Context, f FloatingIP, release bool) error {
	sc, err := c.network(ctx)
	if err != nil {
		return err
	}
	if release {
		if err := floatingips.Delete(ctx, sc, f.ID).ExtractErr(); err != nil && !gophercloud.ResponseCodeIs(err, 404) {
			return c.classify(ctx, "releasing the floating IP", err)
		}
		return nil
	}
	none := ""
	if _, err := floatingips.Update(ctx, sc, f.ID, floatingips.UpdateOpts{PortID: &none}).Extract(); err != nil {
		return c.classify(ctx, "dissociating the floating IP", err)
	}
	return nil
}

func toFloating(f floatingips.FloatingIP) *FloatingIP {
	return &FloatingIP{
		ID: f.ID, Address: f.FloatingIP, NetworkID: f.FloatingNetworkID, PortID: f.PortID,
		Managed: len(f.Description) > len(floatingTag) && f.Description[:len(floatingTag)] == floatingTag,
	}
}
