package devstack

// The ports and volumes this server creates, tags, attachments.

import (
	"context"
	"slices"

	"github.com/gophercloud/gophercloud/v2"
	"github.com/gophercloud/gophercloud/v2/openstack/blockstorage/v3/volumes"
	"github.com/gophercloud/gophercloud/v2/openstack/compute/v2/attachinterfaces"
	"github.com/gophercloud/gophercloud/v2/openstack/compute/v2/servers"
	"github.com/gophercloud/gophercloud/v2/openstack/compute/v2/volumeattach"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/extensions/attributestags"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/extensions/security/groups"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/ports"
)

// CreatePortOptions is what a new port is made of.
type CreatePortOptions struct {
	Name, NetworkID string
	// FixedIP, if not empty, is the address to take.
	FixedIP          string
	SecurityGroupIDs []string
	Tags             []string
}

// CreatePort creates a port and tags it. A port that cannot be tagged would be
// nobody's: it is removed again.
func (c *Client) CreatePort(ctx context.Context, o CreatePortOptions) (*Port, error) {
	sc, err := c.network(ctx)
	if err != nil {
		return nil, err
	}
	opts := ports.CreateOpts{Name: o.Name, NetworkID: o.NetworkID}
	if o.FixedIP != "" {
		opts.FixedIPs = []ports.IP{{IPAddress: o.FixedIP}}
	}
	if len(o.SecurityGroupIDs) > 0 {
		opts.SecurityGroups = &o.SecurityGroupIDs
	}
	created, err := ports.Create(ctx, sc, opts).Extract()
	if err != nil {
		return nil, c.classify(ctx, "creating the port", err)
	}
	port := toPort(*created)
	if len(o.Tags) > 0 {
		tags, err := attributestags.ReplaceAll(ctx, sc, "ports", port.ID, attributestags.ReplaceAllOpts{Tags: o.Tags}).Extract()
		if err != nil {
			failure := c.classify(ctx, "tagging the port", err)
			if undo := c.DeletePort(context.WithoutCancel(ctx), port.ID); undo != nil {
				return &port, failure
			}
			return nil, failure
		}
		port.Tags = tags
	}
	return &port, nil
}

// DeletePort deletes a port; one that is already gone is not an error.
func (c *Client) DeletePort(ctx context.Context, id string) error {
	sc, err := c.network(ctx)
	if err != nil {
		return err
	}
	if err := ports.Delete(ctx, sc, id).ExtractErr(); err != nil && !gophercloud.ResponseCodeIs(err, 404) {
		return c.classify(ctx, "deleting the port", err)
	}
	return nil
}

// ChangePortTags adds and removes tags of a port.
func (c *Client) ChangePortTags(ctx context.Context, id string, add, remove []string) error {
	sc, err := c.network(ctx)
	if err != nil {
		return err
	}
	for _, tag := range remove {
		if err := attributestags.Delete(ctx, sc, "ports", id, tag).ExtractErr(); err != nil && !gophercloud.ResponseCodeIs(err, 404) {
			return c.classify(ctx, "removing a tag of the port", err)
		}
	}
	for _, tag := range add {
		if err := attributestags.Add(ctx, sc, "ports", id, tag).ExtractErr(); err != nil {
			return c.classify(ctx, "tagging the port", err)
		}
	}
	return nil
}

// SecurityGroupID returns the id of the security group of this name, or "".
func (c *Client) SecurityGroupID(ctx context.Context, name string) (string, error) {
	sc, err := c.network(ctx)
	if err != nil {
		return "", err
	}
	pages, err := groups.List(sc, groups.ListOpts{Name: name}).AllPages(ctx)
	if err != nil {
		return "", c.classify(ctx, "listing the security groups", err)
	}
	found, err := groups.ExtractGroups(pages)
	if err != nil {
		return "", c.classify(ctx, "reading the security groups", err)
	}
	i := slices.IndexFunc(found, func(g groups.SecGroup) bool { return g.Name == name })
	if i < 0 {
		return "", nil
	}
	return found[i].ID, nil
}

// CreateVolume asks Cinder for an empty volume, which is still being created
// when this returns.
func (c *Client) CreateVolume(ctx context.Context, name string, sizeGB int, volumeType string, metadata map[string]string) (*Volume, error) {
	sc, err := c.blockStorage(ctx)
	if err != nil {
		return nil, err
	}
	created, err := volumes.Create(ctx, sc, volumes.CreateOpts{Name: name, Size: sizeGB, VolumeType: volumeType, Metadata: metadata}, nil).Extract()
	if err != nil {
		return nil, c.classify(ctx, "creating the volume", err)
	}
	v := toVolume(*created)
	return &v, nil
}

// Volume reads one volume.
func (c *Client) Volume(ctx context.Context, id string) (*Volume, error) {
	sc, err := c.blockStorage(ctx)
	if err != nil {
		return nil, err
	}
	found, err := volumes.Get(ctx, sc, id).Extract()
	if err != nil {
		return nil, c.classify(ctx, "reading the volume", err)
	}
	v := toVolume(*found)
	return &v, nil
}

// DeleteVolume deletes a volume; one that is already gone is not an error.
func (c *Client) DeleteVolume(ctx context.Context, id string) error {
	sc, err := c.blockStorage(ctx)
	if err != nil {
		return err
	}
	if err := volumes.Delete(ctx, sc, id, volumes.DeleteOpts{}).ExtractErr(); err != nil && !gophercloud.ResponseCodeIs(err, 404) {
		return c.classify(ctx, "deleting the volume", err)
	}
	return nil
}

// SetVolumeMetadata replaces the metadata of a volume.
func (c *Client) SetVolumeMetadata(ctx context.Context, id string, metadata map[string]string) error {
	sc, err := c.blockStorage(ctx)
	if err != nil {
		return err
	}
	if _, err := volumes.Update(ctx, sc, id, volumes.UpdateOpts{Metadata: metadata}).Extract(); err != nil {
		return c.classify(ctx, "changing the metadata of the volume", err)
	}
	return nil
}

// ChangeServerMetadata sets and removes metadata keys of a server.
func (c *Client) ChangeServerMetadata(ctx context.Context, id string, set map[string]string, remove []string) error {
	sc, err := c.compute(ctx)
	if err != nil {
		return err
	}
	for _, key := range remove {
		if err := servers.DeleteMetadatum(ctx, sc, id, key).ExtractErr(); err != nil && !gophercloud.ResponseCodeIs(err, 404) {
			return c.classify(ctx, "removing metadata of the server", err)
		}
	}
	if len(set) > 0 {
		if _, err := servers.UpdateMetadata(ctx, sc, id, servers.MetadataOpts(set)).Extract(); err != nil {
			return c.classify(ctx, "changing the metadata of the server", err)
		}
	}
	return nil
}

// AttachVolume attaches a volume to a server; it stays when the server goes.
func (c *Client) AttachVolume(ctx context.Context, serverID, volumeID string) error {
	sc, err := c.compute(ctx)
	if err != nil {
		return err
	}
	if _, err := volumeattach.Create(ctx, sc, serverID, volumeattach.CreateOpts{VolumeID: volumeID}).Extract(); err != nil {
		return c.classify(ctx, "attaching the volume", err)
	}
	return nil
}

// DetachVolume asks for a volume to be detached; one that is not attached is
// not an error. The detach is not over when this returns.
func (c *Client) DetachVolume(ctx context.Context, serverID, volumeID string) error {
	sc, err := c.compute(ctx)
	if err != nil {
		return err
	}
	if err := volumeattach.Delete(ctx, sc, serverID, volumeID).ExtractErr(); err != nil && !gophercloud.ResponseCodeIs(err, 404) {
		return c.classify(ctx, "detaching the volume", err)
	}
	return nil
}

// AttachPort attaches a port to a server.
func (c *Client) AttachPort(ctx context.Context, serverID, portID string) error {
	sc, err := c.compute(ctx)
	if err != nil {
		return err
	}
	if _, err := attachinterfaces.Create(ctx, sc, serverID, attachinterfaces.CreateOpts{PortID: portID}).Extract(); err != nil {
		return c.classify(ctx, "attaching the port", err)
	}
	return nil
}

// DetachPort asks for a port to be detached; one that is not attached is not
// an error. The port is not deleted: this server creates its own ports in
// Neutron, and Nova keeps the ports it was given.
func (c *Client) DetachPort(ctx context.Context, serverID, portID string) error {
	sc, err := c.compute(ctx)
	if err != nil {
		return err
	}
	if err := attachinterfaces.Delete(ctx, sc, serverID, portID).ExtractErr(); err != nil && !gophercloud.ResponseCodeIs(err, 404) {
		return c.classify(ctx, "detaching the port", err)
	}
	return nil
}
