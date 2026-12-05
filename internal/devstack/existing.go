package devstack

import (
	"context"
	"sort"

	"github.com/gophercloud/gophercloud/v2"
	"github.com/gophercloud/gophercloud/v2/openstack"
	"github.com/gophercloud/gophercloud/v2/openstack/blockstorage/v3/volumes"
	"github.com/gophercloud/gophercloud/v2/openstack/compute/v2/volumeattach"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/ports"
)

func (c *Client) blockStorage(ctx context.Context) (*gophercloud.ServiceClient, error) {
	return c.typed(ctx, "volumev3", openstack.NewBlockStorageV3)
}

func toPort(p ports.Port) Port {
	out := Port{ID: p.ID, Name: p.Name, NetworkID: p.NetworkID, MAC: p.MACAddress, Status: p.Status, DeviceID: p.DeviceID, DeviceOwner: p.DeviceOwner, Tags: p.Tags, SecurityGroups: p.SecurityGroups}
	for _, ip := range p.FixedIPs {
		out.FixedIPs = append(out.FixedIPs, ip.IPAddress)
	}
	return out
}

func toVolume(v volumes.Volume) Volume {
	return Volume{
		ID: v.ID, Name: v.Name, SizeGB: v.Size, Type: v.VolumeType, Status: v.Status,
		Bootable: v.Bootable == "true", Multiattach: v.Multiattach, Attached: len(v.Attachments), Metadata: v.Metadata,
	}
}

// Ports lists the ports of the project.
func (c *Client) Ports(ctx context.Context) ([]Port, error) {
	sc, err := c.network(ctx)
	if err != nil {
		return nil, err
	}
	pages, err := ports.List(sc, ports.ListOpts{}).AllPages(ctx)
	if err != nil {
		return nil, c.classify(ctx, "listing the ports", err)
	}
	listed, err := ports.ExtractPorts(pages)
	if err != nil {
		return nil, c.classify(ctx, "reading the ports", err)
	}
	out := make([]Port, 0, len(listed))
	for _, p := range listed {
		out = append(out, toPort(p))
	}
	return limit(out), nil
}

// Volumes lists the volumes of the project.
func (c *Client) Volumes(ctx context.Context) ([]Volume, error) {
	sc, err := c.blockStorage(ctx)
	if err != nil {
		return nil, err
	}
	pages, err := volumes.List(sc, volumes.ListOpts{}).AllPages(ctx)
	if err != nil {
		return nil, c.classify(ctx, "listing the volumes", err)
	}
	listed, err := volumes.ExtractVolumes(pages)
	if err != nil {
		return nil, c.classify(ctx, "reading the volumes", err)
	}
	out := make([]Volume, 0, len(listed))
	for _, v := range listed {
		out = append(out, toVolume(v))
	}
	return limit(out), nil
}

// ServerPorts lists the ports bound to a server.
func (c *Client) ServerPorts(ctx context.Context, serverID string) ([]Port, error) {
	sc, err := c.network(ctx)
	if err != nil {
		return nil, err
	}
	pages, err := ports.List(sc, ports.ListOpts{DeviceID: serverID}).AllPages(ctx)
	if err != nil {
		return nil, c.classify(ctx, "listing the ports of the server", err)
	}
	listed, err := ports.ExtractPorts(pages)
	if err != nil {
		return nil, c.classify(ctx, "reading the ports of the server", err)
	}
	out := make([]Port, 0, len(listed))
	for _, p := range listed {
		out = append(out, toPort(p))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// ServerVolumes lists the volumes attached to a server, with their devices.
func (c *Client) ServerVolumes(ctx context.Context, serverID string) ([]VolumeAttachment, error) {
	sc, err := c.compute(ctx)
	if err != nil {
		return nil, err
	}
	pages, err := volumeattach.List(sc, serverID).AllPages(ctx)
	if err != nil {
		return nil, c.classify(ctx, "listing the volumes of the server", err)
	}
	listed, err := volumeattach.ExtractVolumeAttachments(pages)
	if err != nil {
		return nil, c.classify(ctx, "reading the volumes of the server", err)
	}
	out := make([]VolumeAttachment, 0, len(listed))
	for _, a := range listed {
		out = append(out, VolumeAttachment{VolumeID: a.VolumeID, Device: a.Device})
	}
	return out, nil
}
