package devstack

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/gophercloud/gophercloud/v2"
	"github.com/gophercloud/gophercloud/v2/openstack"
	"github.com/gophercloud/gophercloud/v2/openstack/compute/v2/flavors"
	"github.com/gophercloud/gophercloud/v2/openstack/compute/v2/keypairs"
	"github.com/gophercloud/gophercloud/v2/openstack/compute/v2/servers"
	"github.com/gophercloud/gophercloud/v2/openstack/image/v2/images"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/extensions/external"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/networks"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/subnets"
)

// maxListed bounds what a listing returns: a project with more than this is
// not what this server is for, and the model's context is finite.
const maxListed = 1000

var uuidPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// serviceClient returns the client of a service, finding it in the catalog the
// first time: Neutron and Glance are asked for their versions when a client is
// made, which is not worth repeating at every call.
func (c *Client) serviceClient(provider *gophercloud.ProviderClient, kind string,
	make func(*gophercloud.ProviderClient, gophercloud.EndpointOpts) (*gophercloud.ServiceClient, error),
) (*gophercloud.ServiceClient, error) {
	c.servicesMu.Lock()
	defer c.servicesMu.Unlock()
	if sc, ok := c.services[kind]; ok {
		return sc, nil
	}
	sc, err := make(provider, c.endpointOpts())
	if err != nil {
		return nil, err
	}
	if c.services == nil {
		c.services = map[string]*gophercloud.ServiceClient{}
	}
	c.services[kind] = sc
	return sc, nil
}

func (c *Client) compute(ctx context.Context) (*gophercloud.ServiceClient, error) {
	return c.typed(ctx, "compute", openstack.NewComputeV2)
}

func (c *Client) network(ctx context.Context) (*gophercloud.ServiceClient, error) {
	return c.typed(ctx, "network", openstack.NewNetworkV2)
}

func (c *Client) image(ctx context.Context) (*gophercloud.ServiceClient, error) {
	return c.typed(ctx, "image", openstack.NewImageV2)
}

func (c *Client) typed(ctx context.Context, kind string,
	make func(*gophercloud.ProviderClient, gophercloud.EndpointOpts) (*gophercloud.ServiceClient, error),
) (*gophercloud.ServiceClient, error) {
	provider, err := c.session(ctx)
	if err != nil {
		return nil, err
	}
	sc, err := c.serviceClient(provider, kind, make)
	if err != nil {
		return nil, c.classify(ctx, kind, err)
	}
	return sc, nil
}

// Images lists the images.
func (c *Client) Images(ctx context.Context) ([]Image, error) {
	sc, err := c.image(ctx)
	if err != nil {
		return nil, err
	}
	pages, err := images.List(sc, images.ListOpts{}).AllPages(ctx)
	if err != nil {
		return nil, c.classify(ctx, "listing the images", err)
	}
	listed, err := images.ExtractImages(pages)
	if err != nil {
		return nil, c.classify(ctx, "reading the images", err)
	}
	out := make([]Image, 0, len(listed))
	for _, i := range listed {
		image := Image{ID: i.ID, Name: i.Name, Status: string(i.Status), MinDiskGB: i.MinDiskGigabytes, MinRAMMB: i.MinRAMMegabytes}
		if user, ok := i.Properties["os_admin_user"].(string); ok {
			image.AdminUser = user
		}
		out = append(out, image)
	}
	return limit(out), nil
}

// Flavors lists the flavors.
func (c *Client) Flavors(ctx context.Context) ([]Flavor, error) {
	sc, err := c.compute(ctx)
	if err != nil {
		return nil, err
	}
	pages, err := flavors.ListDetail(sc, flavors.ListOpts{}).AllPages(ctx)
	if err != nil {
		return nil, c.classify(ctx, "listing the flavors", err)
	}
	listed, err := flavors.ExtractFlavors(pages)
	if err != nil {
		return nil, c.classify(ctx, "reading the flavors", err)
	}
	out := make([]Flavor, 0, len(listed))
	for _, f := range listed {
		out = append(out, Flavor{ID: f.ID, Name: f.Name, VCPUs: f.VCPUs, RAMMB: f.RAM, DiskGB: f.Disk})
	}
	return limit(out), nil
}

// Networks lists the networks with the CIDRs of their subnets.
func (c *Client) Networks(ctx context.Context) ([]Network, error) {
	sc, err := c.network(ctx)
	if err != nil {
		return nil, err
	}
	pages, err := networks.List(sc, networks.ListOpts{}).AllPages(ctx)
	if err != nil {
		return nil, c.classify(ctx, "listing the networks", err)
	}
	var listed []struct {
		networks.Network
		external.NetworkExternalExt
	}
	if err := networks.ExtractNetworksInto(pages, &listed); err != nil {
		return nil, c.classify(ctx, "reading the networks", err)
	}

	cidrs := map[string][]string{}
	subnetPages, err := subnets.List(sc, subnets.ListOpts{}).AllPages(ctx)
	if err != nil {
		return nil, c.classify(ctx, "listing the subnets", err)
	}
	listedSubnets, err := subnets.ExtractSubnets(subnetPages)
	if err != nil {
		return nil, c.classify(ctx, "reading the subnets", err)
	}
	for _, s := range listedSubnets {
		cidrs[s.NetworkID] = append(cidrs[s.NetworkID], s.CIDR)
	}

	out := make([]Network, 0, len(listed))
	for _, n := range listed {
		out = append(out, Network{ID: n.ID, Name: n.Name, External: n.External, CIDRs: cidrs[n.ID]})
	}
	return limit(out), nil
}

// Keypairs lists the key pairs: names and fingerprints, never key material.
func (c *Client) Keypairs(ctx context.Context) ([]Keypair, error) {
	sc, err := c.compute(ctx)
	if err != nil {
		return nil, err
	}
	pages, err := keypairs.List(sc, keypairs.ListOpts{}).AllPages(ctx)
	if err != nil {
		return nil, c.classify(ctx, "listing the key pairs", err)
	}
	listed, err := keypairs.ExtractKeyPairs(pages)
	if err != nil {
		return nil, c.classify(ctx, "reading the key pairs", err)
	}
	out := make([]Keypair, 0, len(listed))
	for _, k := range listed {
		out = append(out, Keypair{Name: k.Name, Type: k.Type, Fingerprint: k.Fingerprint})
	}
	return limit(out), nil
}

// Servers lists the servers, with the names of their images and flavors.
func (c *Client) Servers(ctx context.Context) ([]Server, error) {
	sc, err := c.compute(ctx)
	if err != nil {
		return nil, err
	}
	pages, err := servers.List(sc, servers.ListOpts{}).AllPages(ctx)
	if err != nil {
		return nil, c.classify(ctx, "listing the servers", err)
	}
	listed, err := servers.ExtractServers(pages)
	if err != nil {
		return nil, c.classify(ctx, "reading the servers", err)
	}
	return c.describe(ctx, limit(listed))
}

// FindServer finds a server by id or by name. Nova does not keep names unique:
// a name that matches several servers is a conflict that lists their ids, never
// a pick.
func (c *Client) FindServer(ctx context.Context, ref string) (*Server, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return nil, &Error{Code: CodeInvalidArgument, Message: "a server name or id is required"}
	}
	if uuidPattern.MatchString(ref) {
		sc, err := c.compute(ctx)
		if err != nil {
			return nil, err
		}
		got, err := servers.Get(ctx, sc, ref).Extract()
		if err != nil {
			return nil, c.classify(ctx, "finding the server", err)
		}
		described, err := c.describe(ctx, []servers.Server{*got})
		if err != nil {
			return nil, err
		}
		return &described[0], nil
	}
	all, err := c.Servers(ctx)
	if err != nil {
		return nil, err
	}
	var matches []Server
	for _, s := range all {
		if s.Name == ref {
			matches = append(matches, s)
		}
	}
	switch len(matches) {
	case 0:
		return nil, &Error{Code: CodeNotFound, Message: "no server is named " + truncate(ref)}
	case 1:
		return &matches[0], nil
	}
	ids := make([]string, len(matches))
	for i, s := range matches {
		ids[i] = s.ID
	}
	sort.Strings(ids)
	return nil, &Error{Code: CodeConflict, Message: fmt.Sprintf("%d servers are named %s: use the id (%s)", len(matches), truncate(ref), strings.Join(ids, ", "))}
}

// ConsoleLog returns the last lines of a server's console.
func (c *Client) ConsoleLog(ctx context.Context, id string, lines int) (string, error) {
	sc, err := c.compute(ctx)
	if err != nil {
		return "", err
	}
	output, err := servers.ShowConsoleOutput(ctx, sc, id, servers.ShowConsoleOutputOpts{Length: lines}).Extract()
	if err != nil {
		return "", c.classify(ctx, "reading the console log", err)
	}
	return strings.TrimRight(output, "\n"), nil
}

// describe turns Nova's servers into ours. The flavors are needed (the
// capacity limits count vCPUs and RAM), the images only for their names.
func (c *Client) describe(ctx context.Context, listed []servers.Server) ([]Server, error) {
	flavorList, err := c.Flavors(ctx)
	if err != nil {
		return nil, err
	}
	flavorByID := map[string]Flavor{}
	for _, f := range flavorList {
		flavorByID[f.ID] = f
	}
	imageByID := map[string]Image{}
	if imageList, err := c.Images(ctx); err == nil {
		for _, i := range imageList {
			imageByID[i.ID] = i
		}
	}

	out := make([]Server, 0, len(listed))
	for _, s := range listed {
		server := Server{
			ID: s.ID, Name: s.Name, Status: s.Status, KeyName: s.KeyName, Created: s.Created,
			Metadata: s.Metadata, Fault: s.Fault.Message,
		}
		if id, ok := s.Flavor["id"].(string); ok {
			server.FlavorID = id
			f := flavorByID[id]
			server.FlavorName, server.FlavorVCPUs, server.FlavorRAMMB, server.FlavorDiskGB = f.Name, f.VCPUs, f.RAMMB, f.DiskGB
		}
		if id, ok := s.Image["id"].(string); ok {
			server.ImageID = id
			server.ImageName = imageByID[id].Name
		}
		for _, group := range s.SecurityGroups {
			if name, ok := group["name"].(string); ok {
				server.SecurityGroups = append(server.SecurityGroups, name)
			}
		}
		server.Addresses = addresses(s.Addresses)
		out = append(out, server)
	}
	return out, nil
}

// addresses flattens Nova's addresses (a map from network name to a list), in
// a stable order.
func addresses(raw map[string]any) []Address {
	names := make([]string, 0, len(raw))
	for name := range raw {
		names = append(names, name)
	}
	sort.Strings(names)
	var out []Address
	for _, name := range names {
		list, _ := raw[name].([]any)
		for _, item := range list {
			entry, _ := item.(map[string]any)
			addr, _ := entry["addr"].(string)
			if addr == "" {
				continue
			}
			kind, _ := entry["OS-EXT-IPS:type"].(string)
			out = append(out, Address{Network: name, Addr: addr, Floating: kind == "floating"})
		}
	}
	return out
}

func limit[T any](list []T) []T {
	if len(list) > maxListed {
		return list[:maxListed]
	}
	return list
}
