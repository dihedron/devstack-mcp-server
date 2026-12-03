package devstack

import (
	"context"
	"errors"

	"github.com/gophercloud/gophercloud/v2"
	"github.com/gophercloud/gophercloud/v2/openstack"
	"github.com/gophercloud/gophercloud/v2/openstack/compute/v2/limits"
	"github.com/gophercloud/gophercloud/v2/openstack/identity/v3/tokens"
	"github.com/gophercloud/gophercloud/v2/openstack/image/v2/images"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/networks"
	"github.com/gophercloud/gophercloud/v2/pagination"
)

// Quota is a usage against a maximum; a negative maximum means no limit.
type Quota struct {
	Used, Max int
}

// Limits are the compute limits of the project, with the current usage.
type Limits struct {
	Instances, Cores, RAMMB, FloatingIPs Quota
}

// Service is the outcome of probing one service of the cloud.
type Service struct {
	// Name is the service type: compute, network or image.
	Name string
	// Endpoint is the URL the catalog gives.
	Endpoint string
	// Err is why the probe failed, if it did.
	Err error
}

// Report is the outcome of Check.
type Report struct {
	// User and Project are who the token is for.
	User, Project string
	// Services are the probes, in order.
	Services []Service
	// Limits are the compute limits; nil if the compute probe failed.
	Limits *Limits
}

// Failed reports whether any service probe failed.
func (r *Report) Failed() bool {
	for _, s := range r.Services {
		if s.Err != nil {
			return true
		}
	}
	return false
}

// Check authenticates and probes compute, network and image with one cheap
// read each. A service that fails is reported in the Report; only a failure to
// authenticate is an error. Nothing is changed in the cloud.
func (c *Client) Check(ctx context.Context) (*Report, error) {
	provider, err := c.session(ctx)
	if err != nil {
		return nil, err
	}
	report := &Report{}
	if result, ok := provider.GetAuthResult().(tokens.CreateResult); ok {
		if user, err := result.ExtractUser(); err == nil && user != nil {
			report.User = user.Name
		}
		if project, err := result.ExtractProject(); err == nil && project != nil {
			report.Project = project.Name
		}
	}

	limitsOut, limitsErr := c.limits(ctx, provider)
	report.Limits = limitsOut
	report.Services = append(report.Services, c.probe(ctx, "compute", provider, openstack.NewComputeV2, limitsErr, nil))
	report.Services = append(report.Services, c.probe(ctx, "network", provider, openstack.NewNetworkV2, nil, func(sc *gophercloud.ServiceClient) error {
		return firstPage(networks.List(sc, networks.ListOpts{Limit: 1}), ctx)
	}))
	report.Services = append(report.Services, c.probe(ctx, "image", provider, openstack.NewImageV2, nil, func(sc *gophercloud.ServiceClient) error {
		return firstPage(images.List(sc, images.ListOpts{Limit: 1}), ctx)
	}))
	return report, nil
}

// probe finds a service in the catalog and runs its read; known is an error
// already obtained for the service.
func (c *Client) probe(ctx context.Context, name string, provider *gophercloud.ProviderClient,
	newClient func(*gophercloud.ProviderClient, gophercloud.EndpointOpts) (*gophercloud.ServiceClient, error),
	known error, read func(*gophercloud.ServiceClient) error,
) Service {
	service := Service{Name: name}
	sc, err := c.serviceClient(provider, name, newClient)
	if err != nil {
		service.Err = &Error{Code: CodeCloudError, Message: name + ": no endpoint in the catalog for this region and interface", err: err}
		return service
	}
	service.Endpoint = sc.Endpoint
	switch {
	case known != nil:
		service.Err = known
	case read != nil:
		service.Err = c.classify(ctx, name, read(sc))
	}
	return service
}

// firstPage reads the first page of a listing and stops: enough to know the
// service answers.
func firstPage(pager pagination.Pager, ctx context.Context) error {
	err := pager.EachPage(ctx, func(context.Context, pagination.Page) (bool, error) { return false, nil })
	if err != nil && errors.Is(err, pagination.ErrPageNotAvailable) {
		return nil
	}
	return err
}

// Limits returns the compute limits of the project, with the usage.
func (c *Client) Limits(ctx context.Context) (*Limits, error) {
	provider, err := c.session(ctx)
	if err != nil {
		return nil, err
	}
	out, err := c.limits(ctx, provider)
	return out, err
}

func (c *Client) limits(ctx context.Context, provider *gophercloud.ProviderClient) (*Limits, error) {
	sc, err := c.serviceClient(provider, "compute", openstack.NewComputeV2)
	if err != nil {
		return nil, &Error{Code: CodeCloudError, Message: "compute: no endpoint in the catalog for this region and interface", err: err}
	}
	got, err := limits.Get(ctx, sc, limits.GetOpts{}).Extract()
	if err != nil {
		return nil, c.classify(ctx, "reading the compute limits", err)
	}
	a := got.Absolute
	return &Limits{
		Instances:   Quota{Used: a.TotalInstancesUsed, Max: a.MaxTotalInstances},
		Cores:       Quota{Used: a.TotalCoresUsed, Max: a.MaxTotalCores},
		RAMMB:       Quota{Used: a.TotalRAMUsed, Max: a.MaxTotalRAMSize},
		FloatingIPs: Quota{Used: a.TotalFloatingIpsUsed, Max: a.MaxTotalFloatingIps},
	}, nil
}
