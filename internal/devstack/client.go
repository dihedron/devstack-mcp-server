// Package devstack is the client of the DevStack (OpenStack) cloud: it
// authenticates with the credentials of clouds.yaml, replaces expired tokens,
// and exposes the few operations the tools need, with errors that carry a
// stable code and never a credential.
package devstack

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dihedron/devstack-mcp-server/internal/config"
	"github.com/gophercloud/gophercloud/v2"
	"github.com/gophercloud/gophercloud/v2/openstack"
)

// DefaultTimeout is how long one HTTP request to the cloud may take.
const DefaultTimeout = 30 * time.Second

// Option configures a Client.
type Option func(*Client)

// WithTimeout sets how long one HTTP request to the cloud may take.
func WithTimeout(d time.Duration) Option { return func(c *Client) { c.timeout = d } }

// Source reads the cloud entry, credentials included, from where it is kept.
type Source func(context.Context) (*config.Cloud, error)

// WithSource makes the client read the cloud entry at the first call, and again
// when the cloud refuses the credentials. The cloud given to New then only has
// a name and a CA bundle.
func WithSource(source Source) Option { return func(c *Client) { c.source = source } }

// Client talks to one cloud. It is safe for concurrent use.
type Client struct {
	cloud   atomic.Pointer[config.Cloud]
	source  Source
	timeout time.Duration
	http    *http.Client

	// authMu serialises the first authentication; current is the authenticated
	// provider, read without a lock (by errors too, to scrub the token)
	authMu  sync.Mutex
	current atomic.Pointer[gophercloud.ProviderClient]

	// services caches the client of each service, found in the catalog once
	servicesMu sync.Mutex
	services   map[string]*gophercloud.ServiceClient
}

// New prepares a client for a cloud: it checks what it can without the network
// (the way to authenticate, the CA bundle) and authenticates at the first call.
func New(cloud *config.Cloud, opts ...Option) (*Client, error) {
	c := &Client{timeout: DefaultTimeout}
	c.cloud.Store(cloud)
	for _, opt := range opts {
		opt(c)
	}
	if c.source == nil {
		if _, err := authOptions(cloud); err != nil {
			return nil, err
		}
	}
	tlsConfig, err := c.tlsConfig()
	if err != nil {
		return nil, err
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = tlsConfig
	c.http = &http.Client{Transport: transport, Timeout: c.timeout}
	return c, nil
}

// tlsConfig verifies the cloud's certificates, against the system roots plus
// the CA bundle of clouds.yaml, unless clouds.yaml switches verification off.
func (c *Client) tlsConfig() (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	cloud := c.cloud.Load()
	if !cloud.TLSVerify() {
		cfg.InsecureSkipVerify = true //nolint:gosec // G402: only when clouds.yaml says verify: false, which the policy file must have allowed (config.LoadCloud)
		return cfg, nil
	}
	if cloud.CACert == "" {
		return cfg, nil
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	pemBytes, err := os.ReadFile(filepath.Clean(config.ExpandPath(cloud.CACert))) //nolint:gosec // G304, G703: the path is the operator's own clouds.yaml
	if err != nil {
		return nil, fmt.Errorf("reading cacert: %w", err)
	}
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("cacert %s holds no PEM certificate", cloud.CACert)
	}
	cfg.RootCAs = pool
	return cfg, nil
}

// authOptions maps the cloud's credentials to gophercloud's.
func authOptions(cloud *config.Cloud) (gophercloud.AuthOptions, error) {
	a := cloud.Auth
	opts := gophercloud.AuthOptions{IdentityEndpoint: a.AuthURL, AllowReauth: true}
	switch cloud.AuthType {
	case "", "password", "v3password":
		return opts, passwordOptions(a, &opts)
	case "v3applicationcredential":
		opts.ApplicationCredentialID = a.ApplicationCredentialID
		opts.ApplicationCredentialName = a.ApplicationCredentialName
		opts.ApplicationCredentialSecret = a.ApplicationCredentialSecret.Reveal()
		if a.ApplicationCredentialID == "" {
			opts.Username, opts.UserID = a.Username, a.UserID
			opts.DomainName, opts.DomainID = a.UserDomainName, a.UserDomainID
		}
		return opts, nil
	}
	return opts, fmt.Errorf("auth_type %q is not supported", cloud.AuthType)
}

// passwordOptions adds the user, the password and the project's scope.
func passwordOptions(a config.Auth, opts *gophercloud.AuthOptions) error {
	if a.UserDomainName == "" && a.UserDomainID == "" {
		return errors.New("password authentication needs auth.user_domain_name or auth.user_domain_id in clouds.yaml")
	}
	if a.ProjectName == "" && a.ProjectID == "" {
		return errors.New("password authentication needs auth.project_name or auth.project_id in clouds.yaml")
	}
	opts.Username, opts.UserID, opts.Password = a.Username, a.UserID, a.Password.Reveal()
	opts.DomainName, opts.DomainID = a.UserDomainName, a.UserDomainID
	if a.ProjectID != "" {
		opts.Scope = &gophercloud.AuthScope{ProjectID: a.ProjectID}
		return nil
	}
	// the project's domain is the user's unless clouds.yaml says otherwise
	scope := &gophercloud.AuthScope{ProjectName: a.ProjectName, DomainName: a.ProjectDomainName, DomainID: a.ProjectDomainID}
	if scope.DomainName == "" && scope.DomainID == "" {
		scope.DomainName, scope.DomainID = a.UserDomainName, a.UserDomainID
	}
	opts.Scope = scope
	return nil
}

// secrets are the values that must never appear in a message: the
// credentials and the current token.
func (c *Client) secrets() []string {
	cloud := c.cloud.Load()
	secrets := []string{cloud.Auth.Password.Reveal(), cloud.Auth.ApplicationCredentialSecret.Reveal()}
	if provider := c.current.Load(); provider != nil {
		secrets = append(secrets, provider.Token())
	}
	return secrets
}

// session returns the authenticated provider, authenticating at the first
// call: concurrent first calls share one authentication, and gophercloud
// replaces an expired token once, transparently.
func (c *Client) session(ctx context.Context) (*gophercloud.ProviderClient, error) {
	if provider := c.current.Load(); provider != nil {
		return provider, nil
	}
	c.authMu.Lock()
	defer c.authMu.Unlock()
	if provider := c.current.Load(); provider != nil {
		return provider, nil
	}
	if c.source != nil {
		if err := c.fetch(ctx); err != nil {
			return nil, err
		}
	}
	provider, err := c.login(ctx)
	if err != nil {
		return nil, err
	}
	if c.source != nil {
		provider.ReauthFunc = c.reauth(provider)
	}
	c.current.Store(provider)
	return provider, nil
}

// fetch reads the cloud entry from its source. Nothing else is tried if that
// fails.
func (c *Client) fetch(ctx context.Context) error {
	cloud, err := c.source(ctx)
	if err != nil {
		return &Error{Code: CodeCloudAuthFailed, Message: truncate("the credentials could not be read: " + err.Error()), err: err}
	}
	c.cloud.Store(cloud)
	return nil
}

// login authenticates with the cloud entry at hand.
func (c *Client) login(ctx context.Context) (*gophercloud.ProviderClient, error) {
	opts, err := authOptions(c.cloud.Load())
	if err != nil {
		return nil, &Error{Code: CodeInvalidArgument, Message: err.Error(), err: err}
	}
	provider, err := openstack.NewClient(opts.IdentityEndpoint)
	if err != nil {
		return nil, &Error{Code: CodeInvalidArgument, Message: "the auth_url is not valid", err: err}
	}
	provider.HTTPClient = *c.http
	provider.UserAgent.Prepend("devstack-mcp-server")
	if err := openstack.Authenticate(ctx, provider, opts); err != nil {
		return nil, c.classifyLogin(ctx, err)
	}
	return provider, nil
}

// reauth replaces an expired token. When the cloud refuses the credentials the
// source is read again once, so that a rotation needs no restart.
func (c *Client) reauth(provider *gophercloud.ProviderClient) func(context.Context) error {
	return func(ctx context.Context) error {
		fresh, err := c.login(ctx)
		var e *Error
		if errors.As(err, &e) && e.Code == CodeCloudAuthFailed {
			if err = c.fetch(ctx); err == nil {
				fresh, err = c.login(ctx)
			}
		}
		if err != nil {
			return err
		}
		provider.CopyTokenFrom(fresh)
		return nil
	}
}

// endpointOpts selects the endpoint of a service in the catalog.
func (c *Client) endpointOpts() gophercloud.EndpointOpts {
	cloud := c.cloud.Load()
	availability := strings.TrimSuffix(strings.ToLower(cloud.Interface), "url")
	if availability == "" {
		availability = "public"
	}
	return gophercloud.EndpointOpts{Region: cloud.RegionName, Availability: gophercloud.Availability(availability)}
}

// classifyLogin is classify for the authentication request: whatever Keystone
// says it did not find there is part of the credentials, so it must not pass
// for a missing resource.
func (c *Client) classifyLogin(ctx context.Context, err error) error {
	classified := c.classify(ctx, "authenticating", err)
	var e *Error
	if errors.As(classified, &e) && e.Code == CodeNotFound {
		e.Code = CodeCloudAuthFailed
	}
	return classified
}
