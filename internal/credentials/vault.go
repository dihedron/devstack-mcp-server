// Package credentials reads the cloud entry from OpenBao, logging in with the
// SPIFFE identity of this process. What is read is held in memory only: it is
// never written, logged or quoted in an error. Which identity may read which
// secret is decided by the OpenBao policy, never here.
package credentials

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/dihedron/devstack-mcp-server/internal/config"
	"github.com/dihedron/devstack-mcp-server/internal/devstack"
	"github.com/spiffe/go-spiffe/v2/svid/jwtsvid"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
)

const (
	// timeout bounds each step: the Workload API and OpenBao.
	timeout = 15 * time.Second
	// maxResponse is the most read of an answer of OpenBao.
	maxResponse = 64 << 10
)

// Report is what can be said about a read without saying what was read.
type Report struct {
	SPIFFEID, SecretPath string
	LoggedIn, Read       bool
}

// Vault reads one cloud entry.
type Vault struct {
	cfg   config.Vault
	cloud string
	http  *http.Client
}

// New prepares the reading of the cloud entry named cloud.
func New(cfg config.Vault, cloud string) (*Vault, error) {
	pemBytes, err := os.ReadFile(filepath.Clean(cfg.CAFile))
	if err != nil {
		return nil, fmt.Errorf("reading credentials.vault.ca_file: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("%s holds no PEM certificate", cfg.CAFile)
	}
	return &Vault{cfg: cfg, cloud: cloud, http: &http.Client{
		Timeout: timeout,
		// no proxy, and no redirect that would take the token elsewhere
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// Client is the client of the cloud a resolved configuration describes; v is
// nil unless the credentials come from a vault.
func Client(resolved *config.Resolved) (client *devstack.Client, v *Vault, err error) {
	if resolved.Config.Credentials.Source != config.SourceVault {
		client, err = devstack.New(resolved.Cloud)
		return client, nil, err
	}
	if v, err = New(resolved.Config.Credentials.Vault, resolved.Cloud.Name); err != nil {
		return nil, nil, err
	}
	client, err = devstack.New(resolved.Cloud, devstack.WithSource(func(ctx context.Context) (*config.Cloud, error) {
		cloud, _, err := v.Cloud(ctx)
		return cloud, err
	}))
	return client, v, err
}

var segmentPattern = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// secretPath puts the path of a SPIFFE ID in the configured template.
func secretPath(template, idPath string) (string, error) {
	if !strings.Contains(template, config.SPIFFEPathPlaceholder) {
		return template, nil
	}
	trimmed := strings.TrimPrefix(idPath, "/")
	for _, segment := range strings.Split(trimmed, "/") {
		if !segmentPattern.MatchString(segment) || segment == "." || segment == ".." {
			return "", errors.New("the path of the SPIFFE ID cannot be used in the path of a secret")
		}
	}
	return strings.ReplaceAll(template, config.SPIFFEPathPlaceholder, trimmed), nil
}

// Cloud asks the Workload API for a JWT-SVID, logs in to OpenBao with it and
// reads the cloud entry. The report says how far it got.
func (v *Vault) Cloud(ctx context.Context) (*config.Cloud, Report, error) {
	var report Report
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	svid, err := workloadapi.FetchJWTSVID(ctx, jwtsvid.Params{Audience: v.cfg.Audience},
		workloadapi.WithAddr(v.cfg.SPIFFESocket))
	if err != nil {
		return nil, report, fmt.Errorf("no SVID from the Workload API: %w", err)
	}
	report.SPIFFEID = svid.ID.String()
	if report.SecretPath, err = secretPath(v.cfg.Secret, svid.ID.Path()); err != nil {
		return nil, report, err
	}

	var login struct {
		Auth struct {
			ClientToken string `json:"client_token"`
		} `json:"auth"`
	}
	body, err := json.Marshal(map[string]string{"role": v.cfg.Role, "jwt": svid.Marshal()})
	if err != nil {
		return nil, report, fmt.Errorf("preparing the login: %w", err)
	}
	if err := v.call(ctx, http.MethodPost, "auth/"+v.cfg.AuthMount+"/login", "", body, &login); err != nil {
		return nil, report, fmt.Errorf("logging in to OpenBao: %w", err)
	}
	if login.Auth.ClientToken == "" {
		return nil, report, errors.New("logging in to OpenBao: the answer holds no token")
	}
	report.LoggedIn = true

	var secret struct {
		Data struct {
			Data json.RawMessage `json:"data"`
		} `json:"data"`
	}
	if err := v.call(ctx, http.MethodGet, v.cfg.KVMount+"/data/"+report.SecretPath, login.Auth.ClientToken, nil, &secret); err != nil {
		return nil, report, fmt.Errorf("reading the secret %s: %w", report.SecretPath, err)
	}
	cloud, err := config.ParseCloudSecret(v.cloud, secret.Data.Data, v.cfg.CloudCAFile)
	if err != nil {
		return nil, report, fmt.Errorf("the secret %s: %w", report.SecretPath, err)
	}
	report.Read = true
	return cloud, report, nil
}

// call makes one request. The body of an error is never quoted: it may echo
// what was sent.
func (v *Vault) call(ctx context.Context, method, path, token string, body []byte, into any) error {
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(v.cfg.Address, "/")+"/v1/"+path, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("preparing the request: %w", err)
	}
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	res, err := v.http.Do(req) //nolint:gosec // G704: the address is the administrator's system configuration
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("OpenBao answered %d", res.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, maxResponse)).Decode(into); err != nil {
		return errors.New("the answer of OpenBao could not be read")
	}
	return nil
}
