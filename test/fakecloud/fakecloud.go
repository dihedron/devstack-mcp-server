// Package fakecloud is an in-process subset of a DevStack cloud (Keystone,
// Nova, Neutron and Glance over HTTP) for tests: the real client runs against
// it, so nothing in the tests is mocked at the Go level. It counts calls and
// injects faults.
package fakecloud

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// Defaults of a fresh fake cloud.
const (
	DefaultUser         = "alice"
	DefaultPassword     = "fake-password-5c1e"
	DefaultDomain       = "Default"
	DefaultProject      = "demo"
	DefaultRegion       = "RegionOne"
	AppCredentialID     = "fake-appcred-id"          //nolint:gosec // G101: a made-up credential of the fake cloud
	AppCredentialSecret = "fake-appcred-secret-77aa" //nolint:gosec // G101: a made-up credential of the fake cloud
)

// Limits are the absolute limits and usage the fake reports.
type Limits struct {
	MaxInstances, UsedInstances     int
	MaxCores, UsedCores             int
	MaxRAMMB, UsedRAMMB             int
	MaxFloatingIPs, UsedFloatingIPs int
}

// Cloud is a fake cloud.
type Cloud struct {
	// Server is the HTTP server; its URL is the root of every service.
	Server *httptest.Server

	mu       sync.Mutex
	user     string
	password string
	domain   string
	tokens   map[string]bool
	limits   Limits
	delay    time.Duration
	leak     bool
	failures map[string]int // path prefix -> status to return
	rules    []failRule     // method and path prefix -> status to return
	state    writeState

	data      data
	authCalls int
	mutating  int
	requests  []string
}

// New starts a fake cloud over plain HTTP.
func New(t testing.TB) *Cloud { return start(t, false) }

// NewTLS starts a fake cloud over HTTPS, with a self-signed certificate.
func NewTLS(t testing.TB) *Cloud { return start(t, true) }

func start(t testing.TB, useTLS bool) *Cloud {
	t.Helper()
	c := &Cloud{
		user: DefaultUser, password: DefaultPassword, domain: DefaultDomain,
		tokens:   map[string]bool{},
		failures: map[string]int{},
		limits: Limits{
			MaxInstances: 10, UsedInstances: 3, MaxCores: 20, UsedCores: 6,
			MaxRAMMB: 51200, UsedRAMMB: 12288, MaxFloatingIPs: 10, UsedFloatingIPs: 1,
		},
	}
	handler := http.HandlerFunc(c.serve)
	if useTLS {
		c.Server = httptest.NewTLSServer(handler)
	} else {
		c.Server = httptest.NewServer(handler)
	}
	t.Cleanup(c.Server.Close)
	return c
}

// AuthURL is the Keystone endpoint, as clouds.yaml gives it.
func (c *Cloud) AuthURL() string { return c.Server.URL + "/identity/v3" }

// CACertPEM is the certificate that signs a TLS fake cloud, PEM encoded.
func (c *Cloud) CACertPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Server.Certificate().Raw})
}

// Pool is the certificate pool that trusts a TLS fake cloud.
func (c *Cloud) Pool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(c.Server.Certificate())
	return pool
}

// TLSConfig is a client configuration that trusts a TLS fake cloud.
func (c *Cloud) TLSConfig() *tls.Config {
	return &tls.Config{RootCAs: c.Pool(), MinVersion: tls.VersionTLS12}
}

// SetPassword changes the password Keystone accepts, to revoke a credential.
func (c *Cloud) SetPassword(password string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.password = password
}

// SetLimits sets the limits and usage the compute service reports.
func (c *Cloud) SetLimits(l Limits) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.limits = l
}

// ExpireTokens makes every token issued so far invalid: the next call with one
// gets a 401, as when a token expires.
func (c *Cloud) ExpireTokens() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.tokens = map[string]bool{}
}

// SetDelay makes every response wait, to exercise timeouts.
func (c *Cloud) SetDelay(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.delay = d
}

// LeakRequestBodies makes error responses echo the request body, as a careless
// service might: the client must not pass credentials on in its errors.
func (c *Cloud) LeakRequestBodies() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.leak = true
}

// FailPath makes every request whose path starts with prefix fail with status.
func (c *Cloud) FailPath(prefix string, status int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.failures[prefix] = status
}

// FailRequest makes every request with this method whose path starts with
// prefix fail with status: a failure at one step of a sequence.
func (c *Cloud) FailRequest(method, prefix string, status int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.rules = append(c.rules, failRule{method: method, prefix: prefix, status: status})
}

// ClearFailures forgets what FailRequest and FailPath asked for.
func (c *Cloud) ClearFailures() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.rules, c.failures = nil, map[string]int{}
}

// AuthCalls is how many times a token was requested.
func (c *Cloud) AuthCalls() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.authCalls
}

// MutatingCalls is how many requests changed state (anything but GET and HEAD,
// token requests excluded): a policy refusal must leave it at zero.
func (c *Cloud) MutatingCalls() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.mutating
}

// Requests lists the "METHOD path" of every request received, in order.
func (c *Cloud) Requests() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.requests...)
}

func (c *Cloud) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	c.mu.Lock()
	delay, leak := c.delay, c.leak
	c.requests = append(c.requests, r.Method+" "+r.URL.Path)
	isToken := r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/v3/auth/tokens")
	if r.Method != http.MethodGet && r.Method != http.MethodHead && !isToken && !isConsoleRead(r, body) {
		c.mutating++
	}
	status := 0
	for prefix, s := range c.failures {
		if strings.HasPrefix(r.URL.Path, prefix) {
			status = s
		}
	}
	for _, rule := range c.rules {
		if rule.method == r.Method && strings.HasPrefix(r.URL.Path, rule.prefix) {
			status = rule.status
		}
	}
	c.mu.Unlock()

	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-r.Context().Done():
			return
		}
	}
	fail := func(code int, message string) {
		if leak {
			message += " (request: " + string(body) + ")"
		}
		writeJSON(w, code, map[string]any{"error": map[string]any{"code": code, "message": message}})
	}
	if status != 0 {
		fail(status, "injected failure")
		return
	}

	switch {
	case isToken:
		c.issueToken(w, body, fail)
	case !c.validToken(r.Header.Get("X-Auth-Token")):
		fail(http.StatusUnauthorized, "The request you have made requires authentication.")
	case r.Method == http.MethodGet && (r.URL.Path == "/network/" || r.URL.Path == "/network"):
		// version discovery, as Neutron answers it
		writeJSON(w, 200, map[string]any{"versions": []any{map[string]any{
			"id": "v2.0", "status": "CURRENT", "links": []any{map[string]any{"rel": "self", "href": c.Server.URL + "/network/v2.0/"}},
		}}})
	case r.Method == http.MethodGet && (r.URL.Path == "/image/" || r.URL.Path == "/image"):
		// version discovery, as Glance answers it
		writeJSON(w, 200, map[string]any{"versions": []any{map[string]any{
			"id": "v2.9", "status": "CURRENT", "links": []any{map[string]any{"rel": "self", "href": c.Server.URL + "/image/v2/"}},
		}}})
	case r.Method == http.MethodGet && r.URL.Path == "/compute/v2.1/limits":
		c.serveLimits(w)
	case c.serveWrite(w, r, body):
	case c.serveData(w, r, body):
	default:
		fail(http.StatusNotFound, "not found: "+r.Method+" "+r.URL.Path)
	}
}

func (c *Cloud) validToken(token string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return token != "" && c.tokens[token]
}

// issueToken answers POST /v3/auth/tokens for password and application
// credential authentication.
func (c *Cloud) issueToken(w http.ResponseWriter, body []byte, fail func(int, string)) {
	var req struct {
		Auth struct {
			Identity struct {
				Methods  []string `json:"methods"`
				Password struct {
					User struct {
						Name     string `json:"name"`
						Password string `json:"password"`
						Domain   struct {
							Name string `json:"name"`
							ID   string `json:"id"`
						} `json:"domain"`
					} `json:"user"`
				} `json:"password"`
				AppCred struct {
					ID     string `json:"id"`
					Secret string `json:"secret"`
				} `json:"application_credential"`
			} `json:"identity"`
		} `json:"auth"`
	}
	if err := json.Unmarshal(body, &req); err != nil || len(req.Auth.Identity.Methods) == 0 {
		fail(http.StatusBadRequest, "malformed authentication request")
		return
	}
	c.mu.Lock()
	c.authCalls++
	ok := false
	switch req.Auth.Identity.Methods[0] {
	case "password":
		u := req.Auth.Identity.Password.User
		ok = u.Name == c.user && u.Password == c.password && (u.Domain.Name == c.domain || u.Domain.ID != "")
	case "application_credential":
		a := req.Auth.Identity.AppCred
		ok = a.ID == AppCredentialID && a.Secret == AppCredentialSecret
	}
	c.mu.Unlock()
	// as Keystone does for a credential it does not know
	if a := req.Auth.Identity.AppCred; req.Auth.Identity.Methods[0] == "application_credential" && a.ID != AppCredentialID {
		fail(http.StatusNotFound, "Could not find Application Credential.")
		return
	}
	if !ok {
		fail(http.StatusUnauthorized, "The request you have made requires authentication.")
		return
	}

	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		fail(http.StatusInternalServerError, "no entropy")
		return
	}
	token := "fake-token-" + hex.EncodeToString(raw)
	c.mu.Lock()
	c.tokens[token] = true
	c.mu.Unlock()

	endpoint := func(path string) []any {
		return []any{map[string]any{"id": "e-" + path, "interface": "public", "region": DefaultRegion, "region_id": DefaultRegion, "url": c.Server.URL + path}}
	}
	w.Header().Set("X-Subject-Token", token)
	writeJSON(w, http.StatusCreated, map[string]any{"token": map[string]any{
		"methods":    req.Auth.Identity.Methods,
		"expires_at": time.Now().Add(time.Hour).UTC().Format("2006-01-02T15:04:05.000000Z"),
		"user":       map[string]any{"id": "u-1", "name": c.user, "domain": map[string]any{"id": "default", "name": c.domain}},
		"project":    map[string]any{"id": "p-1", "name": DefaultProject, "domain": map[string]any{"id": "default", "name": c.domain}},
		"catalog": []any{
			map[string]any{"id": "s1", "type": "identity", "name": "keystone", "endpoints": endpoint("/identity/v3/")},
			map[string]any{"id": "s2", "type": "compute", "name": "nova", "endpoints": endpoint("/compute/v2.1")},
			map[string]any{"id": "s3", "type": "network", "name": "neutron", "endpoints": endpoint("/network/")},
			map[string]any{"id": "s4", "type": "image", "name": "glance", "endpoints": endpoint("/image/")},
			map[string]any{"id": "s5", "type": "volumev3", "name": "cinder", "endpoints": endpoint("/volume/v3/p-1/")},
		},
	}})
}

func (c *Cloud) serveLimits(w http.ResponseWriter) {
	c.mu.Lock()
	l := c.limits
	c.mu.Unlock()
	writeJSON(w, 200, map[string]any{"limits": map[string]any{"absolute": map[string]any{
		"maxTotalInstances": l.MaxInstances, "totalInstancesUsed": l.UsedInstances,
		"maxTotalCores": l.MaxCores, "totalCoresUsed": l.UsedCores,
		"maxTotalRAMSize": l.MaxRAMMB, "totalRAMUsed": l.UsedRAMMB,
		"maxTotalFloatingIps": l.MaxFloatingIPs, "totalFloatingIpsUsed": l.UsedFloatingIPs,
	}}})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		fmt.Println("fakecloud: writing a response:", err)
	}
}

// isConsoleRead reports whether a request is the console output action: a POST
// that only reads.
func isConsoleRead(r *http.Request, body []byte) bool {
	return r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/action") && strings.Contains(string(body), "os-getConsoleOutput")
}
