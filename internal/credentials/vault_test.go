package credentials

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dihedron/devstack-mcp-server/internal/config"
	"github.com/dihedron/devstack-mcp-server/test/fakecloud"
	"github.com/spiffe/go-spiffe/v2/proto/spiffe/workload"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	spiffeID  = "spiffe://lab.example/devstack-mcp/alice"
	baoToken  = "canary-bao-token"
	signature = "canary-signature"
)

func jwt() string {
	enc := func(v any) string {
		data, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(data)
	}
	return enc(map[string]string{"alg": "ES256", "typ": "JWT"}) + "." +
		enc(map[string]any{"sub": spiffeID, "aud": []string{"openbao"}, "exp": time.Now().Add(time.Hour).Unix()}) + "." +
		base64.RawURLEncoding.EncodeToString([]byte(signature))
}

// workloadAPI is a Workload API that has one identity, or none.
type workloadAPI struct {
	workload.UnimplementedSpiffeWorkloadAPIServer
	none bool
}

func (w *workloadAPI) FetchJWTSVID(context.Context, *workload.JWTSVIDRequest) (*workload.JWTSVIDResponse, error) {
	if w.none {
		return nil, status.Error(codes.PermissionDenied, "no identity issued")
	}
	return &workload.JWTSVIDResponse{Svids: []*workload.JWTSVID{{SpiffeId: spiffeID, Svid: jwt()}}}, nil
}

// lab is a fake cloud, a fake OpenBao and a fake Workload API.
type lab struct {
	cloud     *fakecloud.Cloud
	api       *workloadAPI
	resolved  *config.Resolved
	mu        sync.Mutex
	reads     int
	secret    map[string]any
	denyLogin bool
}

func newLab(t *testing.T) *lab {
	t.Helper()
	l := &lab{cloud: fakecloud.NewTLS(t), api: &workloadAPI{}}
	l.secret = l.entry(fakecloud.DefaultPassword)
	bao := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.mu.Lock()
		defer l.mu.Unlock()
		switch {
		case r.URL.Path == "/v1/auth/jwt/login" && !l.denyLogin:
			var req map[string]string
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req["role"] != "mcp" || !strings.Contains(req["jwt"], ".") {
				w.WriteHeader(400)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"auth": map[string]any{"client_token": baoToken}})
		case r.URL.Path == "/v1/secret/data/devstack-mcp/devstack-mcp/alice" && r.Header.Get("X-Vault-Token") == baoToken && l.secret != nil:
			l.reads++
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"data": l.secret}})
		default:
			w.WriteHeader(403)
			_, _ = fmt.Fprintf(w, `{"errors":["denied %s"]}`, jwt())
		}
	}))
	t.Cleanup(bao.Close)

	dir, err := os.MkdirTemp("", "wl") // a unix socket path must be short
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	listener, err := net.Listen("unix", filepath.Join(dir, "api.sock"))
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer()
	workload.RegisterSpiffeWorkloadAPIServer(server, l.api)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)

	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	cfg := config.Vault{
		Address: bao.URL, CAFile: write("bao.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: bao.Certificate().Raw})),
		SPIFFESocket: "unix://" + filepath.Join(dir, "api.sock"), Audience: "openbao", AuthMount: "jwt", Role: "mcp", KVMount: "secret",
		Secret: "devstack-mcp/" + config.SPIFFEPathPlaceholder, CloudCAFile: write("cloud.pem", l.cloud.CACertPEM()),
	}
	l.resolved = &config.Resolved{
		Config: &config.Config{Credentials: config.Credentials{Source: config.SourceVault, Vault: cfg}},
		Cloud:  &config.Cloud{Name: "lab", CACert: cfg.CloudCAFile},
	}
	return l
}

func (l *lab) entry(password string) map[string]any {
	return map[string]any{"region_name": fakecloud.DefaultRegion, "auth": map[string]any{
		"auth_url": l.cloud.AuthURL(), "username": fakecloud.DefaultUser, "password": password,
		"user_domain_name": fakecloud.DefaultDomain, "project_name": fakecloud.DefaultProject,
	}}
}

func clean(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		return
	}
	for _, secret := range []string{fakecloud.DefaultPassword, baoToken, jwt()[:40], base64.RawURLEncoding.EncodeToString([]byte(signature))} {
		if strings.Contains(err.Error(), secret) {
			t.Errorf("the error carries a secret: %v", err)
		}
	}
}

// CR-1: SVID, login, read, authenticate.
func TestCredentialsFromTheVault(t *testing.T) {
	l := newLab(t)
	client, v, err := Client(l.resolved)
	if err != nil || v == nil {
		t.Fatal(err)
	}
	if l.reads != 0 {
		t.Error("the secret is read at the first call, not before")
	}
	if _, err := client.Flavors(context.Background()); err != nil {
		t.Fatal(err)
	}
	_, report, err := v.Cloud(context.Background())
	if err != nil || report != (Report{SPIFFEID: spiffeID, SecretPath: "devstack-mcp/devstack-mcp/alice", LoggedIn: true, Read: true}) {
		t.Errorf("report: %+v %v", report, err)
	}
}

// CR-2: each failure is clear and there is no fallback.
func TestVaultFailures(t *testing.T) {
	for name, c := range map[string]struct {
		break_ func(l *lab)
		want   string
	}{
		"no SVID":          {func(l *lab) { l.api.none = true }, "no SVID"},
		"refused login":    {func(l *lab) { l.denyLogin = true }, "logging in"},
		"no secret":        {func(l *lab) { l.secret = nil }, "reading the secret"},
		"malformed secret": {func(l *lab) { l.secret = map[string]any{"auth": "nonsense"} }, "the secret"},
		"plain http":       {func(l *lab) { l.secret = map[string]any{"auth": map[string]any{"auth_url": "http://x"}} }, "plain http"},
	} {
		t.Run(name, func(t *testing.T) {
			l := newLab(t)
			c.break_(l)
			client, _, err := Client(l.resolved)
			if err != nil {
				t.Fatal(err)
			}
			_, err = client.Flavors(context.Background())
			if err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "cloud_auth_failed") {
				t.Errorf("got %v", err)
			}
			clean(t, err)
			if l.cloud.AuthCalls() != 0 {
				t.Error("the cloud was asked for a token")
			}
		})
	}
}

// CR-3: a rotated credential needs one more read, and no restart.
func TestRotation(t *testing.T) {
	l := newLab(t)
	client, _, err := Client(l.resolved)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := client.Flavors(ctx); err != nil {
		t.Fatal(err)
	}
	l.cloud.ExpireTokens()
	if _, err := client.Flavors(ctx); err != nil || l.reads != 1 {
		t.Fatalf("an expired token needs no new read: %v, %d reads", err, l.reads)
	}
	l.cloud.SetPassword("rotated-password")
	l.cloud.ExpireTokens()
	l.mu.Lock()
	l.secret = l.entry("rotated-password")
	l.mu.Unlock()
	if _, err := client.Flavors(ctx); err != nil || l.reads != 2 {
		t.Fatalf("after the rotation: %v, %d reads", err, l.reads)
	}
	l.cloud.SetPassword("changed-again")
	l.cloud.ExpireTokens()
	_, err = client.Flavors(ctx)
	if err == nil || l.reads != 3 {
		t.Errorf("a stale secret: %v, %d reads", err, l.reads)
	}
	clean(t, err)
}

func FuzzSPIFFEPath(f *testing.F) {
	f.Add("/a/b")
	f.Add("/../x")
	f.Add("//")
	f.Add("/a?b=c")
	f.Fuzz(func(t *testing.T, id string) {
		path, err := secretPath("devstack-mcp/"+config.SPIFFEPathPlaceholder, id)
		if err != nil {
			return
		}
		for _, segment := range strings.Split(path, "/") {
			if segment == "" || segment == "." || segment == ".." || strings.ContainsAny(segment, "?#% \\") {
				t.Errorf("%q gave %q", id, path)
			}
		}
	})
}
