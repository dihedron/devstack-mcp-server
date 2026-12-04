package devstack

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dihedron/devstack-mcp-server/internal/config"
	"github.com/dihedron/devstack-mcp-server/test/fakecloud"
)

// passwordCloud is a clouds.yaml entry that logs into the fake cloud.
func passwordCloud(fake *fakecloud.Cloud) *config.Cloud {
	return &config.Cloud{
		Name: "test",
		Auth: config.Auth{
			AuthURL:           fake.AuthURL(),
			Username:          fakecloud.DefaultUser,
			Password:          config.Secret(fakecloud.DefaultPassword),
			UserDomainName:    fakecloud.DefaultDomain,
			ProjectName:       fakecloud.DefaultProject,
			ProjectDomainName: fakecloud.DefaultDomain,
		},
		RegionName: fakecloud.DefaultRegion,
	}
}

func newClient(t *testing.T, cloud *config.Cloud, opts ...Option) *Client {
	t.Helper()
	client, err := New(cloud, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func codeOf(err error) Code {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

func TestCheck(t *testing.T) {
	fake := fakecloud.New(t)
	report, err := newClient(t, passwordCloud(fake)).Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if report.Failed() {
		t.Fatalf("unexpected failures: %+v", report.Services)
	}
	if report.User != fakecloud.DefaultUser || report.Project != fakecloud.DefaultProject {
		t.Errorf("who am I: %q in %q", report.User, report.Project)
	}
	names := map[string]bool{}
	for _, s := range report.Services {
		names[s.Name] = s.Err == nil && s.Endpoint != ""
	}
	for _, want := range []string{"compute", "network", "image"} {
		if !names[want] {
			t.Errorf("service %s was not probed: %+v", want, report.Services)
		}
	}
	if q := report.Limits.Cores; q.Used != 6 || q.Max != 20 {
		t.Errorf("cores quota: %+v", q)
	}
	if q := report.Limits.RAMMB; q.Used != 12288 || q.Max != 51200 {
		t.Errorf("RAM quota: %+v", q)
	}
	if q := report.Limits.Instances; q.Used != 3 || q.Max != 10 {
		t.Errorf("instances quota: %+v", q)
	}
	if fake.MutatingCalls() != 0 {
		t.Error("a check must not change anything")
	}
}

// Keystone answers 404 for a credential it does not know: that is a refused
// login, not a missing resource (delete_server reads not_found as "gone").
func TestUnknownApplicationCredentialIsAnAuthFailure(t *testing.T) {
	fake := fakecloud.New(t)
	cloud := &config.Cloud{
		Name:     "test",
		AuthType: "v3applicationcredential",
		Auth: config.Auth{
			AuthURL:                     fake.AuthURL(),
			ApplicationCredentialID:     "deleted-credential",
			ApplicationCredentialSecret: config.Secret(fakecloud.AppCredentialSecret),
		},
	}
	_, err := newClient(t, cloud).Servers(context.Background())
	if codeOf(err) != CodeCloudAuthFailed {
		t.Fatalf("expected %s, got %v", CodeCloudAuthFailed, err)
	}
}

func TestApplicationCredential(t *testing.T) {
	fake := fakecloud.New(t)
	cloud := &config.Cloud{
		Name:     "test",
		AuthType: "v3applicationcredential",
		Auth: config.Auth{
			AuthURL:                     fake.AuthURL(),
			ApplicationCredentialID:     fakecloud.AppCredentialID,
			ApplicationCredentialSecret: config.Secret(fakecloud.AppCredentialSecret),
		},
	}
	report, err := newClient(t, cloud).Check(context.Background())
	if err != nil || report.Failed() {
		t.Fatalf("%v %+v", err, report)
	}
}

func TestPasswordAuthNeedsADomain(t *testing.T) {
	fake := fakecloud.New(t)
	cloud := passwordCloud(fake)
	cloud.Auth.UserDomainName = ""
	if _, err := New(cloud); err == nil || !strings.Contains(err.Error(), "user_domain") {
		t.Fatalf("expected an error naming user_domain, got %v", err)
	}
	cloud.Auth.UserDomainID = "default"
	if _, err := New(cloud); err != nil {
		t.Fatalf("a domain id is enough: %v", err)
	}
}

func TestAuthenticationFailure(t *testing.T) {
	fake := fakecloud.New(t)
	fake.SetPassword("something-else")
	_, err := newClient(t, passwordCloud(fake)).Check(context.Background())
	if codeOf(err) != CodeCloudAuthFailed {
		t.Fatalf("expected %s, got %v", CodeCloudAuthFailed, err)
	}
	if strings.Contains(err.Error(), fakecloud.DefaultPassword) {
		t.Error("the error leaks the password")
	}
}

// P-3: a token that expires is replaced once, transparently.
func TestReauthenticatesWhenTheTokenExpires(t *testing.T) {
	fake := fakecloud.New(t)
	client := newClient(t, passwordCloud(fake))
	if _, err := client.Limits(context.Background()); err != nil {
		t.Fatal(err)
	}
	if fake.AuthCalls() != 1 {
		t.Fatalf("expected one authentication, got %d", fake.AuthCalls())
	}
	fake.ExpireTokens()
	if _, err := client.Limits(context.Background()); err != nil {
		t.Fatalf("an expired token must be replaced: %v", err)
	}
	if fake.AuthCalls() != 2 {
		t.Errorf("expected a second authentication, got %d", fake.AuthCalls())
	}
}

func TestReauthenticationWithRevokedCredentialsFails(t *testing.T) {
	fake := fakecloud.New(t)
	client := newClient(t, passwordCloud(fake))
	if _, err := client.Limits(context.Background()); err != nil {
		t.Fatal(err)
	}
	fake.ExpireTokens()
	fake.SetPassword("rotated")
	_, err := client.Limits(context.Background())
	if codeOf(err) != CodeCloudAuthFailed {
		t.Fatalf("expected %s, got %v", CodeCloudAuthFailed, err)
	}
}

func TestConcurrentCallsAuthenticateOnce(t *testing.T) {
	fake := fakecloud.New(t)
	client := newClient(t, passwordCloud(fake))
	errs := make(chan error, 8)
	for range 8 {
		go func() {
			_, err := client.Limits(context.Background())
			errs <- err
		}()
	}
	for range 8 {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
	if n := fake.AuthCalls(); n != 1 {
		t.Errorf("eight concurrent first calls must share one authentication, got %d", n)
	}
}

func TestUnavailable(t *testing.T) {
	fake := fakecloud.New(t)
	cloud := passwordCloud(fake)
	fake.Server.Close()
	_, err := newClient(t, cloud).Check(context.Background())
	if codeOf(err) != CodeCloudUnavailable {
		t.Fatalf("expected %s, got %v", CodeCloudUnavailable, err)
	}
}

func TestTimeoutAndCancellation(t *testing.T) {
	fake := fakecloud.New(t)
	fake.SetDelay(2 * time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := newClient(t, passwordCloud(fake)).Check(ctx)
	if codeOf(err) != CodeTimeout {
		t.Fatalf("expected %s, got %v", CodeTimeout, err)
	}
	if time.Since(start) > time.Second {
		t.Error("the call did not honour the context")
	}

	ctx, cancel = context.WithCancel(context.Background())
	cancel()
	if _, err := newClient(t, passwordCloud(fake)).Limits(ctx); err == nil {
		t.Error("a cancelled context must fail the call")
	}
}

func TestServiceFailureIsReportedNotFatal(t *testing.T) {
	fake := fakecloud.New(t)
	fake.FailPath("/network/", 503)
	report, err := newClient(t, passwordCloud(fake)).Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !report.Failed() {
		t.Fatal("the failing service must be reported")
	}
	for _, s := range report.Services {
		if (s.Name == "network") != (s.Err != nil) {
			t.Errorf("only the network probe fails: %+v", s)
		}
	}
}

// the client must not pass credentials on in errors, even when the service
// echoes the request.
func TestErrorsNeverContainCredentials(t *testing.T) {
	fake := fakecloud.New(t)
	fake.LeakRequestBodies()
	fake.SetPassword("another")
	_, err := newClient(t, passwordCloud(fake)).Check(context.Background())
	if err == nil {
		t.Fatal("expected an error")
	}
	if strings.Contains(err.Error(), fakecloud.DefaultPassword) {
		t.Errorf("the error leaks the password: %v", err)
	}

	fake = fakecloud.New(t)
	fake.LeakRequestBodies()
	cloud := &config.Cloud{Name: "t", AuthType: "v3applicationcredential", Auth: config.Auth{
		AuthURL: fake.AuthURL(), ApplicationCredentialID: "wrong-id", ApplicationCredentialSecret: config.Secret(fakecloud.AppCredentialSecret),
	}}
	if _, err = newClient(t, cloud).Check(context.Background()); err == nil || strings.Contains(err.Error(), fakecloud.AppCredentialSecret) {
		t.Errorf("the error must exist and not leak the secret: %v", err)
	}
}

// C-2, client side: certificates are verified unless clouds.yaml says
// otherwise (the policy file's allow_insecure_tls was applied when it was read).
func TestTLS(t *testing.T) {
	fake := fakecloud.NewTLS(t)

	t.Run("verified by default", func(t *testing.T) {
		_, err := newClient(t, passwordCloud(fake)).Check(context.Background())
		if codeOf(err) != CodeCloudUnavailable || !strings.Contains(err.Error(), "certificate") {
			t.Fatalf("a self-signed certificate must be refused, got %v", err)
		}
	})
	t.Run("cacert is honoured", func(t *testing.T) {
		cloud := passwordCloud(fake)
		cloud.CACert = filepath.Join(t.TempDir(), "ca.pem")
		if err := os.WriteFile(cloud.CACert, fake.CACertPEM(), 0o600); err != nil {
			t.Fatal(err)
		}
		report, err := newClient(t, cloud).Check(context.Background())
		if err != nil || report.Failed() {
			t.Fatalf("%v %+v", err, report)
		}
	})
	t.Run("verify false", func(t *testing.T) {
		off := false
		cloud := passwordCloud(fake)
		cloud.Verify = &off
		report, err := newClient(t, cloud).Check(context.Background())
		if err != nil || report.Failed() {
			t.Fatalf("%v %+v", err, report)
		}
	})
	t.Run("bad cacert", func(t *testing.T) {
		cloud := passwordCloud(fake)
		cloud.CACert = filepath.Join(t.TempDir(), "missing.pem")
		if _, err := New(cloud); err == nil {
			t.Error("an unreadable cacert is an error at start-up")
		}
		cloud.CACert = filepath.Join(t.TempDir(), "junk.pem")
		if err := os.WriteFile(cloud.CACert, []byte("not a certificate"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := New(cloud); err == nil {
			t.Error("a cacert without certificates is an error at start-up")
		}
	})
}
