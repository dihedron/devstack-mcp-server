package policy

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/dihedron/devstack-mcp-server/internal/config"
)

// base is the policy of the specification's example.
func base() config.Policy {
	return config.Policy{
		AllowedFlavors:        []string{"m1.small", "m1.medium"},
		AllowedImages:         []string{"ubuntu-24.04", "rocky-9"},
		AllowedNetworks:       []string{"private"},
		MaxServers:            5,
		MaxVCPUs:              8,
		MaxRAMMB:              16384,
		MaxVolumeGB:           200,
		NamePrefix:            "mcp-",
		SSHSourceCIDRs:        []string{"10.0.0.0/8", "192.168.1.0/24"},
		AllowFloatingIPs:      true,
		AllowDelete:           true,
		MaxWaitSeconds:        600,
		MaxMutationsPerMinute: 30,
	}
}

func mustNew(t *testing.T, cfg config.Policy) *Policy {
	t.Helper()
	p, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func codeOf(err error) Code {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

func ruleOf(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Rule
	}
	return ""
}

// S-2 (policy half): each limit refuses with its code and names its rule; the
// message says what is allowed, so that the agent can correct itself.
func TestAllowLists(t *testing.T) {
	p := mustNew(t, base())
	tests := []struct {
		name  string
		check func() error
		rule  string
		helps string // appears in the message
	}{
		{"flavor outside the list", func() error { return p.Flavor("m1.huge") }, "allowed_flavors", "m1.small"},
		{"image outside the list", func() error { return p.Image("windows") }, "allowed_images", "ubuntu-24.04"},
		{"network outside the list", func() error { return p.Network("external") }, "allowed_networks", "private"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.check()
			if codeOf(err) != CodeDenied || ruleOf(err) != tt.rule || !strings.Contains(err.Error(), tt.helps) {
				t.Errorf("got %v", err)
			}
		})
	}
	for name, err := range map[string]error{"flavor": p.Flavor("m1.small"), "image": p.Image("rocky-9"), "network": p.Network("private")} {
		if err != nil {
			t.Errorf("%s in the list must pass: %v", name, err)
		}
	}
	if p.AllowsFlavor("m1.huge") || !p.AllowsFlavor("m1.small") {
		t.Error("AllowsFlavor must agree with Flavor")
	}
}

func TestEmptyListAllowsEverything(t *testing.T) {
	cfg := base()
	cfg.AllowedFlavors, cfg.AllowedImages, cfg.AllowedNetworks = nil, nil, nil
	p := mustNew(t, cfg)
	if p.Flavor("anything") != nil || p.Image("anything") != nil || p.Network("anything") != nil || !p.AllowsImage("x") {
		t.Error("an empty allow-list allows everything")
	}
}

func TestCapacity(t *testing.T) {
	p := mustNew(t, base())
	req := Request{VCPUs: 2, RAMMB: 4096, VolumeGB: 20}
	tests := []struct {
		name string
		use  Usage
		req  Request
		rule string // empty: allowed
	}{
		{"empty", Usage{}, req, ""},
		{"exactly at every limit", Usage{Servers: 4, VCPUs: 6, RAMMB: 12288, VolumeGB: 180}, req, ""},
		{"one server too many", Usage{Servers: 5}, req, "max_servers"},
		{"too many vCPUs", Usage{Servers: 1, VCPUs: 7}, req, "max_vcpus"},
		{"too much RAM", Usage{Servers: 1, RAMMB: 12289}, req, "max_ram_mb"},
		{"too much volume", Usage{Servers: 1, VolumeGB: 181}, req, "max_volume_gb"},
		{"one request over a limit", Usage{}, Request{VCPUs: 9}, "max_vcpus"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := p.Capacity(tt.use, tt.req)
			if tt.rule == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if codeOf(err) != CodeQuota || ruleOf(err) != tt.rule {
				t.Errorf("expected %s on %s, got %v", CodeQuota, tt.rule, err)
			}
		})
	}
	// zero means no limit
	cfg := base()
	cfg.MaxServers, cfg.MaxVCPUs, cfg.MaxRAMMB, cfg.MaxVolumeGB = 0, 0, 0, 0
	if err := mustNew(t, cfg).Capacity(Usage{Servers: 1000, VCPUs: 1 << 20}, Request{VCPUs: 1 << 20}); err != nil {
		t.Errorf("no limit: %v", err)
	}
}

func TestServerName(t *testing.T) {
	p := mustNew(t, base())
	good := map[string]string{"build-1": "mcp-build-1", "ab": "mcp-ab", "mcp-already": "mcp-already"}
	for in, want := range good {
		if got, err := p.ServerName(in); err != nil || got != want {
			t.Errorf("%q: got %q, %v, want %q", in, got, err, want)
		}
	}
	bad := []string{"", "a", "mcp-", "A-b", "1abc", "-abc", "a_b", "a b", "a.b", "a/b", "a\x00b", "a\nb", "ünï", strings.Repeat("a", 52), "../x"}
	for _, in := range bad {
		if _, err := p.ServerName(in); codeOf(err) != CodeInvalid {
			t.Errorf("%q must be invalid, got %v", in, err)
		}
	}
	// prefix and name together must fit a DNS label
	long := strings.Repeat("a", 51)
	cfg := base()
	cfg.NamePrefix = strings.Repeat("p", 20)
	if _, err := mustNew(t, cfg).ServerName(long); codeOf(err) != CodeInvalid {
		t.Errorf("a name that does not fit with its prefix must be refused: %v", err)
	}
	// no prefix configured
	cfg = base()
	cfg.NamePrefix = ""
	if got, err := mustNew(t, cfg).ServerName("web"); err != nil || got != "web" {
		t.Errorf("got %q, %v", got, err)
	}
}

func TestKeypairName(t *testing.T) {
	p := mustNew(t, base())
	if got, err := p.KeypairName("build_key-1"); err != nil || got != "mcp-build_key-1" {
		t.Errorf("got %q, %v", got, err)
	}
	for _, in := range []string{"", "..", "a/b", "a.b", "A", "x\x00", strings.Repeat("a", 65), "mcp-", strings.Repeat("a", 61)} {
		if _, err := p.KeypairName(in); codeOf(err) != CodeInvalid {
			t.Errorf("%q must be invalid, got %v", in, err)
		}
	}
	if !p.IsManagedName("mcp-x") || p.IsManagedName("other") {
		t.Error("a resource is ours if its name carries the prefix")
	}
}

// T-7: the SSH source must lie within the configured prefixes.
func TestSSHSource(t *testing.T) {
	p := mustNew(t, base())
	allowed := []string{"10.0.0.0/8", "10.1.2.0/24", "10.1.2.3/32", "192.168.1.0/24", "192.168.1.128/25", "10.9.9.9/8"}
	for _, in := range allowed {
		if _, err := p.SSHSource(in); err != nil {
			t.Errorf("%s must be allowed: %v", in, err)
		}
	}
	denied := []string{
		"0.0.0.0/0", "::/0", "10.0.0.0/7", "11.0.0.0/8", "192.168.0.0/16", "192.168.2.0/24", "8.8.8.8/32",
		"::ffff:10.0.0.0/104", "2001:db8::/32",
	}
	for _, in := range denied {
		if _, err := p.SSHSource(in); codeOf(err) != CodeDenied {
			t.Errorf("%s must be denied: %v", in, err)
		}
	}
	for _, in := range []string{"", "10.0.0.0", "10.0.0.0/33", "garbage", "10.0.0.0/8 ", "10.0.0.0/8\n", "fe80::1%eth0/64"} {
		if _, err := p.SSHSource(in); codeOf(err) != CodeInvalid {
			t.Errorf("%q must be invalid: %v", in, err)
		}
	}
	// the host bits are cleared: what is opened is what the prefix says
	if got, _ := p.SSHSource("10.9.9.9/8"); got.String() != "10.0.0.0/8" {
		t.Errorf("not canonical: %s", got)
	}
	// nothing configured: nothing allowed
	cfg := base()
	cfg.SSHSourceCIDRs = nil
	if _, err := mustNew(t, cfg).SSHSource("10.0.0.0/8"); codeOf(err) != CodeDenied {
		t.Errorf("no configured CIDR means no SSH rule: %v", err)
	}
}

func TestWorldOpenSSH(t *testing.T) {
	cfg := base()
	cfg.SSHSourceCIDRs = []string{"0.0.0.0/0"}
	// New refuses what config would have refused
	if _, err := New(cfg); err == nil {
		t.Error("a world-open prefix without the flag must be refused")
	}
	cfg.AllowWorldOpenSSH = true
	p := mustNew(t, cfg)
	if _, err := p.SSHSource("0.0.0.0/0"); err != nil {
		t.Errorf("allowed with the flag: %v", err)
	}
	if _, err := p.SSHSource("::/0"); codeOf(err) != CodeDenied {
		t.Errorf("IPv6 is a different prefix: %v", err)
	}
}

func TestSwitches(t *testing.T) {
	cfg := base()
	cfg.AllowFloatingIPs, cfg.AllowUserData, cfg.AllowDelete, cfg.ManageUnmanaged = false, false, false, false
	p := mustNew(t, cfg)
	if codeOf(p.FloatingIP()) != CodeDenied || codeOf(p.UserData("#!/bin/sh")) != CodeDenied || p.DeleteEnabled() {
		t.Error("switches off must deny")
	}
	if codeOf(p.Managed(false)) != CodeNotManaged || p.Managed(true) != nil {
		t.Error("unmanaged resources are refused")
	}
	cfg.AllowFloatingIPs, cfg.AllowUserData, cfg.AllowDelete, cfg.ManageUnmanaged = true, true, true, true
	p = mustNew(t, cfg)
	if p.FloatingIP() != nil || p.UserData("#!/bin/sh") != nil || !p.DeleteEnabled() || p.Managed(false) != nil {
		t.Error("switches on must allow")
	}
	if codeOf(p.UserData(strings.Repeat("x", MaxUserData+1))) != CodeInvalid {
		t.Error("user data has a size limit")
	}
	if p.UserData(strings.Repeat("x", MaxUserData)) != nil {
		t.Error("user data at the limit passes")
	}
	if codeOf(p.UserData("")) != CodeInvalid {
		t.Error("empty user data is a mistake")
	}
}

func TestMetadata(t *testing.T) {
	p := mustNew(t, base())
	if err := p.Metadata(map[string]string{"owner": "alice", "purpose": "build"}); err != nil {
		t.Fatal(err)
	}
	bad := map[string]map[string]string{
		"reserved key":     {"managed-by": "someone"},
		"reserved prefix":  {"mcp-anything": "x"},
		"empty key":        {"": "x"},
		"key with a space": {"a b": "x"},
		"control in value": {"k": "a\nb"},
		"value too long":   {"k": strings.Repeat("v", 256)},
		"key too long":     {strings.Repeat("k", 65): "v"},
	}
	for name, m := range bad {
		if codeOf(p.Metadata(m)) != CodeInvalid {
			t.Errorf("%s must be invalid", name)
		}
	}
	many := map[string]string{}
	for i := range 11 {
		many[fmt.Sprintf("k%d", i)] = "v"
	}
	if codeOf(p.Metadata(many)) != CodeInvalid {
		t.Error("more than 10 pairs must be invalid")
	}
}

func TestWait(t *testing.T) {
	p := mustNew(t, base())
	for seconds, want := range map[int]time.Duration{0: 600 * time.Second, -5: 600 * time.Second, 30: 30 * time.Second, 600: 600 * time.Second, 9999: 600 * time.Second} {
		if got := p.Wait(seconds); got != want {
			t.Errorf("Wait(%d) = %v, want %v", seconds, got, want)
		}
	}
}

// T-6: a rate limit on mutating calls, on an injected clock.
func TestLimiter(t *testing.T) {
	now := time.Unix(1000, 0)
	l := NewLimiter(3, func() time.Time { return now })
	for range 3 {
		if err := l.Allow(); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Allow(); codeOf(err) != CodeQuota || ruleOf(err) != "max_mutations_per_minute" {
		t.Fatalf("the fourth call in a minute must be refused: %v", err)
	}
	now = now.Add(20 * time.Second) // one token back (3 per minute)
	if err := l.Allow(); err != nil {
		t.Errorf("a token is back after 20 s: %v", err)
	}
	if err := l.Allow(); err == nil {
		t.Error("only one token came back")
	}
	now = now.Add(time.Hour)
	for range 3 {
		if err := l.Allow(); err != nil {
			t.Errorf("the bucket refills to its size: %v", err)
		}
	}
	if err := l.Allow(); err == nil {
		t.Error("and not beyond it")
	}
	unlimited := NewLimiter(0, time.Now)
	for range 1000 {
		if err := unlimited.Allow(); err != nil {
			t.Fatal(err)
		}
	}
}

func FuzzValidateName(f *testing.F) {
	for _, s := range []string{"build-1", "", "../..", "a\x00b", "ünï", strings.Repeat("a", 100), "mcp-x"} {
		f.Add(s)
	}
	p, err := New(base())
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, name string) {
		if got, err := p.ServerName(name); err == nil {
			if !strings.HasPrefix(got, "mcp-") || len(got) > 63 || strings.ContainsAny(got, "/\\.\x00 \n_") || got != strings.ToLower(got) {
				t.Errorf("accepted %q as %q", name, got)
			}
		}
		if got, err := p.KeypairName(name); err == nil {
			if !strings.HasPrefix(got, "mcp-") || len(got) > 64 || strings.ContainsAny(got, "/\\.\x00 \n") {
				t.Errorf("accepted %q as %q", name, got)
			}
		}
	})
}

func FuzzParseCIDRPolicy(f *testing.F) {
	for _, s := range []string{"10.0.0.0/8", "0.0.0.0/0", "::/0", "10.0.0.0/33", "", "::ffff:10.0.0.0/104", "10.0.0.1/8\n", "a/b"} {
		f.Add(s)
	}
	p, err := New(base())
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, in string) {
		prefix, err := p.SSHSource(in)
		if err != nil {
			return
		}
		// what is accepted is canonical, narrow, and inside the allowed prefixes
		if prefix != prefix.Masked() || prefix.Bits() == 0 || !prefix.IsValid() {
			t.Errorf("accepted %q as %s", in, prefix)
		}
		inside := false
		for _, allowed := range p.sshPrefixes {
			if allowed.Contains(prefix.Addr()) && prefix.Bits() >= allowed.Bits() {
				inside = true
			}
		}
		if !inside {
			t.Errorf("accepted %q (%s) outside the allowed prefixes", in, prefix)
		}
	})
}

func BenchmarkCapacityAndNames(b *testing.B) {
	p, err := New(base())
	if err != nil {
		b.Fatal(err)
	}
	use, req := Usage{Servers: 2, VCPUs: 4, RAMMB: 8192, VolumeGB: 40}, Request{VCPUs: 2, RAMMB: 2048, VolumeGB: 20}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := p.ServerName("build-1"); err != nil {
			b.Fatal(err)
		}
		if err := p.Capacity(use, req); err != nil {
			b.Fatal(err)
		}
		if _, err := p.SSHSource("10.1.2.0/24"); err != nil {
			b.Fatal(err)
		}
	}
}

func TestSSHSourcesAndConfirm(t *testing.T) {
	p, err := New(base())
	if err != nil {
		t.Fatal(err)
	}
	if got := p.SSHSources(); len(got) != 2 || got[0].String() != "10.0.0.0/8" {
		t.Errorf("sources: %v", got)
	}
	// the copy is the caller's
	p.SSHSources()[0] = p.SSHSources()[1]
	if p.SSHSources()[0].String() != "10.0.0.0/8" {
		t.Error("the policy's sources were modified through the copy")
	}
	if err := p.Confirm("mcp-web", "web", "mcp-web"); err != nil {
		t.Errorf("the real name confirms: %v", err)
	}
	for _, bad := range []string{"", "other", "MCP-WEB"} {
		var perr *Error
		if err := p.Confirm(bad, "web", "mcp-web"); !errors.As(err, &perr) || perr.Code != CodeConfirmation {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

func TestExistingResourcesAreOptIn(t *testing.T) {
	p, _ := New(base())
	for _, err := range []error{p.ExistingPorts(), p.ExistingVolumes()} {
		var perr *Error
		if !errors.As(err, &perr) || perr.Code != CodeDenied || !strings.HasPrefix(perr.Rule, "allow_existing_") {
			t.Errorf("off by default: %v", err)
		}
	}
	cfg := base()
	cfg.AllowExistingPorts, cfg.AllowExistingVolumes = true, true
	p, _ = New(cfg)
	if p.ExistingPorts() != nil || p.ExistingVolumes() != nil {
		t.Error("the operator allowed them")
	}
}

func TestAllowedPortsAndVolumes(t *testing.T) {
	cfg := base()
	p, _ := New(cfg)
	if !p.AllowsPort("p-1", "any") || !p.AllowsVolume("v-1", "any") {
		t.Error("an empty list allows any")
	}
	cfg.AllowedPorts, cfg.AllowedVolumes = []string{"p-1", "reserved-port"}, []string{"v-1", "scratch"}
	p, _ = New(cfg)
	for _, tc := range []struct {
		id, name  string
		port, vol bool
	}{
		{"p-1", "", true, false}, {"x", "reserved-port", true, false}, {"x", "other", false, false}, {"x", "", false, false},
		{"v-1", "", false, true}, {"x", "scratch", false, true},
	} {
		if p.AllowsPort(tc.id, tc.name) != tc.port || p.AllowsVolume(tc.id, tc.name) != tc.vol {
			t.Errorf("%+v: port %v volume %v", tc, p.AllowsPort(tc.id, tc.name), p.AllowsVolume(tc.id, tc.name))
		}
	}
}

func TestAttachmentLimits(t *testing.T) {
	cfg := base()
	cfg.MaxNICsPerServer, cfg.MaxVolumesPerServer = 2, 3
	p, _ := New(cfg)
	if err := p.Attachments(2, 3); err != nil {
		t.Errorf("at the limit: %v", err)
	}
	for _, tc := range []struct {
		nics, volumes int
		rule          string
	}{{3, 0, "max_nics_per_server"}, {0, 4, "max_volumes_per_server"}} {
		var perr *Error
		if err := p.Attachments(tc.nics, tc.volumes); !errors.As(err, &perr) || perr.Rule != tc.rule || perr.Code != CodeQuota {
			t.Errorf("%+v: %v", tc, err)
		}
	}
	// no configured limit is still bounded by what the metadata can record
	cfg.MaxNICsPerServer, cfg.MaxVolumesPerServer = 0, 0
	p, _ = New(cfg)
	if p.Attachments(6, 6) != nil || p.Attachments(7, 0) == nil || p.Attachments(0, 7) == nil {
		t.Error("the hard cap is 6")
	}
}

func TestResourceRef(t *testing.T) {
	p, _ := New(base())
	for _, good := range []string{"11111111-1111-1111-1111-111111111111", "data volume", "db_1.backup", " padded "} {
		if _, err := p.ResourceRef("volume", good); err != nil {
			t.Errorf("%q: %v", good, err)
		}
	}
	for _, bad := range []string{"", "  ", "a\nb", "a\x00b", "../x", ";rm", "-x", strings.Repeat("a", 129), "\xff\xfe", "a\u202eb", "x`y"} {
		if _, err := p.ResourceRef("volume", bad); err == nil {
			t.Errorf("%q must be refused", bad)
		}
	}
}

func FuzzResourceRef(f *testing.F) {
	for _, seed := range []string{"", "x", "11111111-1111-1111-1111-111111111111", "a b", "../x", "a\nb", "\xff", strings.Repeat("a", 200)} {
		f.Add(seed)
	}
	p, _ := New(base())
	f.Fuzz(func(t *testing.T, ref string) {
		got, err := p.ResourceRef("port", ref)
		if err != nil {
			return
		}
		// what is accepted is short, printable, and has no path or control characters
		if len(got) == 0 || len(got) > 128 || strings.ContainsAny(got, "\x00\n\r\t;`$|&<>\"'\\") {
			t.Errorf("accepted %q", got)
		}
		for _, r := range got {
			if r < ' ' || r == 0x7f || (r >= 0x80 && r <= 0x9f) || r == 0x202e {
				t.Errorf("accepted a control character in %q", got)
			}
		}
	})
}
