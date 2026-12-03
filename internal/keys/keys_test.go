package keys

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// the headers of a private key, in pieces: the fixtures stand for what a user
// might paste by mistake, and must not read as a leaked key to a secret scanner
const (
	beginOpenSSH = "-----BEGIN OPENSSH " + "PRIVATE KEY-----"
	beginRSA     = "-----BEGIN RSA " + "PRIVATE KEY-----"
)

func newStore(t *testing.T) (*Store, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "keys")
	store, err := NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	return store, dir
}

// K-1: the private key goes to a 0600 file and nowhere else.
func TestCreateWritesThePrivateKeyToAFileOnly(t *testing.T) {
	store, dir := newStore(t)
	pair, err := store.Create("build-1", Ed25519)
	if err != nil {
		t.Fatal(err)
	}

	info, err := os.Stat(filepath.Join(dir, "build-1"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the private key must be a 0600 file: %v %v", info, err)
	}
	if info, err = os.Stat(filepath.Join(dir, "build-1.pub")); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the public key file: %v %v", info, err)
	}
	if pair.PrivateKeyPath != filepath.Join(dir, "build-1") {
		t.Errorf("path: %s", pair.PrivateKeyPath)
	}

	// the private key bytes are in the file, parse as the public key we got...
	private, err := os.ReadFile(pair.PrivateKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.ParsePrivateKey(private)
	if err != nil {
		t.Fatalf("the file must hold a usable OpenSSH private key: %v", err)
	}
	if got := ssh.FingerprintSHA256(signer.PublicKey()); got != pair.Fingerprint {
		t.Errorf("fingerprint %s does not match the key in the file (%s)", pair.Fingerprint, got)
	}
	if !strings.HasPrefix(pair.PublicKey, "ssh-ed25519 ") {
		t.Errorf("public key: %q", pair.PublicKey)
	}

	// ... and nowhere in what the caller gets, however it is printed
	body := privateBody(t, private)
	for _, rendered := range []string{fmt.Sprintf("%v", pair), fmt.Sprintf("%+v", pair), fmt.Sprintf("%#v", pair), fmt.Sprintf("%v", *pair)} {
		if strings.Contains(rendered, body) || strings.Contains(rendered, "PRIVATE KEY") {
			t.Errorf("the pair leaks the private key: %s", rendered)
		}
	}
}

// privateBody returns a distinctive slice of the private key's base64 body.
func privateBody(t *testing.T, pemBytes []byte) string {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(string(pemBytes)), "\n")
	if len(lines) < 4 {
		t.Fatalf("unexpected private key format: %q", pemBytes)
	}
	return lines[2]
}

func TestCreateRSA(t *testing.T) {
	if testing.Short() {
		t.Skip("generating an RSA 4096 key takes seconds")
	}
	store, _ := newStore(t)
	pair, err := store.Create("rsa-key", RSA4096)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(pair.PublicKey, "ssh-rsa ") {
		t.Errorf("public key: %q", pair.PublicKey)
	}
	if _, err := ParsePublicKey(pair.PublicKey); err != nil {
		t.Errorf("a generated key must pass our own import rules: %v", err)
	}
}

func TestCreateRejectsUnknownType(t *testing.T) {
	store, _ := newStore(t)
	for _, typ := range []Type{"", "dsa", "rsa-1024", "ed25519 "} {
		if _, err := store.Create("k1", typ); err == nil {
			t.Errorf("type %q must be refused", typ)
		}
	}
}

// K-2: never overwrite, never leave half a pair.
func TestCreateNeverOverwrites(t *testing.T) {
	store, dir := newStore(t)
	private := filepath.Join(dir, "taken")
	if err := os.WriteFile(private, []byte("precious"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Create("taken", Ed25519); err == nil || !strings.Contains(err.Error(), "exists") {
		t.Fatalf("expected an 'exists' error, got %v", err)
	}
	if got, _ := os.ReadFile(private); string(got) != "precious" {
		t.Errorf("the existing file was modified: %q", got)
	}
	if _, err := os.Stat(private + ".pub"); err == nil {
		t.Error("a failed Create must not leave a public key file")
	}

	// a public key file in the way: the private key written first is removed
	pub := filepath.Join(dir, "half.pub")
	if err := os.WriteFile(pub, []byte("precious pub"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Create("half", Ed25519); err == nil {
		t.Fatal("expected an error")
	}
	if _, err := os.Stat(filepath.Join(dir, "half")); err == nil {
		t.Error("a private key must not be left without its pair")
	}
	if got, _ := os.ReadFile(pub); string(got) != "precious pub" {
		t.Errorf("the existing public key file was modified: %q", got)
	}
}

// K-4: the name cannot lead out of the key directory.
func TestNamesAreConfined(t *testing.T) {
	store, dir := newStore(t)
	bad := []string{"", "..", ".", "../x", "a/b", `a\b`, "a.b", ".hidden", "a\x00b", "a\nb", "A", "1abc", "-abc", "a b", strings.Repeat("a", 65), "ünï", "x.pub"}
	for _, name := range bad {
		if err := ValidateName(name); err == nil {
			t.Errorf("%q must be refused", name)
		}
		if _, err := store.Create(name, Ed25519); err == nil {
			t.Errorf("Create(%q) must be refused", name)
		}
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 0 {
		t.Errorf("nothing may be written for a bad name: %v", entries)
	}
	for _, name := range []string{"ab", "build-1", "build_key", strings.Repeat("a", 64)} {
		if err := ValidateName(name); err != nil {
			t.Errorf("%q must be accepted: %v", name, err)
		}
	}
}

func TestSymlinksAreNotFollowed(t *testing.T) {
	store, dir := newStore(t)
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	// a link where the private key would go, and another for the public key
	if err := os.Symlink(outside, filepath.Join(dir, "linked")); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Create("linked", Ed25519); err == nil {
		t.Error("a symlink in the way must stop Create")
	}
	if err := os.Symlink(outside, filepath.Join(dir, "linked2.pub")); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Create("linked2", Ed25519); err == nil {
		t.Error("a symlink at the public key must stop Create")
	}
	if got, _ := os.ReadFile(outside); string(got) != "untouched" {
		t.Errorf("a symlink was followed: %q", got)
	}

	// the directory itself must not be a link
	real := t.TempDir()
	link := filepath.Join(t.TempDir(), "keys")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if _, err := NewStore(link); err == nil {
		t.Error("a key directory that is a symlink must be refused")
	}
}

func TestStoreDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "a", "b", "keys")
	if _, err := NewStore(dir); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != 0o700 {
		t.Errorf("the directory must be created 0700: %v %v", info, err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := NewStore(dir); err == nil || !strings.Contains(err.Error(), "chmod 700") {
		t.Errorf("a directory others can read must be refused, with the hint: %v", err)
	}
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewStore(file); err == nil {
		t.Error("a file is not a directory")
	}
}

func TestRemove(t *testing.T) {
	store, dir := newStore(t)
	if _, err := store.Create("gone", Ed25519); err != nil {
		t.Fatal(err)
	}
	if err := store.Remove("gone"); err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("both files must go: %v", entries)
	}
	if err := store.Remove("gone"); err != nil {
		t.Errorf("removing what is not there is fine: %v", err)
	}
	if err := store.Remove("../x"); err == nil {
		t.Error("a bad name must be refused")
	}
}

// ---- importing public keys -------------------------------------------------

func authorizedKey(t *testing.T, key any) string {
	t.Helper()
	pub, err := ssh.NewPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
}

func rsaKey(t *testing.T, bits int) string {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return authorizedKey(t, &k.PublicKey)
}

// K-3
func TestParsePublicKeyAccepts(t *testing.T) {
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ed := authorizedKey(t, edPub)
	tests := map[string]string{
		"ed25519":                 ed,
		"with a comment":          ed + " alice@laptop",
		"with a trailing newline": ed + "\n",
		"rsa 3072":                rsaKey(t, 3072),
	}
	if !testing.Short() {
		tests["rsa 4096"] = rsaKey(t, 4096)
	}
	for name, in := range tests {
		t.Run(name, func(t *testing.T) {
			key, err := ParsePublicKey(in)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(key.Fingerprint, "SHA256:") || key.Line == "" || strings.Contains(key.Line, "alice") || strings.Contains(key.Line, "\n") {
				t.Errorf("unexpected result: %+v", key)
			}
		})
	}
}

func TestParsePublicKeyRejects(t *testing.T) {
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ed := authorizedKey(t, edPub)
	block, err := ssh.MarshalPrivateKey(edPriv, "")
	if err != nil {
		t.Fatal(err)
	}
	privatePEM := string(pem.EncodeToMemory(block))
	rsa2048 := rsaKey(t, 2048)
	// the base64 of a DSA key is not needed: the type name alone is refused
	dsa := "ssh-dss AAAAB3NzaC1kc3MAAACBAP1/U4EddRIpUt9KnC7s5Of2EbdSPO9EAMMeP4C2USZpRV1AIlH7WT2NWPq/xfW6MPbLm1Vs14E7gB00b/JmYLdrmVClpJ+f6AR7ECLCT7up1/63xhv4O1fnxqimFQ8E+4P208UewwI1VBNaFpEy9nXzrith1yrv8iIDGZ3RSAHHAAAAFQCXYFCPFSMLzLKSuYKi64QL8Fgc9QAAAIEA9+GghdabPd7LvKtcNrhXuXmUr7v6OuqC+VdMCz0HgmdRWVeOutRZT+ZxBxCBgLRJFnEj6EwoFhO3zwkyjMim4TwWeotUfI0o4KOuHiuzpnWRbqN/C/ohNWLx+2J6ASQ7zKTxvqhRkImog9/hWuWfBpKLZl6Ae1UlZAFMO/7PSSoAAACBAKKSU2PFl/qOXmA3p5w7GmcRlcSUlv/4wwJkykU2rZ2hmvFVkZ7L3pPdXa/Jq3vFJvjEmHsvtfLYj5m35vqeVPSIvDlOYuZK3b0bdVHQSXjJbwcbQDMC6WqsGqF5YW4cwvR1lIvKTSpwCbIM2cGLG2cdk0yF2fl9ImRMLdX1 x"
	marker := "CANARY-MARKER-9f2c"
	tests := map[string]string{
		"empty":                  "",
		"whitespace":             "   \n",
		"garbage":                "not a key",
		"truncated":              ed[:len(ed)-12],
		"rsa 2048":               rsa2048,
		"dsa":                    dsa,
		"two keys":               ed + "\n" + ed,
		"key then garbage line":  ed + "\n" + "junk",
		"CRLF inside":            ed + "\r\nextra",
		"authorized_keys option": `command="rm -rf /" ` + ed,
		"from option":            `from="10.0.0.1" ` + ed,
		"private key":            privatePEM,
		"private key marker":     beginOpenSSH + marker,
		"private key in comment": ed + " " + beginRSA + " " + marker,
		"too long":               ed + " " + strings.Repeat("x", MaxPublicKeySize),
		"NUL":                    ed + "\x00",
	}
	for name, in := range tests {
		t.Run(name, func(t *testing.T) {
			key, err := ParsePublicKey(in)
			if err == nil {
				t.Fatalf("must be refused, got %+v", key)
			}
			// the rejection never quotes the input (it may be a private key)
			for _, leaked := range []string{marker, "BEGIN", base64Body(in), "rm -rf"} {
				if leaked != "" && strings.Contains(err.Error(), leaked) {
					t.Errorf("the error quotes the input (%q): %v", leaked, err)
				}
			}
		})
	}
}

// base64Body returns a long run of the input's base64, if it has one.
func base64Body(in string) string {
	for _, field := range strings.Fields(in) {
		if len(field) > 40 {
			if _, err := base64.StdEncoding.DecodeString(field); err == nil {
				return field[:40]
			}
		}
	}
	return ""
}

func FuzzParsePublicKey(f *testing.F) {
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	pub, _ := ssh.NewPublicKey(edPub)
	good := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	for _, s := range []string{good, good + " comment", "", "ssh-rsa AAAA", beginOpenSSH, good + "\n" + good, `command="x" ` + good} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		key, err := ParsePublicKey(in)
		if err != nil {
			// no echo of rejected input
			if len(in) >= 12 && strings.Contains(err.Error(), in) {
				t.Errorf("the error quotes the input: %v", err)
			}
			return
		}
		if strings.ContainsAny(key.Line, "\n\r\x00") || strings.Contains(in, "PRIVATE KEY") || strings.Count(key.Line, " ") != 1 {
			t.Errorf("accepted %q as %q", in, key.Line)
		}
		// what is accepted round-trips through our own parser
		if again, err := ParsePublicKey(key.Line); err != nil || again.Fingerprint != key.Fingerprint {
			t.Errorf("the canonical line does not round-trip: %v", err)
		}
	})
}

// T-10: a public key file is read only from the allowed directories.
func TestReadPublicKeyFile(t *testing.T) {
	allowed := t.TempDir()
	other := t.TempDir()
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	line := authorizedKey(t, edPub)
	good := filepath.Join(allowed, "id.pub")
	outside := filepath.Join(other, "id.pub")
	for _, p := range []string{good, outside} {
		if err := os.WriteFile(p, []byte(line+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if key, err := ReadPublicKeyFile(good, []string{allowed}); err != nil || key.Line == "" {
		t.Fatalf("a file in an allowed directory: %v", err)
	}
	refused := map[string]string{
		"outside":   outside,
		"traversal": filepath.Join(allowed, "..", filepath.Base(other), "id.pub"),
		"relative":  "id.pub",
		"missing":   filepath.Join(allowed, "nope.pub"),
		"directory": allowed,
		"empty":     "",
		"NUL":       good + "\x00",
	}
	for name, path := range refused {
		if _, err := ReadPublicKeyFile(path, []string{allowed}); err == nil {
			t.Errorf("%s must be refused", name)
		}
	}
	// a symlink inside the allowed directory that points outside
	link := filepath.Join(allowed, "link.pub")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPublicKeyFile(link, []string{allowed}); err == nil {
		t.Error("a symlink out of the allowed directory must be refused")
	}
	// a huge file is not read whole
	big := filepath.Join(allowed, "big.pub")
	if err := os.WriteFile(big, bytes.Repeat([]byte("a"), MaxPublicKeySize*4), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPublicKeyFile(big, []string{allowed}); err == nil {
		t.Error("an oversized file must be refused")
	}
	// a private key file is refused without echoing it
	priv := filepath.Join(allowed, "id")
	if err := os.WriteFile(priv, []byte(beginOpenSSH+"\nCANARY-MARKER-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPublicKeyFile(priv, []string{allowed}); err == nil || strings.Contains(err.Error(), "CANARY-MARKER-1") {
		t.Errorf("a private key file must be refused without echo: %v", err)
	}
	if _, err := ReadPublicKeyFile(good, nil); err == nil {
		t.Error("with no allowed directory nothing is readable")
	}
}
