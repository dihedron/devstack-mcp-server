package tools

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dihedron/devstack-mcp-server/internal/config"
	"golang.org/x/crypto/ssh"
)

// publicKeyLine makes a public key of a type, as an authorized_keys line.
func publicKeyLine(t *testing.T, kind string, bits int) string {
	t.Helper()
	var public any
	switch kind {
	case "ed25519":
		key, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		public = key
	case "rsa":
		key, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			t.Fatal(err)
		}
		public = &key.PublicKey
	case "ecdsa":
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		public = &key.PublicKey
	}
	key, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
}

// K-1: a generated key pair is written 0600, only the public half goes to the
// cloud, and the private half appears nowhere the agent or the logs can see.
func TestCreateKeypairKeepsThePrivateKeyToItself(t *testing.T) {
	e := newEnv(t, nil)
	res := e.ok("create_keypair", map[string]any{"name": "ci"})
	if res.JSON["name"] != "mcp-ci" {
		t.Errorf("the policy's prefix goes in front: %v", res.JSON["name"])
	}
	path, _ := res.JSON["private_key_path"].(string)
	if path != filepath.Join(e.keyDir, "mcp-ci") {
		t.Errorf("private_key_path %q", path)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the private key must be a 0600 file: %v %v", info, err)
	}
	private, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var body string
	for _, line := range strings.Split(string(private), "\n") {
		if len(line) > 40 && !strings.HasPrefix(line, "-----") {
			body = line
			break
		}
	}
	if body == "" {
		t.Fatal("no private key body to look for")
	}
	for name, where := range map[string]string{"the answer": res.Text, "the audit log": readFile(t, e.auditPath)} {
		if strings.Contains(where, body) || strings.Contains(where, "PRIVATE KEY") {
			t.Errorf("%s holds private key material", name)
		}
	}
	var found bool
	for _, k := range e.fake.Keypairs() {
		if k.Name == "mcp-ci" {
			found = true
			if strings.Contains(k.PublicKey, "PRIVATE") || !strings.HasPrefix(k.PublicKey, "ssh-ed25519 ") {
				t.Errorf("what the cloud got: %q", k.PublicKey)
			}
		}
	}
	if !found {
		t.Error("the cloud has no key pair mcp-ci")
	}
	if _, err := os.Stat(path + ".pub"); err != nil {
		t.Errorf("the public half is kept too: %v", err)
	}
}

// K-2: an existing key file is never overwritten.
func TestCreateKeypairNeverOverwrites(t *testing.T) {
	e := newEnv(t, nil)
	path := filepath.Join(e.keyDir, "mcp-ci")
	if err := os.WriteFile(path, []byte("SENTINEL"), 0o600); err != nil {
		t.Fatal(err)
	}
	res := e.call("create_keypair", map[string]any{"name": "ci"})
	if res.errorCode() != "conflict" {
		t.Fatalf("got %s", res.Text)
	}
	if data, _ := os.ReadFile(path); string(data) != "SENTINEL" {
		t.Errorf("the file was touched: %q", data)
	}
	if e.fake.MutatingCalls() != 0 {
		t.Error("the cloud must not be changed")
	}
	// and a key pair that exists in the cloud is a conflict too
	if e.call("create_keypair", map[string]any{"name": "build-1"}).errorCode() != "conflict" {
		t.Error("an existing key pair must be a conflict")
	}
}

// K-2b: when the cloud refuses the key, the files that were written go away.
func TestCreateKeypairRollsBackItsFiles(t *testing.T) {
	e := newEnv(t, nil)
	e.fake.FailRequest("POST", "/compute/v2.1/os-keypairs", 500)
	res := e.call("create_keypair", map[string]any{"name": "ci"})
	if !res.IsError || !strings.Contains(res.Text, "rolled back") {
		t.Fatalf("got %s", res.Text)
	}
	if entries, _ := os.ReadDir(e.keyDir); len(entries) != 0 {
		t.Errorf("the key directory must be empty: %v", entries)
	}
}

// K-3: public keys are validated; what is refused is never echoed.
func TestImportKeypairValidatesTheKey(t *testing.T) {
	e := newEnv(t, nil)
	good := map[string]string{
		"ed": publicKeyLine(t, "ed25519", 0), "ec": publicKeyLine(t, "ecdsa", 0), "rsa": publicKeyLine(t, "rsa", 4096),
	}
	for name, line := range good {
		res := e.ok("import_keypair", map[string]any{"name": "key-" + name, "public_key": line + " user@host"})
		if !strings.HasPrefix(res.JSON["fingerprint"].(string), "SHA256:") {
			t.Errorf("%s: %s", name, res.Text)
		}
	}
	if len(e.fake.Keypairs()) != 2+len(good) {
		t.Errorf("the cloud has %d key pairs", len(e.fake.Keypairs()))
	}

	before := e.fake.MutatingCalls()
	const marker = "MARKER-SECRET-DO-NOT-ECHO"
	bad := map[string]string{
		"rsa 2048":      publicKeyLine(t, "rsa", 2048),
		"private key":   "-----BEGIN OPENSSH PRIVATE KEY-----\n" + marker + "\n-----END OPENSSH PRIVATE KEY-----",
		"two lines":     good["ed"] + "\n" + good["ec"] + marker,
		"options":       `command="` + marker + `" ` + good["ed"],
		"dsa":           "ssh-dss AAAAB3NzaC1kc3MAAACB" + marker,
		"garbage":       marker,
		"nul":           good["ed"] + "\x00" + marker,
		"empty":         "  ",
		"too long":      strings.Repeat(marker, 1000),
		"another field": good["ed"] + " c1\nssh-ed25519 " + marker,
	}
	for name, text := range bad {
		res := e.call("import_keypair", map[string]any{"name": "bad", "public_key": text})
		if res.errorCode() != "invalid_argument" {
			t.Errorf("%s: got %s", name, res.Text)
		}
		if strings.Contains(res.Text, marker) {
			t.Errorf("%s: the refusal quotes the input: %s", name, res.Text)
		}
	}
	if e.fake.MutatingCalls() != before {
		t.Error("a refused key must not reach the cloud")
	}
	if e.call("import_keypair", map[string]any{"name": "x1"}).errorCode() != "invalid_argument" {
		t.Error("a key is required")
	}
	if e.call("import_keypair", map[string]any{"name": "x1", "public_key": good["ed"], "public_key_path": "/x"}).errorCode() != "invalid_argument" {
		t.Error("only one of the two")
	}
}

// K-3b: a public key file is read only from an allowed directory, and a
// symlink cannot lead out of it.
func TestImportKeypairFromFile(t *testing.T) {
	allowed := t.TempDir()
	outside := t.TempDir()
	line := publicKeyLine(t, "ed25519", 0)
	for dir, name := range map[string]string{allowed: "id.pub", outside: "other.pub"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(line+" me\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(outside, "other.pub"), filepath.Join(allowed, "link.pub")); err != nil {
		t.Fatal(err)
	}
	e := newEnv(t, func(c *config.Config) { c.Policy.AllowedPublicKeyDirs = []string{allowed} })

	e.ok("import_keypair", map[string]any{"name": "from-file", "public_key_path": filepath.Join(allowed, "id.pub")})
	for name, path := range map[string]string{
		"outside the allowed directories": filepath.Join(outside, "other.pub"),
		"a symlink out":                   filepath.Join(allowed, "link.pub"),
		"dot dot":                         filepath.Join(allowed, "..", filepath.Base(outside), "other.pub"),
		"relative":                        "id.pub",
		"nul":                             filepath.Join(allowed, "id.pub") + "\x00",
	} {
		if res := e.call("import_keypair", map[string]any{"name": "bad-file", "public_key_path": path}); res.errorCode() != "invalid_argument" {
			t.Errorf("%s: got %s", name, res.Text)
		}
	}
}

// K-4: names that could lead out of the key directory are refused before
// anything happens.
func TestKeypairNamesAreValidated(t *testing.T) {
	e := newEnv(t, nil)
	for _, name := range []string{"../escape", "a/b", "x\x00y", "UPPER", "with space", "mcp-", "a", ".hidden", "name.pub", strings.Repeat("a", 80)} {
		for _, tool := range []string{"create_keypair", "import_keypair"} {
			args := map[string]any{"name": name}
			if tool == "import_keypair" {
				args["public_key"] = publicKeyLine(t, "ed25519", 0)
			}
			if res := e.call(tool, args); res.errorCode() != "invalid_argument" {
				t.Errorf("%s %q: got %s", tool, name, res.Text)
			}
		}
	}
	if e.fake.MutatingCalls() != 0 {
		t.Error("nothing may reach the cloud")
	}
	if entries, _ := os.ReadDir(e.keyDir); len(entries) != 0 {
		t.Errorf("nothing may be written: %v", entries)
	}
	// a symlink in the way of a new key is not followed
	outside := filepath.Join(t.TempDir(), "victim")
	if err := os.Symlink(outside, filepath.Join(e.keyDir, "mcp-link")); err != nil {
		t.Fatal(err)
	}
	if res := e.call("create_keypair", map[string]any{"name": "link"}); res.errorCode() != "conflict" {
		t.Errorf("got %s", res.Text)
	}
	if _, err := os.Lstat(outside); err == nil {
		t.Error("the symlink was followed")
	}
}

func TestDeleteKeypair(t *testing.T) {
	e := newEnv(t, nil)
	e.ok("create_keypair", map[string]any{"name": "tmp"})
	if res := e.call("delete_keypair", map[string]any{"name": "tmp", "confirm_name": "other"}); res.errorCode() != "confirmation_mismatch" {
		t.Errorf("got %s", res.Text)
	}
	if res := e.call("delete_keypair", map[string]any{"name": "someone-elses", "confirm_name": "someone-elses"}); res.errorCode() != "not_managed" {
		t.Errorf("a key pair of somebody else: %s", res.Text)
	}
	res := e.ok("delete_keypair", map[string]any{"name": "tmp", "confirm_name": "tmp"})
	if res.JSON["deleted"] != true || res.JSON["local_files_removed"] != true {
		t.Errorf("got %s", res.Text)
	}
	if entries, _ := os.ReadDir(e.keyDir); len(entries) != 0 {
		t.Errorf("the local files must go: %v", entries)
	}
	for _, k := range e.fake.Keypairs() {
		if k.Name == "mcp-tmp" {
			t.Error("the key pair must go")
		}
	}
	again := e.ok("delete_keypair", map[string]any{"name": "mcp-tmp", "confirm_name": "mcp-tmp"})
	if again.JSON["already_absent"] != true {
		t.Errorf("deleting twice is a success: %s", again.Text)
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(data)
}
