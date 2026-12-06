//go:build lab

package acceptance

// The flows of a layout, proved with netcheck
// (SG-10): the release
// package of netcheck is checked on this host, installed on the lab's
// machines, and the flows of the layout are run from the machines that are the
// sources of them, with test/lab/netcheck/check-flows.sh.

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	netcheckVersion = "2.1.0"
	netcheckRelease = "https://github.com/dihedron/netcheck/releases/download/v" + netcheckVersion + "/"
	// the fingerprint of the key that signs netcheck's releases, which is
	// pinned here and kept in test/lab/netcheck
	netcheckKey = "FB7DE97BAAFAA2A676CEE59A1B34E6A2A14CD06A" // gitleaks:allow: a public key fingerprint
)

// netcheckAssets downloads the Linux package and archive of netcheck into the
// lab's state, checks the signature of the sums against the pinned key and the
// files against the sums, and returns their paths.
func netcheckAssets(t *testing.T) (deb, archive string) {
	t.Helper()
	dir := filepath.Join(lab.state, "netcheck")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	deb = "netcheck_" + netcheckVersion + "_linux_amd64.deb"
	archive = "netcheck_" + netcheckVersion + "_Linux_x86_64.tar.gz"
	sums := "netcheck_" + netcheckVersion + "_checksums.txt"
	for _, name := range []string{deb, archive, sums, sums + ".asc"} {
		path := filepath.Join(dir, name)
		if _, err := os.Stat(path); err == nil {
			continue
		}
		download(t, netcheckRelease+name, path)
	}

	home := t.TempDir()
	gpg := func(args ...string) string {
		out, err := run("gpg", slices.Concat([]string{"--homedir", home, "--batch", "--no-tty"}, args)...)
		if err != nil {
			t.Fatalf("gpg %v: %v", args, err)
		}
		return out
	}
	gpg("--import", "../netcheck/signing-key.asc")
	if out := gpg("--with-colons", "--list-keys"); !strings.Contains(out, ":"+netcheckKey+":") {
		t.Fatalf("the key in test/lab/netcheck is not the pinned one:\n%s", out)
	}
	if out := gpg("--status-fd", "1", "--verify", filepath.Join(dir, sums+".asc"), filepath.Join(dir, sums)); !strings.Contains(out, "VALIDSIG "+netcheckKey) {
		t.Fatalf("the sums are not signed by the pinned key:\n%s", out)
	}
	listed := map[string]string{}
	file, err := os.Open(filepath.Join(dir, sums))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	for scanner := bufio.NewScanner(file); scanner.Scan(); {
		if fields := strings.Fields(scanner.Text()); len(fields) == 2 {
			listed[fields[1]] = fields[0]
		}
	}
	for _, name := range []string{deb, archive} {
		if got := sha256File(t, filepath.Join(dir, name)); got != listed[name] {
			t.Fatalf("%s has the sum %s, the signed sums say %s", name, got, listed[name])
		}
	}
	return filepath.Join(dir, deb), filepath.Join(dir, archive)
}

func download(t *testing.T, url, path string) {
	t.Helper()
	client := &http.Client{Timeout: 3 * time.Minute}
	res, err := client.Get(url) //nolint:noctx // a test
	if err != nil {
		t.Fatalf("downloading %s: %v", url, err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("downloading %s: %s", url, res.Status)
	}
	out, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, res.Body); err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
}

func sha256File(t *testing.T, path string) string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// sshTo is the ssh command of the server, with the options of the lab and a
// command to run on the other side.
func sshTo(created map[string]any, remote string) *exec.Cmd {
	fields := strings.Fields(fmt.Sprint(created["ssh_command"]))
	return exec.Command("ssh", slices.Concat(guestSSHOptions(), fields[1:], []string{remote})...)
}

// putFile copies a local file to a path of the server.
func putFile(t *testing.T, created map[string]any, local, remote string) {
	t.Helper()
	eventually(t, time.Minute, "copying "+local, func() error {
		f, err := os.Open(local)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		cmd := sshTo(created, "cat > "+quote(remote))
		cmd.Stdin = f
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("%w: %s", err, out)
		}
		return nil
	})
}

// putText writes a text to a path of the server.
func putText(t *testing.T, created map[string]any, text, remote string) {
	t.Helper()
	local := filepath.Join(t.TempDir(), filepath.Base(remote))
	if err := os.WriteFile(local, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	putFile(t, created, local, remote)
}

// bundle is a netcheck bundle of TCP checks, "name=host:port".
func bundle(id string, checks ...string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "id: %s\ndescription: %s\ntimeout: 3s\nretries: 1\nchecks:\n", id, id)
	for _, c := range checks {
		name, address, _ := strings.Cut(c, "=")
		fmt.Fprintf(&b, "  - name: %q\n    address: %s\n", name, address)
	}
	return b.String()
}

// installNetcheck puts netcheck and the flow checker on a server, from the
// package checked on this host.
func installNetcheck(t *testing.T, created map[string]any, deb string) {
	t.Helper()
	putFile(t, created, deb, "/tmp/netcheck.deb")
	putFile(t, created, "../netcheck/check-flows.sh", "/tmp/check-flows.sh")
	inGuest(t, created, 5*time.Minute, "sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null && sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq jq /tmp/netcheck.deb >/dev/null && chmod +x /tmp/check-flows.sh && netcheck --help >/dev/null 2>&1; echo $?")
}

// flows runs a bundle of a machine with the checker: the verdict and its text.
func flows(created map[string]any, mode, bundleText, name string, t *testing.T) (string, error) {
	t.Helper()
	putText(t, created, bundleText, "/tmp/"+name+".yaml")
	return guest(created, "/tmp/check-flows.sh "+mode+" /tmp/"+name+".yaml 2>&1")
}
