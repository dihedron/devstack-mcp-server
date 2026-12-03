package audit

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRecordAppendsOneLineEach(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	path := filepath.Join(dir, "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	l.Record(Entry{RequestID: "r1", Tool: "create_server", Outcome: "ok", Resources: []string{"server:abc"}})
	l.Record(Entry{RequestID: "r2", Tool: "delete_server", Outcome: "not_managed", Time: time.Unix(0, 0)})
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	// reopening appends, never truncates
	l, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	l.Record(Entry{RequestID: "r3", Tool: "stop_server", Outcome: "ok"})
	_ = l.Close()

	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close() //nolint:errcheck // read only
	var ids []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		var e Entry
		if err := json.Unmarshal(scanner.Bytes(), &e); err != nil {
			t.Fatalf("not JSON: %q", scanner.Text())
		}
		if e.Time.IsZero() {
			t.Error("an entry has no time")
		}
		ids = append(ids, e.RequestID)
	}
	if strings.Join(ids, ",") != "r1,r2,r3" {
		t.Errorf("got %v", ids)
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0o600 {
		t.Errorf("audit file mode %v", info.Mode().Perm())
	}
}

func TestOpenRefusesOpenPermissions(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil { //nolint:gosec // the test needs an open directory
		t.Fatal(err)
	}
	if _, err := Open(filepath.Join(dir, "audit.jsonl")); err == nil || !strings.Contains(err.Error(), "chmod 700") {
		t.Errorf("an open directory must be refused with the chmod hint, got %v", err)
	}
	dir = filepath.Join(t.TempDir(), "d")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "audit.jsonl")
	if err := os.WriteFile(path, nil, 0o644); err != nil { //nolint:gosec // the test needs an open file
		t.Fatal(err)
	}
	if _, err := Open(path); err == nil {
		t.Error("an open file must be refused")
	}
}

func TestNilLogDiscards(t *testing.T) {
	var l *Log
	l.Record(Entry{Tool: "x"})
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestDigestHidesTheValue(t *testing.T) {
	d := Digest("#cloud-config\nsecret: hunter2")
	if strings.Contains(d, "hunter2") || !strings.Contains(d, "sha256:") {
		t.Errorf("bad digest %q", d)
	}
}
