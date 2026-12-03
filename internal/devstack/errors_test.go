package devstack

import (
	"errors"
	"strings"
	"testing"
)

func TestScrub(t *testing.T) {
	got := scrub("failed: hunter2 and also s3cr3t; again hunter2", "hunter2", "s3cr3t", "")
	if strings.Contains(got, "hunter2") || strings.Contains(got, "s3cr3t") {
		t.Errorf("scrub left a secret: %q", got)
	}
	if scrub("nothing here", "") != "nothing here" {
		t.Error("an empty secret must not mangle the text")
	}
}

func TestTruncate(t *testing.T) {
	if got := truncate(strings.Repeat("x", 1000)); len(got) > maxMessage+10 {
		t.Errorf("not truncated: %d", len(got))
	}
	if got := truncate("short\nwith\tcontrol\x00chars"); strings.ContainsAny(got, "\n\t\x00") {
		t.Errorf("control characters survive: %q", got)
	}
}

func TestErrorUnwrap(t *testing.T) {
	cause := errors.New("boom")
	err := &Error{Code: CodeCloudError, Message: "failed", err: cause}
	if !errors.Is(err, cause) || !strings.Contains(err.Error(), "cloud_error") {
		t.Errorf("unexpected: %v", err)
	}
}
