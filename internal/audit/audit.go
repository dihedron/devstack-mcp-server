// Package audit keeps the append-only record of what the agent changed in the
// cloud: one JSON line per mutation, never one per read, and never a secret.
package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Entry is one mutation.
type Entry struct {
	// Time is when the call finished (UTC).
	Time time.Time `json:"time"`
	// RequestID ties the entry to the server log.
	RequestID string `json:"request_id"`
	// Tool is the tool that was called.
	Tool string `json:"tool"`
	// Cloud is the cloud it ran against.
	Cloud string `json:"cloud"`
	// CallerUID is the user who called, when the server runs as a service.
	CallerUID *uint32 `json:"caller_uid,omitempty"`
	// Owner is the mark of the user who called.
	Owner string `json:"owner,omitempty"`
	// Outcome is "ok" or the error code.
	Outcome string `json:"outcome"`
	// Arguments are the arguments, with anything secret or large elided.
	Arguments map[string]any `json:"arguments,omitempty"`
	// Resources are the ids and names this call created, changed or removed,
	// as "kind:id" strings.
	Resources []string `json:"resources,omitempty"`
	// RolledBack lists what a failed call undid.
	RolledBack []string `json:"rolled_back,omitempty"`
}

// Log is an audit file. The zero value and a nil *Log discard everything.
type Log struct {
	mu   sync.Mutex
	file *os.File
}

// Open opens the audit file for appending, creating it (mode 0600) and its
// directory (mode 0700) if needed. A directory or file others can reach is
// refused.
func Open(path string) (*Log, error) {
	path = filepath.Clean(path)
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("creating the audit directory: %w", err)
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, fmt.Errorf("the audit directory: %w", err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("the audit directory %s must be accessible by its owner only (mode 0700, found %04o): run chmod 700 %s", dir, info.Mode().Perm(), dir)
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600) //nolint:gosec // G304: the path is the operator's own configuration
	if err != nil {
		return nil, fmt.Errorf("opening the audit file: %w", err)
	}
	stat, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("inspecting the audit file: %w", err)
	}
	if !stat.Mode().IsRegular() || stat.Mode().Perm()&0o077 != 0 {
		_ = file.Close()
		return nil, fmt.Errorf("the audit file %s must be a regular file accessible by its owner only (mode 0600, found %04o)", path, stat.Mode().Perm())
	}
	return &Log{file: file}, nil
}

// Record appends an entry. A failure is logged, not returned: the mutation has
// happened, and refusing to say so would help nobody.
func (l *Log) Record(e Entry) {
	if l == nil || l.file == nil {
		return
	}
	if e.Time.IsZero() {
		e.Time = time.Now()
	}
	e.Time = e.Time.UTC()
	line, err := json.Marshal(e)
	if err != nil {
		slog.Error("encoding an audit entry", "request_id", e.RequestID, "error", err)
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, err := l.file.Write(append(line, '\n')); err != nil {
		slog.Error("writing the audit file", "request_id", e.RequestID, "error", err)
	}
}

// Close closes the file.
func (l *Log) Close() error {
	if l == nil || l.file == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	err := l.file.Close()
	l.file = nil
	if err != nil && !errors.Is(err, fs.ErrClosed) {
		return fmt.Errorf("closing the audit file: %w", err)
	}
	return nil
}

// Digest describes a value that must not be written down (user data, key
// material): its length and the start of its SHA-256, which is enough to
// recognise it later.
func Digest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return fmt.Sprintf("%d bytes, sha256:%s", len(value), hex.EncodeToString(sum[:])[:16])
}
