package tools

import (
	"strings"
	"testing"

	"github.com/dihedron/devstack-mcp-server/internal/config"
)

// LC-1: every transition, repeated calls change nothing, a wrong state is a
// conflict that names it.
func TestLifecycle(t *testing.T) {
	e := newEnv(t, all())
	e.ok("create_server", map[string]any{"name": "life", "key": existingKey()})
	step := func(tool, status string, changed bool) {
		t.Helper()
		res := e.ok(tool, map[string]any{"server": "life"})
		if res.JSON["status"] != status || res.JSON["changed"] != changed {
			t.Errorf("%s: %s, want %s changed=%v", tool, res, status, changed)
		}
	}
	refused := func(tool, status string) {
		t.Helper()
		before := e.fake.MutatingCalls()
		res := e.call(tool, map[string]any{"server": "life"})
		if res.errorCode() != "conflict" || !strings.Contains(res.Text, status) || e.fake.MutatingCalls() != before {
			t.Errorf("%s in %s: %s", tool, status, res)
		}
	}
	step("pause_server", "PAUSED", true)
	step("pause_server", "PAUSED", false)
	refused("stop_server", "PAUSED")
	refused("start_server", "PAUSED")
	refused("reboot_server", "PAUSED")
	step("unpause_server", "ACTIVE", true)
	step("unpause_server", "ACTIVE", false)
	step("stop_server", "SHUTOFF", true)
	refused("pause_server", "SHUTOFF")
	refused("unpause_server", "SHUTOFF")
	if res := e.ok("reboot_server", map[string]any{"server": "life", "hard": true}); res.JSON["status"] != "ACTIVE" {
		t.Errorf("hard reboot of a stopped server: %s", res)
	}
	step("shelve_server", "SHELVED_OFFLOADED", true)
	step("shelve_server", "SHELVED_OFFLOADED", false)
	refused("start_server", "SHELVED_OFFLOADED")
	step("unshelve_server", "ACTIVE", true)
	step("unshelve_server", "ACTIVE", false)
	step("stop_server", "SHUTOFF", true)
	step("shelve_server", "SHELVED_OFFLOADED", true)
}

// LC-2: a shelved server still counts against the limits.
func TestShelvedServersCount(t *testing.T) {
	e := newEnv(t, func(c *config.Config) {
		all()(c)
		c.Policy.MaxServers = 2 // the seed holds one
	})
	e.ok("create_server", map[string]any{"name": "one", "key": existingKey()})
	e.ok("shelve_server", map[string]any{"server": "one"})
	if res := e.call("create_server", map[string]any{"name": "two", "key": existingKey()}); res.errorCode() != "quota_exceeded" {
		t.Errorf("got %s", res)
	}
}
