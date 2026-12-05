package tools

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/dihedron/devstack-mcp-server/internal/config"
	"github.com/mark3labs/mcp-go/mcp"
)

// toolNames lists the tools the session offers.
func (e *env) toolNames() []string {
	e.t.Helper()
	res, err := e.mcp.ListTools(context.Background(), mcp.ListToolsRequest{})
	if err != nil {
		e.t.Fatal(err)
	}
	var names []string
	for _, tool := range res.Tools {
		names = append(names, tool.Name)
	}
	slices.Sort(names)
	return names
}

// all enables every feature, then switches off the ones named.
func all(off ...string) func(*config.Config) {
	return func(c *config.Config) {
		for _, f := range config.FeatureNames {
			c.Features[f] = !slices.Contains(off, f)
		}
	}
}

// F-1: a tool whose feature is off is not offered.
func TestDisabledFeaturesHideTheirTools(t *testing.T) {
	for feature, tool := range map[string]string{
		config.FeatureServerCreate: "create_server", config.FeatureServerDelete: "delete_server",
		config.FeatureServerStart: "start_server", config.FeatureServerStop: "stop_server",
		config.FeatureServerReboot: "reboot_server", config.FeatureServerPause: "pause_server",
		config.FeatureServerUnpause: "unpause_server", config.FeatureServerShelve: "shelve_server",
		config.FeatureServerUnshelve: "unshelve_server", config.FeatureServerFloatingIP: "attach_floating_ip",
		config.FeatureKeypairCreate: "create_keypair", config.FeatureKeypairImport: "import_keypair",
		config.FeatureKeypairDelete: "delete_keypair",
	} {
		if names := newEnv(t, all()).toolNames(); !slices.Contains(names, tool) {
			t.Errorf("%s on: %s is missing from %v", feature, tool, names)
		}
		if names := newEnv(t, all(feature)).toolNames(); slices.Contains(names, tool) {
			t.Errorf("%s off: %s is offered", feature, tool)
		}
	}
}

// F-3: with no features there are read-only tools only.
func TestNoFeaturesMeansReadOnly(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.Features = nil })
	res, err := e.mcp.ListTools(context.Background(), mcp.ListToolsRequest{})
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range res.Tools {
		if hint := tool.Annotations.ReadOnlyHint; hint == nil || !*hint {
			t.Errorf("%s changes things and is offered", tool.Name)
		}
		if tool.Name == "list_ports" || tool.Name == "list_volumes" {
			t.Errorf("%s is offered with no feature that uses it", tool.Name)
		}
	}
}

// F-1: an argument of a disabled feature is refused, and nothing is touched.
func TestDisabledFeaturesRefuseTheirArguments(t *testing.T) {
	key := map[string]any{"generate": map[string]any{"name": "k1"}}
	for _, c := range []struct {
		feature string
		args    map[string]any
	}{
		{config.FeatureKeypairCreate, map[string]any{"name": "a1", "key": key}},
		{config.FeatureKeypairImport, map[string]any{"name": "a1", "key": map[string]any{"import": map[string]any{"name": "k1", "public_key": "ssh-ed25519 AAAA"}}}},
		{config.FeatureServerFloatingIP, map[string]any{"name": "a1", "key": key, "floating_ip": true}},
		{config.FeatureServerUserData, map[string]any{"name": "a1", "key": key, "user_data": "#!/bin/sh"}},
		{config.FeatureServerExistingPorts, map[string]any{"name": "a1", "key": key, "ports": []any{"p"}}},
		{config.FeatureServerExistingVolumes, map[string]any{"name": "a1", "key": key, "volumes": vols("v")}},
	} {
		off := []string{c.feature}
		switch c.feature { // the argument stays when the agent can make its own
		case config.FeatureServerExistingPorts:
			off = append(off, config.FeaturePortCreate)
		case config.FeatureServerExistingVolumes:
			off = append(off, config.FeatureVolumeCreate)
		}
		e := newEnv(t, all(off...))
		before := e.fake.MutatingCalls()
		res := e.call("create_server", c.args)
		if res.errorCode() != "policy_denied" || !strings.Contains(res.Text, "features."+c.feature) {
			t.Errorf("%s off: %s", c.feature, res)
		}
		if after := e.fake.MutatingCalls(); after != before {
			t.Errorf("%s off: the cloud was changed: %v", c.feature, after)
		}
	}
}

func TestDeleteKeypairWithTheServerNeedsItsFeature(t *testing.T) {
	e := newEnv(t, all(config.FeatureKeypairDelete))
	res := e.call("delete_server", map[string]any{"server": "mcp-build-1", "confirm_name": "mcp-build-1", "delete_keypair": true})
	if res.errorCode() != "policy_denied" || e.fake.MutatingCalls() != 0 {
		t.Errorf("%s (%d changes)", res, e.fake.MutatingCalls())
	}
}
