package tools

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"

	"github.com/dihedron/devstack-mcp-server/internal/config"
	"github.com/dihedron/devstack-mcp-server/internal/devstack"
	"github.com/dihedron/devstack-mcp-server/internal/keys"
	"github.com/mark3labs/mcp-go/mcp"
)

func (d Deps) keypairTools() []entry {
	var tools []entry
	// as a service the private key would be the service's, not the caller's
	if d.Policy.Enabled(config.FeatureKeypairCreate) && d.CallerUID == nil {
		tools = append(tools, entry{tool: mutatingTool("create_keypair",
			"Generates a key pair on this machine, imports the public half into the cloud and keeps the private half in a file only you can read: the answer holds its path and fingerprint, never the key. The name gets the policy's prefix.",
			false, false,
			mcp.WithString("name", mcp.Required(), mcp.Description("The name of the key pair: lower case letters, digits, '-' and '_'.")),
			mcp.WithString("type", mcp.Enum("ed25519", "rsa-4096"), mcp.Description("The type of key (default ed25519)."))),
			handler: d.mutate("create_keypair", d.createKeypair)})
	}
	if d.Policy.Enabled(config.FeatureKeypairImport) {
		tools = append(tools, entry{tool: mutatingTool("import_keypair",
			"Imports an existing public key as a key pair, from its text or from a file in a directory the policy allows. Private keys, weak keys and options are refused. The name gets the policy's prefix.",
			false, false,
			mcp.WithString("name", mcp.Required(), mcp.Description("The name of the key pair.")),
			mcp.WithString("public_key", mcp.Description("The public key, one line, as in an authorized_keys file.")),
			mcp.WithString("public_key_path", mcp.Description("The absolute path of a public key file, in an allowed directory."))),
			handler: d.mutate("import_keypair", d.importKeypair)})
	}
	if d.Policy.Enabled(config.FeatureKeypairDelete) {
		tools = append(tools, entry{tool: mutatingTool("delete_keypair",
			"Deletes a key pair this server created, and its local files if it wrote them. confirm_name must repeat the name.",
			true, true,
			mcp.WithString("name", mcp.Required(), mcp.Description("The name of the key pair.")),
			mcp.WithString("confirm_name", mcp.Required(), mcp.Description("The name again, to confirm."))),
			handler: d.mutate("delete_keypair", d.deleteKeypair)})
	}
	return tools
}

// keypairExists reports whether the cloud has a key pair of this name.
func keypairExists(list []devstack.Keypair, name string) bool {
	return slices.ContainsFunc(list, func(k devstack.Keypair) bool { return k.Name == name })
}

func (d Deps) createKeypair(ctx context.Context, req mcp.CallToolRequest, m *mutation) (*mcp.CallToolResult, error) {
	args := argsOf(req)
	if err := args.only("name", "type", "dry_run"); err != nil {
		return fail(ctx, err), nil
	}
	name, err := args.text("name", true)
	if err != nil {
		return fail(ctx, err), nil
	}
	kind, err := args.text("type", false)
	if err != nil {
		return fail(ctx, err), nil
	}
	dry, err := args.flag("dry_run", false)
	if err != nil {
		return fail(ctx, err), nil
	}
	typ := keys.Ed25519
	switch kind {
	case "", "ed25519":
	case "rsa-4096":
		typ = keys.RSA4096
	default:
		return fail(ctx, invalidArgf("the key type must be ed25519 or rsa-4096")), nil
	}
	full, err := d.Policy.KeypairName(name)
	if err != nil {
		return fail(ctx, err), nil
	}
	defer d.locks.lock(keypairLock + full)()

	existing, err := d.Client.Keypairs(ctx)
	if err != nil {
		return fail(ctx, err), nil
	}
	if keypairExists(existing, full) {
		return fail(ctx, conflictf("a key pair named %s already exists", full)), nil
	}
	if dry {
		return ok(ctx, map[string]any{"dry_run": true, "would_create": map[string]any{"keypair": full, "type": string(typ)}})
	}

	pair, err := d.Keys.Create(full, typ)
	switch {
	case errors.Is(err, keys.ErrExists):
		return fail(ctx, conflictf("a key file named %s is already in the key directory: it is never overwritten", full)), nil
	case err != nil:
		return fail(ctx, fmt.Errorf("creating the key: %w", err)), nil
	}
	m.did("key-files", full)
	if err := d.Client.ImportKeypair(ctx, full, pair.PublicKey); err != nil {
		if removeErr := d.Keys.Remove(full); removeErr != nil {
			slog.Error("removing the key files of a key pair that was not imported", "name", full, "error", removeErr)
			return fail(ctx, rolledBackNote(err, nil, []string{"the key files of " + full})), nil
		}
		m.rolledBack = append(m.rolledBack, "key-files:"+full)
		return fail(ctx, rolledBackNote(err, []string{"the key files of " + full}, nil)), nil
	}
	m.did("keypair", full)
	return ok(ctx, map[string]any{
		"name": full, "type": string(typ), "fingerprint": pair.Fingerprint,
		"private_key_path": pair.PrivateKeyPath, "public_key_path": pair.PublicKeyPath, "public_key": pair.PublicKey,
		"note": "the private key stays in the file; it is never shown",
	})
}

func (d Deps) importKeypair(ctx context.Context, req mcp.CallToolRequest, m *mutation) (*mcp.CallToolResult, error) {
	args := argsOf(req)
	if err := args.only("name", "public_key", "public_key_path", "dry_run"); err != nil {
		return fail(ctx, err), nil
	}
	name, err := args.text("name", true)
	if err != nil {
		return fail(ctx, err), nil
	}
	text, err := args.text("public_key", false)
	if err != nil {
		return fail(ctx, err), nil
	}
	path, err := args.text("public_key_path", false)
	if err != nil {
		return fail(ctx, err), nil
	}
	dry, err := args.flag("dry_run", false)
	if err != nil {
		return fail(ctx, err), nil
	}
	if path != "" && d.CallerUID != nil {
		return fail(ctx, notAsService("public_key_path")), nil
	}
	if (text == "") == (path == "") {
		return fail(ctx, invalidArgf("give exactly one of public_key and public_key_path")), nil
	}
	full, err := d.Policy.KeypairName(name)
	if err != nil {
		return fail(ctx, err), nil
	}
	var key *keys.PublicKey
	if text != "" {
		key, err = keys.ParsePublicKey(text)
	} else {
		dirs := []string{d.Keys.Dir()}
		for _, dir := range d.Policy.AllowedPublicKeyDirs() {
			dirs = append(dirs, config.ExpandPath(dir))
		}
		key, err = keys.ReadPublicKeyFile(path, dirs)
	}
	if err != nil {
		// the messages of the keys package never quote the input
		return fail(ctx, invalidArgf("%s", err.Error())), nil
	}
	defer d.locks.lock(keypairLock + full)()

	existing, err := d.Client.Keypairs(ctx)
	if err != nil {
		return fail(ctx, err), nil
	}
	if keypairExists(existing, full) {
		return fail(ctx, conflictf("a key pair named %s already exists", full)), nil
	}
	if dry {
		return ok(ctx, map[string]any{"dry_run": true, "would_create": map[string]any{"keypair": full, "fingerprint": key.Fingerprint}})
	}
	if err := d.Client.ImportKeypair(ctx, full, key.Line); err != nil {
		return fail(ctx, err), nil
	}
	m.did("keypair", full)
	return ok(ctx, map[string]any{"name": full, "type": key.Type, "fingerprint": key.Fingerprint})
}

func (d Deps) deleteKeypair(ctx context.Context, req mcp.CallToolRequest, m *mutation) (*mcp.CallToolResult, error) {
	args := argsOf(req)
	if err := args.only("name", "confirm_name", "dry_run"); err != nil {
		return fail(ctx, err), nil
	}
	name, err := args.text("name", true)
	if err != nil {
		return fail(ctx, err), nil
	}
	confirm, err := args.text("confirm_name", true)
	if err != nil {
		return fail(ctx, err), nil
	}
	dry, err := args.flag("dry_run", false)
	if err != nil {
		return fail(ctx, err), nil
	}
	existing, err := d.Client.Keypairs(ctx)
	if err != nil {
		return fail(ctx, err), nil
	}
	// the name as given if the cloud has it, else with the policy's prefix
	actual := name
	if !keypairExists(existing, name) {
		prefixed, nameErr := d.Policy.KeypairName(name)
		if nameErr != nil {
			return fail(ctx, nameErr), nil
		}
		actual = prefixed
	}
	if err := d.Policy.Managed(d.Policy.IsManagedName(actual)); err != nil {
		return fail(ctx, err), nil
	}
	if err := d.Policy.Confirm(confirm, name, actual); err != nil {
		return fail(ctx, err), nil
	}
	defer d.locks.lock(keypairLock + actual)()
	if dry {
		return ok(ctx, map[string]any{"dry_run": true, "would_delete": map[string]any{"keypair": actual}})
	}

	present := keypairExists(existing, actual)
	if present {
		if err := d.Client.DeleteKeypair(ctx, actual); err != nil {
			return fail(ctx, err), nil
		}
		m.did("keypair", actual)
	}
	removed := false
	if keys.ValidateName(actual) == nil && d.localKeyExists(actual) {
		if err := d.Keys.Remove(actual); err != nil {
			return fail(ctx, fmt.Errorf("removing the key files: %w", err)), nil
		}
		m.did("key-files", actual)
		removed = true
	}
	return ok(ctx, map[string]any{"name": actual, "deleted": present, "already_absent": !present, "local_files_removed": removed})
}

// localKeyExists reports whether the key directory holds the private key of a
// pair of this name (the name was validated: it cannot lead out of it).
func (d Deps) localKeyExists(name string) bool {
	info, err := os.Lstat(filepath.Join(d.Keys.Dir(), name))
	return err == nil && info.Mode().IsRegular()
}
