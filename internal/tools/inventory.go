package tools

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/dihedron/devstack-mcp-server/internal/devstack"
	"github.com/dihedron/devstack-mcp-server/internal/keys"
	"github.com/mark3labs/mcp-go/mcp"
	"go.yaml.in/yaml/v3"
)

var (
	// an inventory alias is a host name: nothing that can carry a second
	// variable, a second host or a command into the file
	aliasPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{1,62}$`)
	// a path that is safe in an INI inventory, where a space or a quote ends a value
	safePath = regexp.MustCompile(`^[A-Za-z0-9_./+@:=~-]+$`)
)

// inventoryHost is a host of the inventory, every field of which has been
// validated.
type inventoryHost struct {
	alias, address, user, keyFile string
	// fixed is the address the other servers reach this one at.
	fixed  string
	mounts []string
}

type skippedHost struct {
	Name   string `json:"name"`
	ID     string `json:"id"`
	Reason string `json:"reason"`
}

func (d Deps) getInventory(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := argsOf(req)
	if err := args.only("format"); err != nil {
		return fail(ctx, err), nil
	}
	format, err := args.text("format", false)
	if err != nil {
		return fail(ctx, err), nil
	}
	switch format {
	case "":
		format = "yaml"
	case "yaml", "ini":
	default:
		return fail(ctx, invalidArgf("the format must be yaml or ini")), nil
	}

	servers, err := d.Client.Servers(ctx)
	if err != nil {
		return fail(ctx, err), nil
	}
	// what an image says about its login name is a fallback: best effort
	advertised := map[string]string{}
	if images, imagesErr := d.Client.Images(ctx); imagesErr == nil {
		for _, i := range images {
			advertised[i.Name] = i.AdminUser
		}
	}

	var hosts []inventoryHost
	skipped := []skippedHost{}
	for _, s := range servers {
		if !d.managed(s) {
			continue
		}
		host, reason := d.inventoryHost(s, advertised[s.ImageName])
		if reason != "" {
			skipped = append(skipped, skippedHost{Name: sanitizeLine(s.Name, 64), ID: sanitizeLine(s.ID, 64), Reason: reason})
			continue
		}
		hosts = append(hosts, host)
	}
	sort.Slice(hosts, func(i, j int) bool { return hosts[i].alias < hosts[j].alias })

	text, err := renderInventory(hosts, format)
	if err != nil {
		return fail(ctx, err), nil
	}
	return ok(ctx, map[string]any{"format": format, "inventory": text, "skipped": skipped})
}

// inventoryHost validates a server for the inventory; a server that cannot be
// described safely is skipped, with the reason.
func (d Deps) inventoryHost(s devstack.Server, advertisedUser string) (inventoryHost, string) {
	if !aliasPattern.MatchString(s.Name) {
		return inventoryHost{}, "the name cannot be used as a host name in an inventory"
	}
	address := ""
	for _, a := range s.Addresses {
		if parsed, err := netip.ParseAddr(a.Addr); err == nil && (a.Floating || address == "") {
			address = parsed.String()
			if a.Floating {
				break
			}
		}
	}
	if address == "" {
		return inventoryHost{}, "no usable address"
	}
	host := inventoryHost{alias: s.Name, address: address, fixed: fixedAddress(s), user: d.sshUser(s.ImageName, advertisedUser), mounts: mountPaths(s)}
	if keys.ValidateName(s.KeyName) == nil {
		path := filepath.Join(d.Config.Defaults.KeyDirectory, s.KeyName)
		if info, err := os.Lstat(path); err == nil && info.Mode().IsRegular() && safePath.MatchString(path) {
			host.keyFile = path
		}
	}
	return host, ""
}

// fixedAddress is the first fixed address of a server that parses, or "".
func fixedAddress(s devstack.Server) string {
	for _, a := range s.Addresses {
		if parsed, err := netip.ParseAddr(a.Addr); err == nil && !a.Floating {
			return parsed.String()
		}
	}
	return ""
}

// renderInventory writes the inventory. YAML goes through the YAML encoder; the
// INI lines are built from fields that were all validated above.
func renderInventory(hosts []inventoryHost, format string) (string, error) {
	if format == "ini" {
		return renderINI(hosts), nil
	}
	return renderYAML(hosts)
}

func renderINI(hosts []inventoryHost) string {
	var b strings.Builder
	for _, h := range hosts {
		fmt.Fprintf(&b, "%s ansible_host=%s", h.alias, h.address)
		if h.fixed != "" {
			fmt.Fprintf(&b, " mcp_fixed_ip=%s", h.fixed)
		}
		if h.user != "" {
			fmt.Fprintf(&b, " ansible_user=%s", h.user)
		}
		if h.keyFile != "" {
			fmt.Fprintf(&b, " ansible_ssh_private_key_file=%s", h.keyFile)
		}
		if len(h.mounts) > 0 {
			// the paths hold only letters, digits, '_', '-' and '/'
			fmt.Fprintf(&b, ` mcp_mounts='["%s"]'`, strings.Join(h.mounts, `","`))
		}
		b.WriteString("\n")
	}
	return b.String()
}

func renderYAML(hosts []inventoryHost) (string, error) {
	entries := map[string]map[string]any{}
	for _, h := range hosts {
		vars := map[string]any{"ansible_host": h.address}
		if h.fixed != "" {
			vars["mcp_fixed_ip"] = h.fixed
		}
		if h.user != "" {
			vars["ansible_user"] = h.user
		}
		if h.keyFile != "" {
			vars["ansible_ssh_private_key_file"] = h.keyFile
		}
		if len(h.mounts) > 0 {
			vars["mcp_mounts"] = h.mounts
		}
		entries[h.alias] = vars
	}
	out, err := yaml.Marshal(map[string]any{"all": map[string]any{"hosts": entries}})
	if err != nil {
		return "", fmt.Errorf("rendering the inventory: %w", err)
	}
	return string(out), nil
}
