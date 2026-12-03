# devstack-mcp-server

An [MCP](https://modelcontextprotocol.io) server that lets an AI agent create and manage virtual machines on one project of a DevStack (OpenStack) cloud, within limits set by the operator: it creates VMs and either generates a key pair or injects an existing public key, so that you can connect to them with SSH, Ansible or any other tool.

**Status:** version 0.1.0 (pre-1.0: no backward compatibility is kept between releases). The full documentation is the Manual (PDF, attached to each release; sources in [docs/manual](docs/manual)); the design is in [.specs/devstack-mcp-server.md](.specs/devstack-mcp-server.md).

## What it does

- lists images, flavours, networks, key pairs, servers, quotas, and, when allowed, existing free ports and volumes;
- creates a VM with a way in (an existing key pair, an imported public key, or a key pair generated locally: the private key goes to a `0600` file and is never returned), optionally on pre-existing ports and with pre-existing volumes attached;
- starts, stops, reboots and deletes the VMs it created, manages floating IPs, and renders an Ansible inventory;
- obeys an operator policy (allow-lists, limits, SSH sources, rate limit), rolls back what a failed call created, and audits every change.

## Quick start

1. Put an application credential in `~/.config/openstack/clouds.yaml` (mode `0600`).
2. Write the policy file `~/.config/devstack-mcp-server/config.yaml` (see the Manual, chapter Setup) and create the key directory with mode `0700`.
3. `devstack-mcp-server config check && devstack-mcp-server cloud check`.
4. Register the server with your client.

Claude Code (`.mcp.json`) and Claude Desktop (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "devstack": {
      "command": "devstack-mcp-server",
      "args": ["serve"]
    }
  }
}
```

## Build and test

```bash
make            # lint and build
go test ./...   # tests
make docs       # the Manual, in build/docs (needs docker or podman)
make help       # all targets
```

## Run

```bash
devstack-mcp-server config check   # validate the policy file and clouds.yaml (no network)
devstack-mcp-server config show    # the effective configuration, secrets masked
devstack-mcp-server cloud check    # authenticate and probe the cloud, print the quota
devstack-mcp-server serve          # MCP over stdio
devstack-mcp-server version -v     # build information
```

## Known Vulnerabilities

`make vuln` lists one accepted finding (`ACCEPTED_VULNS` in `custom.mk`) and passes; any other finding fails it.

- **[GO-2026-6911](https://pkg.go.dev/vuln/GO-2026-6911)** (`github.com/mark3labs/mcp-go`, no fix available): the Streamable HTTP client in `client/transport` follows redirects and sends its credentials to the new host. This server uses only the `mcp` and `server` packages, so the vulnerable package is not in the binary. Remove this note when the advisory is fixed.

## Licence

GNU Affero General Public License, version 3.
