# devstack-mcp-server

An [MCP](https://modelcontextprotocol.io) server that lets an AI agent create and manage virtual machines on one project of a DevStack (OpenStack) cloud, within limits set by the operator: it creates VMs and either generates a key pair or injects an existing public key, so that you can connect to them with SSH, Ansible or any other tool.

**Status:** under development; see the specification in [.specs/devstack-mcp-server.md](.specs/devstack-mcp-server.md).

## Build and test

```bash
make            # lint and build
go test ./...   # tests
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
