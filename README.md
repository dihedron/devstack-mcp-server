<p align="center">
  <img src="docs/common/artwork/logo.svg" width="220" alt="devstack-mcp-server logo: the OpenStack mark on a circuit board">
</p>

# devstack-mcp-server

An [MCP](https://modelcontextprotocol.io) server that lets an AI agent create and manage virtual machines on one project of a DevStack (OpenStack) cloud, within limits set by the operator: it creates VMs and either generates a key pair or injects an existing public key, so that you can connect to them with SSH, Ansible or any other tool.

**Status:** version 0.2.0 (pre-1.0: no backward compatibility is kept between releases). The full documentation is the Manual (PDF, attached to each release; sources in [docs/manual](docs/manual)); the design is in [.specs/devstack-mcp-server.md](.specs/devstack-mcp-server.md).

## Disclaimer

This is a personal project, meant to ease the integration of development tools and to foster good integration testing practices against real virtual machines. It is not associated with, endorsed by or sponsored by the OpenInfra Foundation. OpenStack, DevStack and the OpenStack logo are trademarks or projects of their respective owners.

## What it does

- lists images, flavours, networks, key pairs, servers, quotas, ports and volumes;
- creates a VM with a way in (an existing key pair, an imported public key, or a key pair generated locally: the private key goes to a `0600` file and is never returned), optionally on pre-existing ports, with new or pre-existing data volumes mounted at chosen directories;
- starts, stops, reboots, pauses, shelves and deletes the VMs it created (keeping their ports or volumes if asked), manages floating IPs, and renders an Ansible inventory;
- creates security groups and opens, within the policy, the ports a test needs, also from one machine to another;
- creates, deletes, tags, attaches and detaches network ports (also on provider networks) and data volumes;
- switches each feature on or off in a configuration file, which on a shared machine the agent cannot read, and can take its credentials from OpenBao with its SPIFFE identity;
- obeys an operator policy (allow-lists, limits, SSH sources, rate limit), rolls back what a failed call created, and audits every change.
- keeps the users of one project apart: each resource carries the user id of its creator and only that user changes it (unless the operator allows otherwise);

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
make man        # docs/man/devstack-mcp-server.1 from its Markdown (docker or podman); man-check fails when it is stale
make help       # all targets
```

## Run

```bash
devstack-mcp-server config check   # validate the policy file and clouds.yaml (no network)
devstack-mcp-server config show    # the effective configuration, secrets masked
devstack-mcp-server cloud check    # authenticate and probe the cloud, print the quota
devstack-mcp-server serve          # MCP over stdio
devstack-mcp-server connect        # MCP to the server running as a systemd service (see the Manual)
devstack-mcp-server version -v     # build information
```

## Lab

`test/lab/` builds a throw-away DevStack on a libvirt VM with nested KVM and runs the server against it ([spec](.specs/devstack-mcp-server-lab.md)). It needs x86-64 Linux with nested virtualisation, libvirt, Ansible, about 20 GiB of free memory and 70 GiB of disk.

```bash
test/lab/lab.sh up      # 20 to 40 minutes the first time
test/lab/lab.sh test    # acceptance tests
test/lab/lab.sh service # the systemd service, installed in the VM and removed
test/lab/lab.sh modes up && test/lab/lab.sh modes test   # the four installation modes on a VM of their own
test/lab/lab.sh modes rpm       # the .rpm on AlmaLinux with SELinux
test/lab/lab.sh stop    # keep it for later; "start" resumes, "down" removes it
```

`test/lab/lab.sh patroni up` preallocates three ports and three volumes for an agent to build a PostgreSQL + Patroni cluster on; `patroni down` removes the cluster and them ([spec](.specs/devstack-mcp-server-lab-patroni.md)). `test/lab/patroni/` holds the instruction given to the agent, and the playbook and inventory it produced; rerun it from that directory with `ansible-playbook -i inventory.yml playbook.yml`. The cluster has no TLS and is not fit for production. Remove it before `lab.sh test`: its VMs use up the policy's limits.

`test/lab/secgroups/` holds the instruction given to an agent to set up a web VM and a PostgreSQL VM with their own security groups, and the playbook and inventory it produced ([spec](.specs/devstack-mcp-server-security-groups.md)). Its VMs were removed after the run: create them again and put their addresses in `inventory.yml` before rerunning it.

## Known Vulnerabilities

None. `make vuln` fails on any finding unless it is listed in `ACCEPTED_VULNS` (`custom.mk`) and explained here.

## Licence

GNU Affero General Public License, version 3.
