# Setup

## Requirements

- a DevStack or OpenStack cloud with the identity (Keystone), compute (Nova), network (Neutron) and image (Glance) services, and the block storage service (Cinder) if existing volumes are to be attached;
- an MCP client that starts a server over stdio, such as Claude Code or Claude Desktop;
- Go 1.27 or later, to build from source.

## Installing

Release archives and packages are attached to each release on GitHub. To build from source:

```bash
git clone https://github.com/dihedron/devstack-mcp-server
cd devstack-mcp-server
make
```

The binary is written under `dist/`. `make help` lists the other targets, including `make test`, `make lint`, `make vuln` and `make secrets`. Check the build with:

```bash
devstack-mcp-server version --verbose
```

## Credentials: clouds.yaml

The server reads the ordinary OpenStack `clouds.yaml`, searched in `$OS_CLIENT_CONFIG_FILE`, `./clouds.yaml`, `~/.config/openstack/clouds.yaml` and `/etc/openstack/clouds.yaml`, unless the policy file names a path. A `secure.yaml` beside it is merged over it. One named cloud is used.

```yaml
clouds:
  mycloud:
    auth_type: v3applicationcredential
    auth:
      auth_url: https://keystone.example.org:5000/v3
      application_credential_id: "..."
      application_credential_secret: "..."
    region_name: RegionOne
```

Use **application credentials**, ideally with access rules: a leaked one can be revoked without changing a password. Password authentication (`password`, `v3password`) works too. The files must not be readable by group or others (`chmod 600`), as `ssh` demands of private keys; a plain `http://` authentication URL and `verify: false` are refused unless the policy file says `allow_insecure_tls: true`.

## The policy file

The policy file says what the agent may do. It is searched in `--config`, `$DEVSTACK_MCP_CONFIG`, `./devstack-mcp-server.yaml` and `~/.config/devstack-mcp-server/config.yaml`. A conservative start:

```yaml
cloud: mycloud
defaults:
  image: ubuntu-24.04
  flavor: m1.small
  network: private
  floating_ip_network: public
images:
  ubuntu-24.04: { ssh_user: ubuntu }
policy:
  allowed_flavors: [m1.small, m1.medium]
  allowed_images: [ubuntu-24.04]
  allowed_networks: [private]
  ssh_source_cidrs: ["10.0.0.0/8"]
  allow_floating_ips: true
```

Everything that is not written takes the default of the configuration reference. The key directory, where generated private keys are kept, must be mode `0700`: create it before the first start.

```bash
mkdir -p -m 0700 ~/.local/share/devstack-mcp-server/keys
devstack-mcp-server config check
devstack-mcp-server cloud check
```

`config check` validates both files without the network and reports every problem at once with its line; `cloud check` authenticates, probes compute, network and image with one read each, prints the quota and changes nothing.

## Registering the server with a client

Claude Code, in the project's `.mcp.json`:

```json
{
  "mcpServers": {
    "devstack": {
      "command": "devstack-mcp-server",
      "args": ["serve", "--config", "/home/me/.config/devstack-mcp-server/config.yaml"]
    }
  }
}
```

Claude Desktop, in `claude_desktop_config.json`, takes the same `mcpServers` entry. The client starts the process and owns the pipe: nothing listens on the network.
