# Setup

## Requirements

- a DevStack or OpenStack cloud with the identity (Keystone), compute (Nova), network (Neutron) and image (Glance) services, and the block storage service (Cinder) if volumes are to be used;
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
  # what security group rules may open, and from where (see Security groups)
  allowed_ingress_ports: ["8080", "5432"]
  ingress_source_cidrs: ["10.0.0.0/8"]
features:
  server.create: true
  server.delete: true
  server.floating_ip: true
  keypair.create: true
  security_group.create: true
  security_group.delete: true
```

Everything that is not written takes the default of the configuration reference. The key directory, where generated private keys are kept, must be mode `0700`: create it before the first start.

```bash
mkdir -p -m 0700 ~/.local/share/devstack-mcp-server/keys
devstack-mcp-server config check
devstack-mcp-server cloud check
```

`config check` validates both files without the network and reports every problem at once with its line; `cloud check` authenticates, probes compute, network and image with one read each, prints the quota and changes nothing.

## A machine shared with the agent

The server runs as the user who starts it, and so does any shell the agent has: whatever the server can read from the user's files, the agent can read too. To keep the configuration and the credentials from it, create the **system configuration** `/etc/devstack-mcp-server/config.yaml`.

```bash
sudo install -o root -g devstack-mcp -m 0640 config.yaml /etc/devstack-mcp-server/config.yaml
```

When that file exists:

- it is the only configuration: `--config`, `--cloud` and `$DEVSTACK_MCP_CONFIG` are refused;
- it and its directories must belong to root and not be writable by group or others; its paths must be absolute or start with `~/`;
- the server drops its caller's environment (no `.env`, proxy variables, `SPIFFE_ENDPOINT_SOCKET` or log file; only the log level stays), takes the home directory from the user database in `/etc/passwd`, and forbids core dumps;
- `config show` is for root only.

The packages create the group `devstack-mcp` and install the binary `root:devstack-mcp`, mode `2755`: the server can read the file, its caller cannot. A binary built or copied by hand has no such protection.

With `credentials.source: vault` register one SPIRE entry per user, with the selectors `unix:uid`, `unix:gid` of `devstack-mcp` and `unix:path` of the binary, and set up OpenBao as in "Credentials from a vault" in the configuration reference. A shell or another program run by the user then gets no identity: check this on your machine before relying on it.

## Running as a service

The server can instead run as its own user, `devstack-mcp`, under systemd. Users of the machine connect to it through a Unix socket and never have access to the cloud credential. All of them act on one project: the cloud cannot tell them apart, but the server can. By default (`policy.ownership: user`) each resource carries the user id of whoever created it and only that user changes it; a team that shares its machines sets `policy.ownership: shared`, and an operator's own agent can be given `manage.others`. The audit log records the uid of each caller. Nothing listens on the network.

A machine has one system configuration, so use either this or the arrangement above, not both.

1. Write `/etc/devstack-mcp-server/config.yaml`, owned `root:devstack-mcp`, mode `0640`. Paths must be absolute or start with `~/`; the home of `devstack-mcp` is `/var/lib/devstack-mcp-server`.
2. Give the service its credential, in one of two ways.
   - **A file.** Keep `clouds.yaml` in `/etc/devstack-mcp-server/`, owned `root:root`, mode `0600`. Set `clouds_file: $CREDENTIALS_DIRECTORY/clouds.yaml` in the configuration. Run `systemctl edit devstack-mcp@.service` and add `LoadCredential=clouds.yaml:/etc/devstack-mcp-server/clouds.yaml` under `[Service]`.
   - **A vault.** Set `credentials.source: vault` (see the configuration reference). The SPIRE registration entry selects `unix:uid` of `devstack-mcp` and `unix:path` of `/usr/bin/devstack-mcp-server`.
3. Add each user to the callers: `usermod -aG devstack-mcp-users USER`. Do not add users to `devstack-mcp`. The user must log in again.
4. Run `systemctl enable --now devstack-mcp.socket`.

In the MCP client, the command is `devstack-mcp-server` and the arguments are `["connect"]`.

Because the server is another user than its caller, it does not generate key pairs (`create_keypair` and `key.generate`: the private key would be unreadable to you) and does not read `public_key_path`. Use an existing key pair, or import the text of your public key.

`config check` and `cloud check` cannot read `$CREDENTIALS_DIRECTORY`, which exists only for the service. After a failed connection, read `journalctl -u 'devstack-mcp@*'`.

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

Claude Desktop, in `claude_desktop_config.json`, takes the same `mcpServers` entry. The client starts the process and owns the pipe: nothing listens on the network. With a system configuration the arguments are `serve` alone.
