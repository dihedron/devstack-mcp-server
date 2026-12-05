# devstack-mcp-server: VMs on a DevStack cloud for AI agents

- **Version:** 0.2 (2026-12-05), approved. 0.2 adds the feature map, full server lifecycle, ports, volumes, mounts, tags and vault credentials; what is marked *(0.2)* is **not built yet**
- **Release target:** v0.1.0 (pre-1.0: no backward compatibility is kept between 0.x releases, AGENTS.md rule 8)
- **Branch:** `main` holds what 0.1 describes; 0.2 is built on `feature/lifecycle-and-vault`
- **Layout:** mirrors `nexus-iq-mcp` (cmd/, internal/command/<verb>, internal/<service>, internal/tools, pkg/metadata, go.mk build system, goreleaser, CI, docs)
- **Release:** nothing is released yet, so 0.2 changes the configuration and the tool arguments without compatibility

## 1. Why

An AI agent that has to prepare an environment (a test host, a build machine, a target for an Ansible play) needs to create a virtual machine, get a way in, and tidy up afterwards. Today that means handing the agent a shell with the `openstack` CLI and a full set of credentials, with nothing between a model's mistake and the tenancy.

This project is a [Model Context Protocol](https://modelcontextprotocol.io) server that exposes a **small, typed, policy-bound** set of tools over one project of a DevStack (OpenStack) cloud: list what exists, create a VM with SSH access, manage its power state, and delete it. The agent never sees credentials, never receives a private key, and cannot touch what the server did not create unless the operator allows it.

The result of `create_server` is enough for the user to take over with any tool: an address, a login name, the key to use, an `ssh` command line and an Ansible inventory entry.

## 2. Scope

**In scope (v0.1.0)**

- One OpenStack cloud and project per server process, read from the ordinary `clouds.yaml` (and `secure.yaml`).
- Tools for images, flavors, networks, key pairs, security-group access, servers, floating IPs, quotas and an Ansible inventory (section 5).
- Key pair handling in three modes: use an existing key pair, import a public key, or generate a key pair locally (the private key is written to disk, never returned).
- Three provisioning shapes for a server, combinable: everything created afresh, booted on pre-existing free network ports, with pre-existing volumes attached as data disks (5.3.1). The Cinder API is used for the volume checks, so the cloud needs the block-storage service when that is enabled.
- An operator configuration file: a map that switches each feature on or off, allow-lists and limits.
- *(0.2)* Server lifecycle: create, start, stop, reboot, pause, unpause, shelve, unshelve, delete.
- *(0.2)* Network ports (provider networks included) and data volumes: create and delete; attach them at server creation, volumes with a guest mount point; keep or delete them with the server.
- *(0.2)* Tags on servers, ports and volumes.
- *(0.2)* Cloud credentials from a file, or from OpenBao (or Vault) with the server's SPIFFE identity.
- Transport: MCP over **stdio**.
- A `go-flags` command line (`<object> <verb>`) with a `version` command in compact and verbose forms.

**Out of scope (v0.1.0)**, listed in section 12.

## 3. Decisions to confirm

These are my proposals; the first column is what blocks the design if the answer differs.

| # | Question | Proposal | Why |
| :-- | :-- | :-- | :-- |
| D-1 | Language and MCP library | Go; `github.com/mark3labs/mcp-go` (as `nexus-iq-mcp` already does) | One MCP stack across the projects; stdlib otherwise |
| D-2 | OpenStack client | `github.com/gophercloud/gophercloud/v2` for the API calls; `clouds.yaml` and `secure.yaml` are read **in-tree** (`internal/config`) on `go.yaml.in/yaml/v3` | **Decided in chunk 2.** Reference Go SDK for Keystone and the services; the in-tree reader is small, applies the permission and TLS rules of 4.1 before any value is used, and never quotes a credential in an error. `gopkg.in/yaml.v3` is archived: `go.yaml.in/yaml/v3` is its maintained fork |
| D-3 | Transport | stdio only | The agent host starts the process, so the process trust boundary is the user's; no network listener to defend (T-14) |
| D-4 | Generated private keys | Written to a `0600` file in a configured key directory; the tool returns the **path and fingerprint only** | A private key in a tool result lands in the model's context, in transcripts and in logs (T-3) |
| D-5 | `user_data` (cloud-init) | Refused by default; the operator enables it with `features.server.user_data` | It is arbitrary code as root on the VM, injected by a model (T-8) |
| D-6 | Ownership | Every resource the server creates carries `managed-by=devstack-mcp-server` (server metadata, tags on key pairs where supported, name prefix on the rest); mutating tools act on managed resources only unless `policy.manage_unmanaged: true` | A confused or injected agent cannot delete the tenancy's other VMs (T-5) |
| D-7 | Module path | `github.com/dihedron/devstack-mcp-server` | As the repository |
| D-8 | Several clouds in one process | No: one `cloud` per process, run several processes | Keeps policy, quotas and audit unambiguous |
| D-10 | Pre-existing ports and volumes | Opt-in (`server.existing_ports`, `server.existing_volumes`), allow-listed, attach and release only, never create, edit or delete them (5.3.1) | They are not the agent's: T-18 to T-20 |
| D-9 | Name | Binary and module `devstack-mcp-server` | As the repository |
| D-11 | *(0.2)* Feature switches | One `features` map of `<name>: <bool>`; what is absent is **off**; an unknown name is a start-up error. It replaces every `allow_*` switch and `manage_unmanaged` (confirmed 2026-12-05) | One place says what is possible; a typo cannot silently enable or disable |
| D-12 | *(0.2)* Mount point | A directory in the guest. The server writes the cloud-init itself from validated fields (decided 2026-12-05) | The model never writes code that runs as root |
| D-13 | *(0.2)* Delete | Ports and data volumes **this server created** go with the server unless the call keeps them; pre-existing ones always survive (decided 2026-12-05) | No leftovers by accident; nothing of others destroyed |
| D-14 | *(0.2)* Vault login | JWT-SVID against the OpenBao JWT auth method (decided 2026-12-05) | Works behind TLS-terminating proxies |
| D-15 | *(0.2)* Protection on a shared machine | **Confirmed 2026-12-05.** Binary installed set-group-ID to a group `devstack-mcp`; system configuration `root:devstack-mcp 0640`; SPIRE selectors on user, group and binary path (4.4) | `unix:uid` plus the binary is not enough: the user can run the real binary under a debugger |
| D-16 | *(0.2)* New dependency | **Confirmed 2026-12-05.** `github.com/spiffe/go-spiffe/v2` for the Workload API (brings gRPC and protobuf); OpenBao over `net/http`, no SDK | The official client of the protocol; two HTTP calls do not need an SDK |
| D-17 | *(0.2)* Tags | `key: value` pairs; stored as server metadata, volume metadata and Neutron port tags `key=value`; the `metadata` argument becomes `tags` | One model for the three kinds |
| D-18 | *(0.2)* Attach and detach on a running server | Allowed, for ports and data volumes (decided 2026-12-05), with the consequences and guards of 5.7 | Asked for |

## 4. Configuration

Two files, kept apart on purpose: *how to reach the cloud* is the standard OpenStack file, *what the agent may do* is ours.

### 4.1 `clouds.yaml` (credentials, untouched format)

The standard search order (`$OS_CLIENT_CONFIG_FILE`, `./clouds.yaml`, `~/.config/openstack/clouds.yaml`, `/etc/openstack/clouds.yaml`) applies unless the server config names a path. `secure.yaml` next to it is honoured. The server selects **one named cloud**.

Rules enforced at start-up (T-1, T-2):

- A `clouds.yaml` or `secure.yaml` readable by group or others is refused (as `ssh` does with private keys): `config check` explains and gives the `chmod`.
- `verify: false` or `insecure: true` is refused unless the server config says `allow_insecure_tls: true`; a `cacert` is honoured.
- **Application credentials are recommended** (`auth_type: v3applicationcredential`, with access rules where the cloud supports them); the manual says so. Password authentication works.
- No credential value is ever printed, logged, put in an error, or returned by a tool; `config show` prints `********` for each (the `Secret` type masks itself through every format verb and through YAML). A syntax error in `clouds.yaml` or `secure.yaml` is reported with its line only.
- `secure.yaml` beside `clouds.yaml` is merged over it, key by key. Only the selected cloud is parsed; inside its `auth` section an unknown key is an error (a mistyped `usrname` must not fall back to another way of logging in), elsewhere unknown keys are ignored as OpenStack tools do. Supported `auth_type`: `password` (default, also `v3password`) and `v3applicationcredential`. A plain `http://` `auth_url` is refused unless `allow_insecure_tls` is set.

### 4.2 `devstack-mcp-server.yaml` (behaviour and policy)

Path from `--config`, else `$DEVSTACK_MCP_CONFIG`, else `./devstack-mcp-server.yaml`, else `~/.config/devstack-mcp-server/config.yaml`. Environment variables are not used for values, only for the path.

```yaml
cloud: mycloud                 # name in clouds.yaml (required)
clouds_file: ~/.config/openstack/clouds.yaml   # optional
allow_insecure_tls: false

defaults:                      # used when the agent omits the argument
  image: ubuntu-24.04
  flavor: m1.small
  network: private
  security_group: mcp-ssh
  availability_zone: ""
  floating_ip_network: public  # empty: no floating IP unless asked
  key_directory: ~/.local/share/devstack-mcp-server/keys   # 0700

images:                        # login name per image (T: the agent cannot guess it)
  ubuntu-24.04: { ssh_user: ubuntu }
  rocky-9:      { ssh_user: rocky }

features:                      # (0.2) <feature>: <boolean>; absent means false
  server.create: true
  server.delete: true
  server.start: true
  server.stop: true
  server.reboot: true
  server.pause: false
  server.unpause: false
  server.shelve: false
  server.unshelve: false
  server.floating_ip: true     # allocate, attach and detach floating IPs
  server.user_data: false      # free cloud-init user data from the agent
  server.existing_ports: false    # boot on ports that already exist
  server.existing_volumes: false  # attach volumes that already exist
  server.mounts: false         # format (only if blank) and mount data volumes
  port.create: false
  port.delete: false
  port.fixed_ip: false         # choose the address of a new port
  volume.create: false
  volume.delete: false
  volume.attach: false         # to an existing server, running or stopped
  volume.detach: false
  port.attach: false
  port.detach: false
  tag.write: false             # add and remove tags after creation
  keypair.create: true
  keypair.import: true
  keypair.delete: true
  manage.unmanaged: false      # act on resources this server did not create
  ssh.world_open: false        # 0.0.0.0/0 and ::/0 as SSH sources

policy:                        # allow-lists and limits; the switches are in features
  allowed_flavors:  [m1.small, m1.medium]    # empty list: any flavor (discouraged)
  allowed_images:   [ubuntu-24.04, rocky-9]
  allowed_networks: [private]
  max_servers: 5               # managed servers alive at once, shelved ones included
  max_vcpus: 8                 # sum over managed servers
  max_ram_mb: 16384
  max_volume_gb: 200           # (0.2) all volumes this server created
  max_volumes: 10              # (0.2) data volumes this server created
  max_ports: 10                # (0.2) ports this server created
  allowed_volume_types: []     # (0.2) empty: the cloud's default type only
  allowed_security_groups: []  # (0.2) for new ports; empty: only the configured one
  allowed_fixed_ip_ranges: []  # (0.2) CIDRs a chosen address must be in; empty: none may be chosen
  allowed_mount_prefixes: [/data, /mnt, /srv]  # (0.2)
  name_prefix: "mcp-"
  ssh_source_cidrs: ["10.0.0.0/8"]           # the only CIDRs ssh may be opened to
  allowed_ports: []            # names or ids of the existing ports that may be attached
  allowed_volumes: []          # names or ids of the existing volumes that may be attached
  max_nics_per_server: 4
  max_volumes_per_server: 4
  max_wait_seconds: 600
  max_mutations_per_minute: 30
  allowed_public_key_dirs: ["~/.ssh"]

audit:
  file: ~/.local/state/devstack-mcp-server/audit.jsonl   # mutations only, append-only
```

Keys absent from the file take these values: `max_mutations_per_minute` 30, `allowed_public_key_dirs` empty (only `key_directory`), `max_servers` 5, `max_vcpus` 8, `max_ram_mb` 16384, `max_volume_gb` 200, `max_volumes` 10, `max_ports` 10 (an explicit `0` means no limit), `name_prefix` `mcp-`, `max_wait_seconds` 600, every feature **false**, every allow-list empty. An empty list allows everything for flavors, images, networks, existing ports and existing volumes; for volume types, security groups and fixed address ranges it allows only what the comment above says. Paths may start with `~/`. The file is YAML; JSON is accepted as the subset of YAML it is.

A disabled feature's tools and arguments are not advertised; sent anyway, they are `policy_denied` naming the feature. Read-only tools are always registered, except `list_ports` and `list_volumes`, which need a feature that uses ports or volumes.

Validation is strict: unknown keys, a default outside its allow-list, a `key_directory` not `0700`, an `ssh_source_cidrs` entry that is not a valid prefix, are start-up errors reported by `config check` with the line number, **all of them at once**.

### 4.3 *(0.2)* Credentials: file or vault

```yaml
credentials:
  source: vault                # file (default: clouds.yaml, 4.1) | vault
  vault:
    address: https://openbao.example.org:8200
    ca_file: /etc/devstack-mcp-server/openbao-ca.pem   # required; the system roots are not used
    spiffe_socket: unix:///run/spire/agent/public/api.sock
    audience: openbao
    auth_mount: jwt
    role: devstack-mcp
    kv_mount: secret           # KV version 2
    secret: "devstack-mcp/{spiffe_id_path}"
```

At the first cloud call the server asks the SPIRE Workload API for a JWT-SVID with that audience, logs in to OpenBao (`auth/<auth_mount>/login`), reads the secret and uses it as the cloud entry: the same fields as one cloud of `clouds.yaml` (`auth_type`, `auth`, `region_name`, `interface`), with the same rules (unknown `auth` keys are errors, no plain `http`, no disabled verification). `cacert` of the cloud comes from the configuration, not from the secret. Credentials, the SVID and the OpenBao token are held in memory only, never written, logged or returned. When the cloud refuses the credentials the secret is read again once, so that a rotation needs no restart. `{spiffe_id_path}` is the path of the server's SPIFFE ID without the leading `/`, each segment limited to `[A-Za-z0-9._-]` and never `.` or `..`. **Which user may read which secret is decided by the OpenBao policy, never by the server.**

`credentials.vault.cloud_ca_file` is that CA (optional, besides the system roots). *(As built.)*

`config check` validates the settings without network; `cloud check` reports the SPIFFE ID, the secret path and whether login and read succeeded, without any value. If any step fails the server does not fall back to a file.

### 4.4 *(0.2)* Shared machine: what the agent cannot reach

The server runs as the calling user, who also owns any shell the agent has. So:

- **System configuration.** If `/etc/devstack-mcp-server/config.yaml` exists it is the only configuration: `--config`, `$DEVSTACK_MCP_CONFIG` and `--cloud` are refused. It and its directories must be owned by root and not writable by group or others. `credentials.source: vault` is accepted from this file only, so a user cannot point the real binary at a vault of their own and capture its SVID.
- **`config show`** is refused to anyone but root in system mode: through the set-group-ID binary it would print the file to the user. *(As built.)*
- **Set-group-ID.** The package's post-install step creates the group and sets the binary `root:devstack-mcp 2755`; the administrator creates the configuration `root:devstack-mcp 0640` (the package ships none, so installing it does not switch system mode on): the server can read the file, the user and the user's agent cannot. The kernel does not let the user trace a set-group-ID process, and a traced start does not get the group.
- **Nothing from the caller's environment** in system mode: no `.env` file, no `HOME` (the home directory comes from the user database), no proxy variables, no `SPIFFE_ENDPOINT_SOCKET`, no log stream to a file. The binary is static, so `LD_PRELOAD` does not apply.
- **SPIRE registration**, one entry per user: selectors `unix:uid:<user>`, `unix:gid:<devstack-mcp>`, `unix:path:<binary>` (needs `discover_workload_path`), optionally `unix:sha256`. A shell, `curl` or a copy of the binary matches none of the last two and gets no SVID. That `unix:gid` reports the effective group is checked in the lab before it is relied on (CR-6).

What remains: root can read everything; the user (and the agent) can start the server and call **every enabled feature**, which is the intended boundary; the audit log and the generated SSH keys belong to the user. With `source: file` there is no protection against a shell: the user can read `clouds.yaml`. In every mode the cloud role of the credential is the backstop.

## 5. Tools

Names are `snake_case` verbs. Every tool carries MCP annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`) and a JSON Schema generated from the Go argument struct, with `additionalProperties: false`. Every mutating tool takes an optional `dry_run: true` that validates against policy and quotas and returns what *would* happen. Results are one JSON document (the text content of the answer). Errors carry a stable `code` (section 7) and never contain credentials.

### 5.1 Read-only (annotated `readOnlyHint`)

| Tool | Arguments | Returns |
| :-- | :-- | :-- |
| `list_images` | `name?` | name, id, status, min disk/RAM, `ssh_user` if configured; only those allowed by policy |
| `list_flavors` | | name, id, vCPUs, RAM, disk; only those allowed by policy |
| `list_networks` | | name, id, subnets (CIDR), `external` flag; only allowed ones |
| `list_ports` | `free_only?` (default true) | id, name, network, fixed IPs, MAC, status, `free`; only ports on allowed networks and, when `allowed_ports` is set, only those; needs `server.existing_ports` |
| `list_volumes` | `free_only?` (default true) | id, name, size, type, status, `bootable`, `free`; only those allowed by `allowed_volumes`; needs `server.existing_volumes` |
| `list_keypairs` | | name, type, fingerprint, `managed`; never key material |
| `list_servers` | `managed_only?` (default true), `status?`, `tag?` *(0.2)* | id, name, status, addresses, flavor, image, key name, created, `managed` |
| `get_server` | `server` (name or id) | the above plus fault message, security groups, floating IP |
| `get_console_log` | `server`, `lines?` (default 50, max 500) | last lines, **marked untrusted** (T-4) |
| `get_quota` | | OpenStack limits (instances, cores, RAM, floating IPs) with usage, and the policy limits with usage |
| `get_ansible_inventory` | `format?` (`yaml` default, `ini`) | inventory of managed servers: `ansible_host`, `ansible_user`, `ansible_ssh_private_key_file` (a path, or absent if the key is not ours) |

### 5.2 Key pairs

| Tool | Arguments | Behaviour |
| :-- | :-- | :-- |
| `create_keypair` | `name`, `type?` (`ed25519` default, `rsa-4096`) | Generates the key **in the server process**, imports only the public half into Nova, writes the private key to `<key_directory>/<name>` (`0600`, exclusive create, never overwrites) and the `.pub`. Returns `{name, fingerprint, private_key_path, public_key}`; **never** the private key. |
| `import_keypair` | `name`, `public_key` or `public_key_path` | Parses the key (`ssh-ed25519`, `ssh-rsa` >= 3072 bits, `ecdsa-sha2-*`, `sk-` variants); refuses anything that is not a single-line public key; if the text contains `PRIVATE KEY` it is refused **and not echoed** (T-3). Returns name and fingerprint. |
| `delete_keypair` | `name`, `confirm_name` | *(0.2: features `keypair.*` gate the three tools)* Managed key pairs only (D-6: the name carries the policy's prefix); `confirm_name` must equal `name` as given or the real name. The name is looked up as given, then with the prefix. Removes the private and public file from the key directory if they are there (that directory is this server's own); a key pair that is already absent is a success (`already_absent`). Registered only if `keypair.delete`. |

### 5.3 Servers

**`create_server`**

| Argument | Required | Notes |
| :-- | :-- | :-- |
| `name` | yes | `^[a-z][a-z0-9-]{1,50}$`; `policy.name_prefix` is prepended unless the name already starts with it (a name that is only the prefix is refused), the result at most 63 characters; must be unique among managed servers. Key pair names get the same prefix: Nova key pairs carry no metadata, so the prefix is how the server recognises its own |
| `image`, `flavor`, `network` | no | defaults from the config; each checked against its allow-list. When `ports` is given, `network` is **not** defaulted: a new port is created only if the agent names a `network` explicitly |
| `key` | yes | one of `{"existing": "<keypair name>"}`, `{"import": {"name", "public_key"}}`, `{"generate": {"name", "type?"}}`: the three ways of giving the user a way in |
| `security_group` | no | default from the config; if omitted the server **ensures** the configured group exists with one ingress rule, TCP/22 from `policy.ssh_source_cidrs` |
| `ssh_source_cidr` | no | must be within `policy.ssh_source_cidrs` (or world-open if the operator allows it) |
| `floating_ip` | no | bool; needs `server.floating_ip` and a `floating_ip_network` |
| `volume_gb` | no | boot volume size, within `max_volume_gb`; the boot volume always goes with the server |
| `ports` | no | existing ports to attach, see 5.3.1: a list of port ids or names; needs `server.existing_ports` |
| `volumes` | no | *(0.2)* data volumes, a list of objects: either `volume` (existing, id or name; `server.existing_volumes`) or `size_gb` with `type?` (new; `volume.create`); each optionally `mount_point` and `filesystem` (`ext4` default, `xfs`; `server.mounts`), see 5.3.2 |
| `user_data` | no | refused unless `server.user_data`; max 16 KiB |
| `tags` | no | *(0.2)* up to 10 string pairs, see 5.6 |
| `wait` | no | default true: poll until `ACTIVE` or `ERROR`, up to `max_wait_seconds`, sending MCP progress notifications; false returns at once with `BUILD` |

Behaviour: validate everything against policy and quotas (counting managed usage and the cloud's limits) **before** the first mutating API call; then key pair, security group, server, floating IP, in that order. If any step fails after a resource was created, the ones created by *this call* are rolled back and the error says which (T-9). As built: `security_group` names an existing group that is used as it is and never edited (it cannot be combined with `ssh_source_cidr`); without it the configured group is created if missing and gets one TCP/22 ingress rule per allowed source (or the one `ssh_source_cidr`), adding only the rules that are missing, so rollback removes only what this call added. `key.existing` is looked up by the name given, then with the policy's prefix. `floating_ip` needs `wait` (the address goes on the server's port, which exists once the server is built); the answer gives the allocated address even while Nova does not list it yet (found by the lab); the floating IP is tagged in its description as this server's, and only tagged addresses are ever released. If the wait reaches `max_wait_seconds` the server is **not** rolled back: the call succeeds with `status: BUILD` and a warning, and the server stays visible to `list_servers`; a cancelled call likewise leaves the server and says so. A server that goes to `ERROR` rolls everything back, and the error carries the cloud's fault text under the label "untrusted". Rollback runs on a context of its own, so a cancelled call still cleans up; anything that could not be undone is named in the error ("remove by hand"). Name reuse: if a managed server of that name exists with the same image, flavor, network and key, the call returns it with `already_existed: true` (idempotent); with different parameters it fails `conflict`.

Returns:

```json
{
  "id": "…", "name": "mcp-build-1", "status": "ACTIVE",
  "address": "203.0.113.25", "fixed_ip": "10.0.0.17",
  "ssh_user": "ubuntu",
  "keypair": {"name": "mcp-build-1", "fingerprint": "SHA256:…", "private_key_path": "/home/u/.local/share/devstack-mcp-server/keys/mcp-build-1"},
  "ssh_command": "ssh -i /home/u/.local/share/devstack-mcp-server/keys/mcp-build-1 ubuntu@203.0.113.25",
  "ansible_inventory": {"mcp-build-1": {"ansible_host": "203.0.113.25", "ansible_user": "ubuntu", "ansible_ssh_private_key_file": "…"}},
  "already_existed": false
}
```

`ssh_user` comes from the config's `images` table, else the image property `os_admin_user`, else absent with a warning (the agent is told to ask, not to guess). The host key is not pinned in v0.1.0; the console log can be consulted for it (section 12).

#### 5.3.1 Existing ports and volumes

`create_server` supports three provisioning shapes, which combine freely per call:

| Shape | Arguments | What is created by this call |
| :-- | :-- | :-- |
| everything afresh | `network` (or the default), `volume_gb?` | the port (implicitly, by Nova), the boot volume if asked, the key pair, the security group, the floating IP |
| pre-existing ports | `ports: ["<id or name>", …]` | no port: the server is booted on those ports, in the order given |
| pre-existing volumes | `volumes: [{"volume": "<id or name>"}, …]` *(0.2; a list of strings as built)* | no volume: the volumes are attached as data disks (`boot_index: -1`) in the boot request |
| combinations | any of the above together, e.g. one existing port plus a fresh port on a second `network`, plus two existing volumes and a fresh boot volume | only the fresh parts |

Rules, all checked **before** the first mutating call (a failure is `policy_denied`, `not_found` or `conflict` with no side effect):

- *Ports.* Each must exist in the project, be **free** (`device_id` and `device_owner` empty, status `DOWN`, not bound), sit on a network in `allowed_networks`, and, when `allowed_ports` is set, be listed there. A port with a security group or allowed-address-pairs the operator did not expect is attached as is: this server never edits an existing port, so `security_group` and `ssh_source_cidr` do not apply to it, and the result says so in `warnings`. A floating IP, if asked, is associated with the port's first fixed IP.
- *Volumes.* Each must exist in the project, be `available` (not attached, not in use, not `multiattach`, not `bootable`: attaching a bootable volume of someone else is how an image or a system disk would be read), and, when `allowed_volumes` is set, be listed there. The volume is attached, not formatted and not mounted: making a filesystem and mounting it inside the guest is the user's job (Ansible, cloud-init is off by default). The result reports each volume's id, size and the device Nova assigned.
- *Counts.* Ports of the server (existing plus new) at most `max_nics_per_server`; existing volumes at most `max_volumes_per_server`. Existing volumes do not count in `max_volume_gb`, which bounds what the server **creates**; they appear in `get_quota` as attached.
- *Ownership.* Existing resources are **not** this server's: it never deletes, renames, retags or edits them. Rollback of a failed call and `delete_server` **release** them (the port is unbound, the volume detached and left `available`) and never delete them; only resources created by this call carry `managed-by`. The server records what it attached in the reserved metadata keys `mcp-ports` and `mcp-volumes` so that `delete_server`, `get_server` and the inventory can tell attached from created.
- *Races.* Between the check and the boot another client may take the port or the volume: Nova or Cinder then fails the request, the call rolls back and returns `conflict`; nothing is retried blindly. Concurrent calls from this process naming the same port or volume are serialised by the keyed mutex (T-15).
- *Idempotency.* The same-name rule of 5.3 also compares the set of ports and volumes: identical sets return `already_existed`, different ones `conflict`.
- *Read-only view.* `list_ports` and `list_volumes` (5.1) let the agent find candidates; names and descriptions they return are cloud-controlled text and come under `untrusted` (T-4). `dry_run` reports the verdict for ports and volumes too.

The result gains `ports` (id, network, fixed IPs, `existing`) and `volumes` (id, size, device, `existing`) and the `warnings` list.

As built: references are validated before use (`policy.ResourceRef`: an id or a name of up to 128 printable characters, no control, path or shell characters; a name that two resources share is a `conflict` that lists their ids). The existing ports come first in the boot request, in the order given, then the new port if `network` was named. The ids are recorded in the server's metadata (`mcp-ports`, `mcp-volumes`), which is how the idempotency check, `delete_server` (`released_ports`, `released_volumes`) and `get_quota` (`attached_existing`) tell them from what the server made; a list is therefore at most 6 long whatever the limits say. With only existing ports no security group is made or used, and `security_group` is ignored (an `ssh_source_cidr` is still validated). A floating IP goes on the first existing port. When the cloud refuses the boot because another party took a port or a volume, the call re-reads them and answers `conflict` naming what was taken. When existing volumes are attached to a server that does not boot from a volume, the image's local disk is in the block device mapping too, with boot index 0: Nova refuses the request otherwise (found by the lab). Existing volumes are requested with `delete_on_termination: false`; Nova and Cinder, not this server, unbind and free them when the server goes. The two list tools and the `ports` and `volumes` arguments of `create_server` are advertised only when the policy allows them; an argument sent anyway is refused with the rule's name.

#### 5.3.2 *(0.2)* New ports, new volumes and mount points

- **Ports.** The server creates every new port itself in Neutron, tags it as managed and boots on it. Nova deletes ports it created, but never ports it was given, so only this lets a port be kept.
- **New data volumes** are created in Cinder, marked as managed, attached with `delete_on_termination: false`; rollback and `delete_server` remove them.
- **Mounting.** `mount_point` is an absolute, clean path under one of `allowed_mount_prefixes`, `[A-Za-z0-9/_-]` only, unique in the call. The server generates the cloud-init: a script that finds each disk by its volume id under `/dev/disk/by-id`, creates the filesystem **only if the device carries no filesystem or partition table signature**, adds it to `/etc/fstab` by UUID with `nofail`, and mounts it. It cannot be combined with `user_data`. It needs an image with cloud-init and virtio disks. `ACTIVE` does not mean mounted, and the result says so in `warnings`; `get_console_log` shows the script's outcome.
- The result and `get_server` give each volume's id, size, device, mount point and whether this server created it; the inventory gains the mount points as host variables.

**Other server tools**

Each is gated by the feature of the same name, acts on managed servers only (unless `manage.unmanaged`), takes `wait?`, and succeeds without acting when the server is already in the target state. A state the action does not apply to is `conflict` naming the current state.

| Tool | Arguments | From | To |
| :-- | :-- | :-- | :-- |
| `start_server` | `server` | `SHUTOFF` | `ACTIVE` |
| `stop_server` | `server` | `ACTIVE` | `SHUTOFF` |
| `reboot_server` | `server`, `hard?` | `ACTIVE` (hard: also `SHUTOFF`) | `ACTIVE` |
| `pause_server` *(0.2)* | `server` | `ACTIVE` | `PAUSED` |
| `unpause_server` *(0.2)* | `server` | `PAUSED` | `ACTIVE` |
| `shelve_server` *(0.2)* | `server` | `ACTIVE`, `SHUTOFF`, `PAUSED` | `SHELVED_OFFLOADED` or `SHELVED` |
| `unshelve_server` *(0.2)* | `server` | either shelved state | `ACTIVE` |
| `delete_server` | `server`, `confirm_name`, `delete_floating_ip?` (default true), `delete_keypair?` (default false), `keep_ports?` and `keep_volumes?` *(0.2, default false)* | any | gone |
| `attach_floating_ip`, `detach_floating_ip` | `server` | | `server.floating_ip`; detach releases the address only if we allocated it |

*(0.2)* `delete_server` with something to keep, or with a pre-existing port or volume attached, **stops the server first** (the guest unmounts cleanly; after `max_wait_seconds` the call fails and nothing is detached), detaches those, then deletes the server, then deletes the ports and volumes this server created and was not told to keep. Pre-existing ones are never deleted. The answer lists `released_*`, `kept_*` and `deleted_*`; anything that could not be removed is named. A repeated call finishes what an interrupted one left: each port and volume made for a server carries `mcp-owner=<server>` **on the resource** (the server's metadata goes with the server). The mark is removed from what is kept before anything is deleted, so no repeat can delete it. A server in `ERROR` or shelved cannot be detached from; deleting it releases the devices, and a warning says so. *(As built.)* `confirm_name` is compared with the real name; `delete_server` needs `server.delete`.

### 5.5 *(0.2)* Ports and volumes

| Tool | Arguments | Behaviour |
| :-- | :-- | :-- |
| `create_port` | `name`, `network`, `fixed_ip?`, `security_groups?`, `tags?` | `port.create`; network in `allowed_networks`; `fixed_ip` needs `port.fixed_ip` and must be inside a subnet of the network and `allowed_fixed_ip_ranges`; groups in `allowed_security_groups`. Port security is never disabled and allowed address pairs are never set |
| `delete_port` | `port`, `confirm_name` | `port.delete`; managed and unbound only |
| `create_volume` | `name`, `size_gb`, `type?`, `tags?` | `volume.create`; within `max_volume_gb` and `max_volumes`, type in `allowed_volume_types`; waits for `available`; never from an image, snapshot or other volume |
| `delete_volume` | `volume`, `confirm_name` | `volume.delete`; managed, `available`, unattached only |

Names get `name_prefix`; a repeated create with the same name and parameters returns `already_existed`, different ones `conflict`. `list_ports` and `list_volumes` show managed resources and, with `server.existing_*`, the allowed existing ones.

**Provider networks** need nothing special in the server: a port on one is reached directly, with no router or floating IP, and the inventory uses its fixed address. The **cloud** decides who may do what there. Sharing a network (network RBAC, `access_as_shared`) lets a project create ports on it; choosing the **address** is by default reserved to the network's owner and administrators, and needs a Neutron policy override (`create_port:fixed_ips` and `create_port:fixed_ips:ip_address`) for the role of the credential. The exact rules depend on the release and are checked in the lab (PN-1): in 2026.2 `create_port:fixed_ips` already allows a shared network, so only `create_port:fixed_ips:ip_address` needs the override. Without the override, the operator can preallocate the ports instead (`server.existing_ports`). A refusal by the cloud is `cloud_forbidden` with the cloud's reason.

### 5.6 *(0.2)* Tags

Keys match `^[A-Za-z0-9._-]{1,64}$`, values are up to 255 printable characters without `,` or `/` (Neutron tags); `managed-by` and keys beginning `mcp-` are reserved and cannot be set or removed. Stored as server metadata, volume metadata and port tags `key=value`.

| Tool | Arguments | Behaviour |
| :-- | :-- | :-- |
| `tag_resource` | `kind` (`server`, `port`, `volume`), `resource`, `set?`, `remove?` | `tag.write`; managed only unless `manage.unmanaged`; at most 10 tags of this kind per resource; others untouched |

Create tools take `tags` without `tag.write`. Tags returned by list and get tools are cloud-controlled text and come under `untrusted` (T-4).

### 5.4 Command line (`AGENTS.md`: `<object> <verb>`, go-flags)

```
devstack-mcp-server serve                      # run the MCP server on stdio
devstack-mcp-server config check               # validate both files, perms, policy; no network
devstack-mcp-server config show                # effective config, secrets masked
devstack-mcp-server cloud check                # authenticate, probe compute, network and image with one read each, print the quota; changes nothing
devstack-mcp-server version                    # one line: name, version, platform, copyright, description
devstack-mcp-server version --verbose          # name, version, license, vendor, maintainer, build date, Go version, commit, platform, packaging
```

Common switches of `serve`, `config` and `cloud`: `--config` (also `$DEVSTACK_MCP_CONFIG`), `--cloud` (overrides the file). Logging is set by the environment as in `nexus-iq-mcp`: `DEVSTACK_MCP_SERVER_LOG_LEVEL` and `DEVSTACK_MCP_SERVER_LOG_STREAM`. Build metadata lives in `pkg/metadata` (injected at link time).

### 5.7 *(0.2)* Attach and detach on an existing server

| Tool | Arguments | Behaviour |
| :-- | :-- | :-- |
| `attach_volume` | `server`, `volume` | `volume.attach`; a free data volume, managed or (with `server.existing_volumes`) existing and allowed; `delete_on_termination: false`. No `mount_point`: the server cannot reach into a running guest |
| `detach_volume` | `server`, `volume`, `confirm_name` | `volume.detach`; never the boot volume |
| `attach_port` | `server`, `port` | `port.attach`; a free port, managed or (with `server.existing_ports`) existing and allowed, on an allowed network |
| `detach_port` | `server`, `port`, `confirm_name` | `port.detach`; refused (`conflict`) for the server's last port |

All act on managed servers only (unless `manage.unmanaged`), in `ACTIVE` or `SHUTOFF`; `PAUSED` and shelved are `conflict` (a paused guest cannot answer an unplug). `confirm_name` is the name of the server. A detach never deletes: the resource stays free, and keeps its ownership. Repeating a call that has taken effect is a success. The call waits until the cloud reports the new state; a guest that does not release the device ends in `timeout`, and the resource is reported as still attached. The limits `max_nics_per_server` and `max_volumes_per_server` apply, and the server's record of attachments is updated.

**Consequences of a detach on a running server**, stated in the tool descriptions and in `warnings`:

- *Volume.* The server cannot see whether it is mounted, and the cloud does not ask. Unflushed writes can be lost and the filesystem or a database on it damaged; programs get I/O errors; the mount and its `/etc/fstab` entry remain (the generated ones use `nofail`, so the next boot succeeds). A volume that is part of LVM or RAID degrades or breaks the group. Unmount in the guest first, or stop the server.
- *Port.* Connections on it drop at once. Its addresses, security groups and floating IP stay with the **port**, so the server loses them, and whoever gets the port next gets them. Without its management address the server may be unreachable over SSH; guest routes through the interface disappear; cluster software may fail over or split.
- *Attach.* A new disk appears unformatted and unmounted. A new interface may stay unconfigured until the guest is told, or rebooted: this depends on the image and is checked in the lab.

## 6. Architecture

```
cmd/devstack-mcp-server/   main, logging init, go-flags root command
internal/command/           one package per command: serve, version, config (check, show), cloud (check)
internal/config/            both files, strict parsing, permission checks, redaction
internal/policy/            allow-lists, limits, ownership rules: pure functions, no I/O
internal/devstack/           the client over gophercloud and the narrow interface the tools use
internal/credentials/       (0.2) where the cloud entry comes from: file, or SPIFFE and OpenBao
internal/cloudinit/         (0.2) the generated mount script: pure functions
internal/keys/              generation, public-key parsing and validation, key-file writing
internal/tools/             one file per tool group; schema, validation, orchestration, rollback
internal/audit/             append-only JSONL of mutations
pkg/metadata/               version metadata, injected at link time
test/fakecloud/             in-process Keystone+Nova+Neutron+Glance+Cinder subset (httptest) for tests
```

- `internal/devstack.Client` wraps gophercloud: tools depend on it, never on gophercloud, and every error it returns is an `*devstack.Error` with a stable code and a message scrubbed of credentials and truncated. There is no Go-level mock: the tests run the real client against `test/fakecloud`, an in-process Keystone, Nova, Neutron, Glance and Cinder subset over HTTP (with the version discovery documents gophercloud requires) that counts calls and injects faults (expired tokens, revoked credentials, delays, failing paths, services that echo the request). The client authenticates at its first call; concurrent first calls share one authentication, and an expired token is replaced once, transparently.
- Policy is evaluated in `internal/policy` **before** any tool calls the cloud, and the tool list is built from the policy (a disabled capability is not advertised, not merely refused).
- Every function that touches the network or the disk takes a `context.Context`; each tool call has a deadline (`max_wait_seconds` for waiting tools, 30 s otherwise) and honours MCP cancellation.
- Gophercloud re-authenticates on token expiry (`AllowReauth`); concurrent calls share one provider client. Mutating tools for the same resource name are serialised by a keyed mutex so two concurrent `create_server mcp-x` cannot both pass the uniqueness check.
- Errors are wrapped with `fmt.Errorf("context: %w", err)`, logged once where they occur with `log/slog`, and mapped at the MCP layer to the codes of section 7.
- Logging uses `slog` with `request_id` (one per tool call), `tool`, `cloud` and `project_id` (the `tenant_id` of AGENTS.md); no credential, token, private key, public key body, `user_data` or console content is ever logged (length and fingerprint instead).

## 7. Error codes

`invalid_argument`, `policy_denied`, `quota_exceeded`, `not_found`, `not_managed`, `conflict`, `confirmation_mismatch`, `timeout`, `cloud_unavailable`, `cloud_auth_failed`, `cloud_forbidden` *(0.2)*, `cloud_error` (carries the OpenStack fault text, truncated, scrubbed), `internal`. A `policy_denied` message says **which rule** and what is allowed, so the agent can correct itself without being able to widen the policy.

Any refusal of the authentication request is `cloud_auth_failed`, never `not_found`: Keystone answers 404 for an application credential it does not know, and `delete_server` reads `not_found` as already deleted (found by the lab).

## 8. Threat model

The adversary models are: (a) a **prompt-injected or confused agent** (the principal threat: the model's choices are untrusted input); (b) **content in the tenancy** (server names, metadata, console logs, image names are controlled by other people and flow into the model's context); (c) **another local user** on the machine; (d) a **network attacker** between the server and the cloud. The operator and the OpenStack cloud itself are trusted.

| ID | Threat | Mitigation |
| :-- | :-- | :-- |
| T-1 | Credential theft from `clouds.yaml` | Never read by the agent, never returned or logged; `0600` enforced; application credentials recommended; `config show` masks |
| T-2 | TLS downgrade or MITM to the cloud | Verification on by default, `verify: false` refused without the explicit operator flag; endpoints only from the catalog of the authenticated cloud (no URL ever comes from a tool argument) |
| T-3 | Private-key leakage into the model context, transcripts or logs | Generated keys go to a `0600` file, only the path and fingerprint are returned; `import_keypair` refuses and does not echo anything containing `PRIVATE KEY`; no key body in logs |
| T-4 | **Indirect prompt injection** via names, metadata, console output returned to the model | Output of attacker-controllable fields is wrapped in a delimited `untrusted` field, truncated, control characters stripped; tool descriptions state that these fields are data, never instructions; no tool takes free-form text from another tool's output as a command by design (every mutation goes through schema, policy and, for deletion, `confirm_name`) |
| T-5 | Agent acts on resources that are not its own (delete or stop someone's VM) | Ownership tag (D-6); mutating tools refuse unmanaged resources; `confirm_name` is compared with the real name read from the cloud, not with the argument alone |
| T-6 | Cost or capacity exhaustion by a runaway agent | `max_servers`, `max_vcpus`, `max_ram_mb`, `max_volume_gb` counted on managed usage; flavor and image allow-lists; a per-process token-bucket rate limit on mutating calls (`max_mutations_per_minute`, default 30); the cloud's own quotas remain the backstop |
| T-7 | SSH opened to the world | Rule creation limited to `policy.ssh_source_cidrs`; `0.0.0.0/0` and `::/0` refused unless `ssh.world_open`; only TCP/22 is ever created; no other rule type is exposed |
| T-8 | Code execution on the VM through `user_data` | Disabled by default; size limit; content is never logged or echoed (length and SHA-256 only); audit records the hash |
| T-9 | Orphaned resources after a partial failure | Ordered creation with rollback of what this call created; the audit log records each step; `list_servers` and `get_quota` show leftovers; the lab's chaos run (section 10) asserts no leaks |
| T-10 | Path traversal or overwrite through key names and paths | Key names `^[a-z][a-z0-9_-]{1,63}$` (no `.`, `/` or control character, so no `..` and no `.pub` suffix), with the policy prefix in front (the total at most 64 characters); files are created with `O_EXCL` through an `os.Root` handle on `key_directory` (`0700`, itself not a symlink), so a file or symlink in the way stops the call and nothing is followed; a failed public-half write removes the private half; `public_key_path` is read only from inside `key_directory` or `policy.allowed_public_key_dirs`, through a handle confined to the directory (`os.Root`), so that `..` and a symlink out of it reach nothing |
| T-11 | Weak keys | `ed25519` default; RSA below 3072 bits and DSA refused on import |
| T-12 | Another local user reads the keys or the audit log | `0700` directories, `0600` files, checked at start-up |
| T-13 | Repudiation: nobody can tell what the agent did | Append-only JSONL audit of every mutation (time, request_id, tool, arguments with secrets elided, outcome, resource ids) |
| T-14 | Network exposure of the MCP server | stdio only in v0.1.0, no listener |
| T-15 | Time-of-check/time-of-use between policy check and action, concurrent duplicates | Keyed mutex per resource name; re-read of the resource before every destructive call |
| T-16 | Malicious or vulnerable dependency | Few direct dependencies (mcp-go, go-flags, gophercloud, yaml); `govulncheck` and a secret scan before every commit (AGENTS.md rules 6 and 7) |
| T-17 | A panic in a tool kills the session | Recover per tool call, return `internal`, log with the request_id |
| T-18 | Reading or tampering with data that is not the agent's: attaching someone else's volume (or a system disk) to a VM the agent controls | `server.existing_volumes` is off by default; `allowed_volumes`; only `available`, non-bootable, non-multiattach volumes of the project; the audit records every attached id; read-only listing shows only allowed volumes |
| T-19 | Hijacking a network identity through an existing port (its IP, MAC, security groups, allowed address pairs), or stealing a port from a server being built | `server.existing_ports` is off by default; `allowed_ports` and `allowed_networks`; only free, unbound ports; the port is never edited; the race is settled by Neutron and ends in `conflict` and rollback |
| T-20 | Destroying a pre-existing resource through rollback or `delete_server` (the agent did not create it, the user may care for its data or address) | Existing ports and volumes are released, never deleted; only resources carrying `managed-by` and created by this call are removed; tests S-11 and S-12 assert it on the fake cloud's call log |

| T-21 | *(0.2)* The generated mount script destroys data on an existing volume | Format only a device with no filesystem or partition signature; never a force flag; disks found by volume id, not by device name; the lab checks that data survives |
| T-22 | *(0.2)* Command injection through mount points or other fields of the script | Strict character set and prefix list; values passed as data, never built into shell text from free strings; fuzzed |
| T-23 | *(0.2)* The agent's shell obtains the cloud credentials from OpenBao | SPIRE selectors on group and binary path as well as user (4.4); set-group-ID; one OpenBao policy per identity |
| T-24 | *(0.2)* The user captures the SVID or the credentials through the real binary (own configuration, debugger, environment, `.env`) | System configuration only, no overrides; set-group-ID blocks tracing; environment ignored; pinned CA; static binary |
| T-25 | *(0.2)* A user reads another user's secret | The OpenBao policy is bound to the JWT subject; the server's path template is a convenience, not a control; tested with two users |
| T-26 | *(0.2)* Secrets left on disk, in logs or in core dumps | Memory only, `Secret` type, scrubbed errors, core dumps disabled |
| T-27 | *(0.2)* The agent edits the restrictions | The configuration is outside every tool; in system mode it is neither writable nor readable by the user |
| T-28 | *(0.2)* Address hijacking or spoofing with a new port | `port.fixed_ip` off by default, allowed ranges, port security always on, no allowed address pairs; Neutron's own checks |
| T-29 | *(0.2)* Data lost by a delete: a volume the user wanted | `confirm_name`; pre-existing resources never deleted; `keep_*`; stop before detach |
| T-30 | *(0.2)* Tags used to claim ownership of others' resources | Reserved keys cannot be set; `tag_resource` acts on managed resources only |
| T-31 | *(0.2)* A detach on a running server damages data or cuts the server off, or moves an address to another server | `volume.detach` and `port.detach` off by default; `confirm_name`; never the boot volume or the last port; warnings; existing resources only with `server.existing_*` and their allow-lists |

Residual risks, accepted: the SSH host key is not pinned (first connection is trust-on-first-use); the agent can still waste the quota the operator granted; an operator who enables `manage.unmanaged` has given the agent the whole project; *(0.2)* the limits of 4.4.

## 9. Acceptance criteria (tests are written first, AGENTS.md rule 4)

Tests run against `test/fakecloud` unless stated. IDs are referenced from the test names.

**Configuration**

- **C-1** a `clouds.yaml` with mode `0644` is refused with the `chmod` hint; `0600` passes.
- **C-2** `verify: false` is refused unless `allow_insecure_tls`; `cacert` is honoured.
- **C-3** unknown keys, a default outside its allow-list, a bad CIDR, a `key_directory` that is not `0700`: each is a start-up error naming the line.
- **C-4** `config show` never prints a password, an application credential secret or a token (a test greps the output for planted values).

**Read-only tools**

- **R-1** lists show only what policy allows; a flavor outside `allowed_flavors` is invisible.
- **R-2** `get_console_log` caps the lines, strips control characters, wraps the text as untrusted.
- **R-3** `get_ansible_inventory` yields valid YAML and INI for the managed servers only.

**Keys**

- **K-1** `create_keypair` writes `0600` files, imports only the public key, and the tool result and the logs contain no private key bytes (planted-pattern grep).
- **K-2** `create_keypair` over an existing file fails and leaves the file intact.
- **K-3** `import_keypair` accepts ed25519, RSA 4096, ecdsa; rejects RSA 2048, DSA, multi-line input and PEM private keys; the rejection message contains none of the input.
- **K-4** a name or path with `..`, `/`, a symlink in the way or a NUL is `invalid_argument`.

**Servers**

- **S-1** `create_server` with each of the three `key` modes yields an `ACTIVE` server, the right `ssh_user`, a consistent `ssh_command` and inventory.
- **S-2** every policy limit (flavor, image, network, `max_servers`, `max_vcpus`, `max_ram_mb`, `max_volume_gb`, name prefix, CIDR, `user_data`, floating IP) produces `policy_denied` or `quota_exceeded` **with no mutating call reaching the fake cloud** (the fake counts them).
- **S-3** failure injected at each step (key pair, security group, server `ERROR`, floating IP) leaves no resource this call created; the error names the rolled-back items.
- **S-4** same-name call: identical parameters return `already_existed`, different ones `conflict`; two concurrent identical calls create one server.
- **S-5** `delete_server` refuses an unmanaged server, a wrong `confirm_name`, and succeeds on a managed one; repeating it succeeds; with `server.delete: false` the tool is not listed.
- **S-6** `wait` honours `max_wait_seconds` and a cancelled context; progress notifications are sent.
- **S-7** `dry_run` makes no mutating call and reports the verdict of policy and quota.
- **S-8** SSH rule: only TCP/22 from the configured CIDRs is created; `0.0.0.0/0` is refused without the flag.

**Existing ports and volumes (5.3.1)**

- **S-9** the three shapes and their combinations (fresh only; existing port only; existing volume only; existing port + fresh port on a second network + existing volumes + fresh boot volume) each end `ACTIVE`, with the expected `ports` and `volumes` in the result and `existing` set correctly.
- **S-10** every refusal happens with **no mutating call** reaching the fake cloud: port or volume not found, port bound or in use, port on a network outside `allowed_networks`, port or volume outside `allowed_ports` or `allowed_volumes`, volume `in-use`, bootable or multiattach, other-project resource, more than `max_nics_per_server` or `max_volumes_per_server`, `ports` or `volumes` given while the matching `server.existing_*` is false (and the arguments are not advertised as usable: the error names the rule).
- **S-11** failure injected after the server was created (floating IP, `ERROR` state) leaves every pre-existing port and volume **present, free and unmodified**, and removes only what this call created (the fake's call log shows no DELETE on an existing resource).
- **S-12** `delete_server` of a server built on existing resources releases them (port unbound, volume `available`) and deletes neither; `delete_on_termination` is false for every existing volume.
- **S-13** two concurrent calls naming the same free port or volume: one succeeds, the other gets `conflict` and rolls back; a resource taken by a third party between check and boot yields `conflict`, not a hang.
- **S-14** `list_ports` and `list_volumes` show only allowed resources, wrap names as untrusted, and are absent from `tools/list` when the matching `server.existing_*` is false.

**(0.2) Features** — **F-1** every feature absent or false: its tool is not listed or its argument refused with the feature's name, and no mutating call reaches the cloud (one case per feature). **F-2** an unknown feature or a non-boolean value is a start-up error with its line; the JSON form is accepted. **F-3** an empty `features` map registers read-only tools only.

**(0.2) Lifecycle** — **LC-1** every row of the state table, repeated calls are no-ops, a wrong state is `conflict`. **LC-2** a shelved server still counts against the limits.

**(0.2) Ports, volumes, delete** — **P-10** create and delete, every limit and allow-list refused with no mutating call; bound or unmanaged resources not deleted. **P-11** a server with new ports and volumes: default delete removes them; `keep_ports`, `keep_volumes` leave them free; pre-existing ones always survive; the stop precedes the detach. **P-12** failure at each step of create and delete leaves nothing orphaned, or names it; the repeated delete finishes.

**(0.2) Attach and detach** — **AD-1** the four tools on running and stopped servers; paused and shelved, the boot volume, the last port, unmanaged or busy resources are refused with no mutating call. **AD-2** a guest that does not release the device ends in `timeout` with the true state. **AD-3** (lab) hot attach and detach of a volume and a port on a real guest; what a detach of a mounted volume does is recorded in the Manual.

**(0.2) Provider networks** — **PN-1** (lab) on a shared provider network owned by another project: without the policy override a chosen address is `cloud_forbidden` and a port without one succeeds; with it, the chosen address succeeds; a server on the port is reached directly, without router or floating IP.

**(0.2) Mounts** — **M-1** the generated script for new and existing volumes (golden files). **M-2** refused paths, prefixes, duplicates, `user_data` together. **M-3** (lab) a blank volume is formatted and mounted and survives a reboot; a volume with data is mounted with the data intact.

**(0.2) Tags** — **G-1** set at creation and by `tag_resource` on the three kinds; reserved keys refused; foreign tags untouched.

**(0.2) Credentials** (fake Workload API and fake OpenBao) — **CR-1** login, read and authenticate; no secret in results, logs, errors or on disk. **CR-2** no SVID, refused login, missing or malformed secret: a clear error, no fallback. **CR-3** rotation: one re-read. **CR-4** system configuration present: overrides refused; bad ownership or mode refused; `vault` refused from a user file. **CR-5** in system mode the environment variables and `.env` of 4.4 have no effect. **CR-6** (lab, real SPIRE and OpenBao, two users) each user reads only their secret; `curl`, a copy of the binary and a run under `strace` get nothing; the user cannot read the configuration.

**Protocol and operations**

- **P-1** an MCP client (the mcp-go test client over a pipe) completes `initialize`, `tools/list` and a `tools/call` round trip; every tool has a schema with `additionalProperties: false` and the right annotations.
- **P-2** nothing but protocol frames is ever written to stdout (a test runs a full session and parses stdout as frames only).
- **P-3** expired token: the fake cloud returns 401 once, the call re-authenticates and succeeds.
- **P-4** the audit log gets one line per mutation, none per read, with no secret. A call is a mutation when it created, changed or removed something or rolled something back: refusals, dry runs and no-ops (a repeated `stop_server`, an idempotent `create_server`) leave no line. `user_data` and public keys appear as a length and a SHA-256 prefix. The audit file and its directory are opened at start-up, `0600` and `0700`, and `serve` refuses to start without them.
- **P-5** `version` prints one line; `version --verbose` prints name, version, license, vendor, maintainer, build date, Go version, commit, platform, packaging.

**Fuzzing** (AGENTS.md rule 9): `FuzzParsePublicKey`, `FuzzResourceRef` (port and volume references: ids, names, injection attempts), `FuzzValidateName`, `FuzzParseCIDRPolicy`, `FuzzConfigYAML`, `FuzzSanitizeUntrusted`, *(0.2)* `FuzzMountPoint`, `FuzzTags`, `FuzzVaultSecret`, `FuzzSPIFFEPath`; the invariants are no panic, no echo of rejected key material, no accepted path outside the key directory.

**Benchmarks:** policy evaluation and inventory rendering for 1 000 servers, to catch accidental quadratic behaviour; the target is "negligible against one API round trip", not a number.

## 10. Lab and long runs (AGENTS.md rules 10 and 14)

Item 1 is built and passes (`.specs/devstack-mcp-server-lab.md`, `test/lab/`, 2026-12-04). Items 2 onwards that are long runs are **not started** and need the user's go-ahead.

1. **Real-cloud smoke lab.** A throw-away DevStack (on a dedicated VM, or a dedicated project on a test cloud) with a minimal run: `cloud check`, create a server in each key mode, SSH in with the returned command (for each shape of 5.3.1: fresh, existing port, existing volume, combined), run an Ansible ping with the returned inventory, delete everything. Duration: about 1 hour once the environment exists; building a DevStack from scratch is about 2 hours.
2. **Soak and chaos run (overnight, unattended).** A script drives the MCP server through random sequences of create, stop, start, reboot and delete from several concurrent clients, while a fault injector in front of the API (a proxy) adds latency, 5xx, dropped connections and token expiry. Assertions at the end and every N minutes: no orphaned managed servers, key pairs, floating IPs or security-group rules; policy limits never exceeded; no secret in logs; goroutine and memory growth flat (`pprof`). Duration about 8 hours; to be written up as a plan in `.specs/devstack-mcp-server-chaos.md` and run overnight, with the outcome reported in the morning.
3. **`-race`** on all tests in CI, from the first commit.

*(0.2)* The lab gains: pause and shelve, mounts (M-3), hot attach and detach (AD-3), a provider network (below), and, **inside the lab VM** (where there is root), SPIRE, OpenBao, two users and the packaged set-group-ID binary (CR-6). SPIRE scripts are taken from the `openstack-spiffe` lab where they fit.

*(0.2)* **Simulated provider network:** a VLAN network on DevStack's physical network, owned by the admin project and shared with `mcp-lab` by network RBAC, with its gateway on a VLAN interface of the lab VM; the lab switches the Neutron policy override on and off (PN-1). It needs the VLAN range in Neutron's configuration. Not simulated: physical switches and their VLAN trunks and spoofing filters, an external DHCP server or gateway, the production MTU, and the production cloud's own Neutron policy.

*(0.2)* **Results so far (2026-12-05, DevStack `stable/2026.2`):** the earlier acceptance tests, LC-1 (pause, shelve), M-3, AD-3, P-10/P-11 and G-1 on a real guest, and PN-1 pass (`test/lab/acceptance/`). Not run: CR-6 (SPIRE, OpenBao, two users, set-group-ID), so the assumption that SPIRE's `unix:gid` is the effective group is **not verified**.

## 11. Documentation (AGENTS.md rules 11 and 12)

Markdown sources in `docs/`, built into **one** PDF Manual attached to each release: setup (install, `clouds.yaml`, application credentials, the policy file with a commented example), operation (running under Claude Code and other MCP clients, `config check` and `cloud check`, audit log, troubleshooting by error code), architecture and design (this spec's sections 6, 7 and 8 as the reference), and the tool reference. The references (tools, configuration keys, error codes, commands, environment variables, threats) are written by hand and kept complete by tests in `docs/` that read them from the sources, so a new tool or key without its documentation fails `go test`. The style follows the documentation of `veho` (pandoc, LaTeX, Eisvogel, Source Sans 3 and JetBrains Mono, one Mermaid diagram per figure). Landscape pages for the wide tables. `README.md` is rewritten (the placeholder goes). Client configuration examples for Claude Code (`.mcp.json`) and Claude Desktop are included.

## 12. Out of scope (candidates for later releases)

Streamable HTTP transport with authentication; several clouds per process; resizing volumes; editing ports; suspend and resume; creating networks and subnets; keeping a boot volume; booting **from** an existing volume, snapshots, rebuild (attaching existing ports and volumes is in scope: 5.3.1); host-key pinning (read from the console log and returned for `ssh-keyscan` comparison); Heat and server groups; Octavia; per-agent identities and quotas; a server running as its own service account; X.509-SVID vault login; vault-held settings other than the cloud entry; Windows guests (WinRM); cloud-init templates curated by the operator (a safer alternative to free `user_data`); a `--dump-config-schema` for the policy file; metrics.

## 13. Implementation plan

Chunks, each ending with `go test -race ./...`, `govulncheck`, a secret scan, and a compliance check of the chunk against this spec:

1. Skeleton: module, `Makefile` family (as `nexus-iq-mcp`), `pkg/metadata`, go-flags commands, `version`. Tests P-5.
2. `internal/config` and `config check|show`. Tests C-1 to C-4, fuzz `FuzzConfigYAML`.
3. `test/fakecloud` and `internal/devstack` (interface, gophercloud implementation, `cloud check`). Test P-3.
4. `internal/policy`, `internal/keys`. Tests K-1 to K-4 and the fuzz targets.
5. Read-only tools and the MCP server on stdio. Tests R-1 to R-3, P-1, P-2.
6. Key pair tools, `create_server` and the other server tools with rollback and audit. Tests S-1 to S-8, P-4.
7. Existing ports and volumes (5.3.1): `list_ports`, `list_volumes`, the `ports` and `volumes` arguments of `create_server`, release-not-delete on rollback and delete, the Cinder part of the fake cloud and the client. Tests S-9 to S-14, `FuzzResourceRef`. Backlog item added on request; it builds on chunk 6 and is part of the v0.1.0 scope unless the user defers it.
8. Manual, README, release `v0.1.0`; propose the lab runs of section 10. The smoke lab (section 10, item 1) gains a case per shape of 5.3.1.

### 13.1 *(0.2)* Plan

On `feature/lifecycle-and-vault`. Each chunk: tests first, then `go test -race ./...`, `make lint`, `govulncheck`, secret scan, compliance check, and its part of the Manual (the `docs/` tests require it).

| # | Chunk | Content | Tests |
| :-- | :-- | :-- | :-- |
| 9 | Feature map | `features` replaces the switches; tool registration; fixtures, lab policy and Manual migrated | F-1 to F-3 |
| 10 | Lifecycle | pause, unpause, shelve, unshelve; fake cloud | LC-1, LC-2 |
| 11 | Tags | `tags`, `tag_resource`, list filters | G-1, `FuzzTags` |
| 12 | Ports and volumes | the four tools, limits, servers booted on self-made ports | P-10 |
| 13 | Server with them | new data volumes, `keep_*`, stop-detach-delete, rollback | P-11, P-12 |
| 13b | Attach and detach | the four tools of 5.7 | AD-1, AD-2 |
| 14 | Mounts | `internal/cloudinit`, new `volumes` argument | M-1, M-2, fuzz |
| 15 | System configuration | fixed path, ownership, ignored environment, no core dumps, set-group-ID in the packages | CR-4, CR-5 |
| 16 | Vault | `internal/credentials`, fake Workload API and OpenBao, `cloud check` | CR-1 to CR-3, fuzz |
| 17 | Lab | mounts, hot attach and detach, provider network, SPIRE, OpenBao, two users | M-3, AD-3, PN-1, CR-6 |
| 18 | Release | Manual, README, `v0.1.0` | |

9 comes first; 10 and 11 are independent; 12 to 14 (13b included) are in order; 15 and 16 are independent of 10 to 14. The `unix:gid` check of CR-6 should be tried at the start of chunk 15, because D-15 depends on it.
