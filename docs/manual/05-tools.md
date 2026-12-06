# Tool reference

Names are `snake_case` verbs. Every tool carries the MCP annotations `readOnlyHint`, `destructiveHint` and `idempotentHint`, and a JSON Schema with `additionalProperties: false`. A mutating tool takes an optional `dry_run`. Results are one JSON document; errors carry a stable code (see the error reference) and no credentials. Text that other people control (names, descriptions, console output, fault messages) is returned in a field labelled `untrusted`, stripped of control characters and truncated: it is data, never instructions.

::: landscape

## Read-only tools

| Tool | Arguments | Returns |
| :------------------- | :------------------------------- | :---------------------------------------------- |
| `list_images` | `name?` | name, id, status, minimum disk and RAM, `ssh_user` if configured; only the images the policy allows |
| `list_flavors` | | name, id, vCPUs, RAM, disk; only the allowed ones |
| `list_networks` | | name, id, subnets, `external`; only the allowed ones |
| `list_ports` | `free_only?` (default true) | id, network, fixed IPs, MAC, status, `free`, `managed`, `owner`, and untrusted name and tags; offered with any port feature or `server.existing_ports` |
| `list_volumes` | `free_only?` (default true) | id, size, type, status, `bootable`, `free`, `managed`, `owner`, and untrusted name and tags; offered with any volume feature or `server.existing_volumes` |
| `list_keypairs` | | name, type, fingerprint, `managed`; never key material |
| `list_servers` | `managed_only?` (default true), `status?`, `tag?` (`key` or `key=value`) | id, name, status, addresses, flavour, image, key, creation time, `managed`, `owner` |
| `get_server` | `server` (name or id) | the above plus fault message, security groups, floating IP and, for managed machines, `ports` and `volumes` with their mount points |
| `get_console_log` | `server`, `lines?` (default 50, at most 500) | the last lines, marked untrusted |
| `get_quota` | | the cloud's limits with usage, the policy limits with usage, `attached_existing` |
| `list_security_groups` | | the groups a server or port may have (those the server created, the SSH group, the allowed ones) with their ingress rules; offered with any security group feature, `server.create` or `port.create` |
| `get_ansible_inventory` | `format?` (`yaml` or `ini`) | the managed machines, with `ansible_host`, `mcp_fixed_ip`, `ansible_user`, the private key path when the key is the server's own, and `mcp_mounts` |

## Key pair tools

| Tool | Arguments | Behaviour |
| :------------------- | :------------------------------- | :---------------------------------------------- |
| `create_keypair` | `name`, `type?` (`ed25519`, `rsa-4096`) | generates the key in the server process, imports the public half into Nova, writes the private key `0600` with exclusive create and returns name, fingerprint, private key path and public key, never the private key |
| `import_keypair` | `name`, `public_key` or `public_key_path` | accepts a single-line public key (ed25519, RSA of at least 3072 bits, ECDSA, security-key variants); a text containing `PRIVATE KEY` is refused and not echoed |
| `delete_keypair` | `name`, `confirm_name` | managed key pairs only; removes the files of the key directory too; absent is success; registered only with its `delete` feature |

## Server tools

| Tool | Arguments | Notes |
| :------------------- | :------------------------------- | :---------------------------------------------- |
| `create_server` | see below | creates a machine with a way in |
| `start_server`, `stop_server` | `server`, `wait?` | idempotent, managed machines only |
| `reboot_server` | `server`, `hard?`, `wait?` | managed machines only |
| `pause_server`, `unpause_server` | `server`, `wait?` | `ACTIVE` to `PAUSED` and back |
| `shelve_server`, `unshelve_server` | `server`, `wait?` | to `SHELVED_OFFLOADED` or `SHELVED` and back to `ACTIVE`; a shelved machine still counts against the limits |
| `delete_server` | `server`, `confirm_name`, `delete_floating_ip?` (default true), `delete_keypair?`, `keep_ports?`, `keep_volumes?` (default false) | destructive, see Deleting a machine |
| `attach_floating_ip`, `detach_floating_ip` | `server` | need `server.floating_ip`; detach releases the address only if the server allocated it |

:::

## Port, volume and tag tools

::: landscape

| Tool | Arguments | Behaviour |
| :------------------- | :------------------------------- | :---------------------------------------------- |
| `create_port` | `name`, `network`, `fixed_ip?`, `security_groups?`, `tags?` | the network must be allowed; `fixed_ip` needs `port.fixed_ip`, a subnet of the network and `allowed_fixed_ip_ranges`; port security stays on |
| `delete_port` | `port`, `confirm_name` | managed, unbound ports only |
| `create_volume` | `name`, `size_gb`, `type?`, `tags?` | an empty volume within `max_volume_gb`, `max_volumes` and `allowed_volume_types`; waits for `available` |
| `delete_volume` | `volume`, `confirm_name` | managed, unattached volumes only; the data is lost |
| `tag_resource` | `kind` (`server`, `port`, `volume`), `resource`, `set?`, `remove?` | managed resources only; `managed-by` and keys beginning `mcp-` are reserved |
| `attach_volume` | `server`, `volume` | a free data volume, managed or existing and allowed; neither formatted nor mounted |
| `detach_volume` | `server`, `volume`, `confirm_name` | never the system disk; `confirm_name` is the machine's name |
| `attach_port` | `server`, `port` | a free port on an allowed network |
| `detach_port` | `server`, `port`, `confirm_name` | never the last port |

:::

Names get the policy's prefix, and a repeated create with the same name and parameters returns `already_existed`. The four attach and detach tools need the machine `ACTIVE` or `SHUTOFF`, succeed without acting when the state is already as asked, and wait until the cloud reports it; a guest that does not release a device ends in `timeout`, with the resource still attached. A detach never deletes: the resource stays, and it is no longer deleted with the machine.

**Detaching on a running machine has consequences.** For a *volume*, the cloud does not ask the guest: unflushed writes can be lost and a mounted filesystem or a database damaged, programs get I/O errors, the mount and its `/etc/fstab` entry remain, and LVM or RAID groups degrade or break. Unmount in the guest first, or stop the machine. For a *port*, connections drop at once; addresses, security groups and floating IP stay with the port, so the machine loses them and the next user of the port gets them; without its management address the machine may be unreachable. An attached disk is not mounted, and a new interface may stay unconfigured until the guest is told or rebooted.

Measured in the lab (Ubuntu 24.04, ext4): after `detach_volume` on a mounted volume the mount stayed listed while the device was gone, a write failed with `Input/output error` and the filesystem shut down and aborted its journal; after `attach_port` the new interface appeared and stayed `DOWN`, with no address.

On a **provider network** a port is reached directly, with no router or floating IP. The cloud decides who may choose an address there: by default only the network's owner and administrators, unless a Neutron policy override grants `create_port:fixed_ips` and `create_port:fixed_ips:ip_address` to the role of the credential (in the release of the lab, 2026.2, the first is already granted on a shared network, so overriding the second is enough). A refusal is `cloud_forbidden`.

## Security groups

::: landscape

| Tool | Arguments | Behaviour |
| :------------------------------- | :---------------------------- | :---------------------------------------------- |
| `create_security_group` | `name`, `rules?` | needs `security_group.create`; the group and all its rules, or nothing; the same name and rules answer `already_existed` |
| `add_security_group_rule` | `group`, `rule` | needs `security_group.rules`; applies at once to every server of the group |
| `remove_security_group_rule` | `group`, `rule_id` | needs `security_group.rules` |
| `delete_security_group` | `group`, `confirm_name` | needs `security_group.delete`; refused while a port uses the group or another group's rule names it |

:::

A rule is `{"port": "8080", "protocol": "tcp", "source_cidr": "10.0.0.0/8"}` or `{"port": "5432", "source_group": "mcp-web"}`: exactly one of `source_cidr` and `source_group`; `port` is a number or a range and is absent for `icmp`; `protocol` is `tcp` (default), `udp` or `icmp`. Only ingress rules are written; egress is left as the cloud sets it.

- The whole range must lie inside one entry of `allowed_ingress_ports`.
- `source_cidr` must lie inside `ingress_source_cidrs`; `0.0.0.0/0` and `::/0` also need `ingress.world_open`.
- A TCP range holding 22 opened to a CIDR is also held to `ssh_source_cidrs` and `ssh.world_open`.
- `source_group` is a group the server created, or the group itself. Such a rule admits the **fixed** addresses of that group's ports: machines must talk to each other over fixed addresses (`mcp_fixed_ip` in the inventory), not floating ones. It admits **IPv4** addresses only.
- Only groups the server created can be changed or deleted, `manage.unmanaged` or not. The SSH group cannot.
- Deleting a machine never deletes a group.

For an integration test of a web application and its database: create `web` with port 8080 from your network, create `db` with port 5432 from `source_group` `web`, then create each machine with its group in `security_groups`.

## create_server

::: landscape

| Argument | Required | Notes |
| :------------------ | :--------- | :------------------------------------------------- |
| `name` | yes | `^[a-z][a-z0-9-]{1,50}$`; the policy prefix is prepended unless present; at most 63 characters; unique among managed machines |
| `image`, `flavor`, `network` | no | defaults from the configuration, each checked against its allow-list; with `ports`, `network` is not defaulted |
| `key` | yes | one of `{"existing": name}`, `{"import": {"name", "public_key"}}`, `{"generate": {"name", "type?"}}` |
| `security_groups` | no | up to five groups for the new port, **besides** the SSH group it always gets: groups the server created or `allowed_security_groups`; not with existing `ports` only |
| `ssh_source_cidr` | no | must lie within `ssh_source_cidrs`, or be world-open if the operator allows it; narrows the SSH rule |
| `floating_ip` | no | needs `server.floating_ip`, a floating network and `wait` |
| `volume_gb` | no | boot volume size, within `max_volume_gb` |
| `ports` | no | existing ports to attach, by id or name; needs `server.existing_ports` |
| `volumes` | no | data disks in order, each `{"volume": id or name}` (existing) or `{"size_gb", "type?"}` (new), optionally with `mount_point` and `filesystem` (`ext4`, `xfs`) |
| `user_data` | no | refused unless `server.user_data`; at most 16 KiB |
| `tags` | no | up to ten string pairs; `managed-by` and keys beginning `mcp-` are reserved |
| `wait` | no | default true: poll until `ACTIVE` or `ERROR`, for at most `max_wait_seconds`, with progress notifications |

:::

The result holds the identifier, name and status, the address and fixed IP, `ssh_user`, the key pair (name, fingerprint and private key path), a ready `ssh_command`, an `ansible_inventory` entry, `ports` and `volumes` with `existing` and `created_for_server` flags and mount points, `warnings` and `already_existed`. `ssh_user` comes from the `images` table, else from the image property `os_admin_user`, else it is absent with a warning: the agent is told to ask, not to guess.

## Ports, volumes and mount points

The server creates the machine's new port and new volumes itself (`<machine>-nic0`, `<machine>-vol0`, …) and marks them with `mcp-owner=<machine>`: they go with the machine unless the delete keeps them.

An existing **port** must be in the project, free (no device, not bound), on an allowed network and, when `allowed_ports` is set, listed there. It is attached as it is: the server never edits it, so `security_groups` and `ssh_source_cidr` do not apply and the result says so. A floating IP goes on its first fixed IP. An existing **volume** must be `available`, not multiattach and not bootable, and listed in `allowed_volumes` when that is set. Ports of one machine are bounded by `max_nics_per_server`, data volumes by `max_volumes_per_server`, and both by six.

A **mount point** needs `server.mounts`, a directory under `allowed_mount_prefixes`, and cannot be combined with `user_data`: the server writes the cloud-init data itself. At first boot the guest finds each disk by its volume id, makes a filesystem **only on a device that carries no signature at all**, adds it to `/etc/fstab` by UUID with `nofail` and mounts it. The image needs cloud-init and virtio disks. `ACTIVE` does not mean mounted: `get_console_log` shows lines beginning `mcp-mount:`.

Every refusal happens before the first change. If the cloud refuses the boot because another party took a port or volume, the call re-reads them and answers `conflict`, naming what was taken.

## Deleting a machine

What was there before the machine is released and never deleted. What was made for it is deleted, unless `keep_ports` or `keep_volumes` is set. When something is to be kept or released, the machine is first **stopped** (a paused one is unpaused), so that the guest unmounts cleanly, and the resources are detached; if it does not stop within `max_wait_seconds` the call fails and nothing is detached or deleted. A machine in `ERROR` or shelved cannot be detached from: deleting it releases them. The answer lists `released_ports`, `released_volumes`, `kept_ports`, `kept_volumes`, `deleted_ports`, `deleted_volumes` and, if something could not be removed, `not_removed`: calling `delete_server` again with the same name finishes. A machine that is already gone, with nothing left over, is success.
