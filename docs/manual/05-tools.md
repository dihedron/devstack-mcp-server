# Tool reference

Names are `snake_case` verbs. Every tool carries the MCP annotations `readOnlyHint`, `destructiveHint` and `idempotentHint`, and a JSON Schema with `additionalProperties: false`. A mutating tool takes an optional `dry_run`. Results are one JSON document; errors carry a stable code (see the error reference) and no credentials. Text that other people control (names, descriptions, console output, fault messages) is returned in a field labelled `untrusted`, stripped of control characters and truncated: it is data, never instructions.

::: landscape

## Read-only tools

| Tool | Arguments | Returns |
| :------------------- | :------------------------------- | :---------------------------------------------- |
| `list_images` | `name?` | name, id, status, minimum disk and RAM, `ssh_user` if configured; only the images the policy allows |
| `list_flavors` | | name, id, vCPUs, RAM, disk; only the allowed ones |
| `list_networks` | | name, id, subnets, `external`; only the allowed ones |
| `list_ports` | `free_only?` (default true) | id, name, network, fixed IPs, MAC, status, `free`; needs `allow_existing_ports` |
| `list_volumes` | `free_only?` (default true) | id, name, size, type, status, `bootable`, `free`; needs `allow_existing_volumes` |
| `list_keypairs` | | name, type, fingerprint, `managed`; never key material |
| `list_servers` | `managed_only?` (default true), `status?` | id, name, status, addresses, flavour, image, key, creation time, `managed` |
| `get_server` | `server` (name or id) | the above plus fault message, security groups and floating IP |
| `get_console_log` | `server`, `lines?` (default 50, at most 500) | the last lines, marked untrusted |
| `get_quota` | | the cloud's limits with usage, the policy limits with usage, `attached_existing` |
| `get_ansible_inventory` | `format?` (`yaml` or `ini`) | the managed machines, with `ansible_host`, `ansible_user` and the private key path when the key is the server's own |

## Key pair tools

| Tool | Arguments | Behaviour |
| :------------------- | :------------------------------- | :---------------------------------------------- |
| `create_keypair` | `name`, `type?` (`ed25519`, `rsa-4096`) | generates the key in the server process, imports the public half into Nova, writes the private key `0600` with exclusive create and returns name, fingerprint, private key path and public key, never the private key |
| `import_keypair` | `name`, `public_key` or `public_key_path` | accepts a single-line public key (ed25519, RSA of at least 3072 bits, ECDSA, security-key variants); a text containing `PRIVATE KEY` is refused and not echoed |
| `delete_keypair` | `name`, `confirm_name` | managed key pairs only; removes the files of the key directory too; absent is success; registered only if `allow_delete` |

## Server tools

| Tool | Arguments | Notes |
| :------------------- | :------------------------------- | :---------------------------------------------- |
| `create_server` | see below | creates a machine with a way in |
| `start_server`, `stop_server` | `server`, `wait?` | idempotent, managed machines only |
| `reboot_server` | `server`, `hard?`, `wait?` | managed machines only |
| `delete_server` | `server`, `confirm_name`, `delete_floating_ip?` (default true), `delete_keypair?` (default false) | destructive; `confirm_name` must equal the real name; absent is success; releases existing ports and volumes; registered only if `allow_delete` |
| `attach_floating_ip`, `detach_floating_ip` | `server` | need `allow_floating_ips`; detach releases the address only if the server allocated it |

:::

## create_server

::: landscape

| Argument | Required | Notes |
| :------------------ | :--------- | :------------------------------------------------- |
| `name` | yes | `^[a-z][a-z0-9-]{1,50}$`; the policy prefix is prepended unless present; at most 63 characters; unique among managed machines |
| `image`, `flavor`, `network` | no | defaults from the configuration, each checked against its allow-list; with `ports`, `network` is not defaulted |
| `key` | yes | one of `{"existing": name}`, `{"import": {"name", "public_key"}}`, `{"generate": {"name", "type?"}}` |
| `security_group` | no | an existing group, used as it is and never edited; cannot be combined with `ssh_source_cidr`; without it the configured group is ensured with TCP/22 from the allowed sources |
| `ssh_source_cidr` | no | must lie within `ssh_source_cidrs`, or be world-open if the operator allows it |
| `floating_ip` | no | needs `allow_floating_ips`, a floating network and `wait` |
| `volume_gb` | no | boot volume size, within `max_volume_gb` |
| `ports` | no | existing ports to attach, by id or name; needs `allow_existing_ports` |
| `volumes` | no | existing volumes to attach as data disks, by id or name; needs `allow_existing_volumes` |
| `user_data` | no | refused unless `allow_user_data`; at most 16 KiB |
| `metadata` | no | up to ten string pairs; `managed-by` and keys beginning `mcp-` are reserved |
| `wait` | no | default true: poll until `ACTIVE` or `ERROR`, for at most `max_wait_seconds`, with progress notifications |

:::

The result holds the identifier, name and status, the address and fixed IP, `ssh_user`, the key pair (name, fingerprint and private key path), a ready `ssh_command`, an `ansible_inventory` entry, `ports` and `volumes` with `existing` flags, `warnings` and `already_existed`. `ssh_user` comes from the `images` table, else from the image property `os_admin_user`, else it is absent with a warning: the agent is told to ask, not to guess.

## Existing ports and volumes

An existing **port** must be in the project, free (no device, not bound), on an allowed network and, when `allowed_ports` is set, listed there. It is attached as it is: the server never edits it, so `security_group` and `ssh_source_cidr` do not apply and the result says so. A floating IP goes on its first fixed IP. An existing **volume** must be `available`, not multiattach and not bootable, and listed in `allowed_volumes` when that is set; it is attached, not formatted or mounted, and requested with `delete_on_termination: false`. Ports of one server are bounded by `max_nics_per_server`, existing volumes by `max_volumes_per_server`, and both by six.

Every refusal happens before the first change. If the cloud refuses the boot because another party took a port or volume, the call re-reads them and answers `conflict`, naming what was taken. Rollback and `delete_server` release these resources and never delete them.
