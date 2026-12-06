# devstack-mcp-server: running as a local service

- **Version:** 1.0 (2026-12-05), approved.
- **Changes:** decision D-3 of `devstack-mcp-server.md`: MCP stays in its stdio framing, but can also be carried by a local Unix socket. There is still no network listener.

## 1. Scope

Decided with the owner:

- callers are users of **the same machine**, normally one per machine;
- they form **one team** and share the resources;
- a machine has **one cloud project**;
- the separate service user exists **only in this mode**; modes 1 and 2 stay as they are.

| # | Process runs as | Cloud credentials | State |
| :-- | :-- | :-- | :-- |
| 1 | the calling user | the user's `clouds.yaml` | built |
| 2 | the calling user, set-group-ID | OpenBao, SPIFFE ID of user and binary | built, not tried with a real SPIRE (CR-6) |
| 3 | service user `devstack-mcp` under systemd | a file given to the unit by systemd | this spec |
| 4 | service user `devstack-mcp` under systemd | OpenBao, SPIFFE ID of the service | this spec |

Out of scope: callers on other machines (HTTP, OAuth, mutual TLS), several projects, roles, ownership or limits per caller.

## 2. Design

### 2.1 One process per connection

mcp-go v1.5.0 keeps a single global stdio session, so one process cannot serve several connections through it. systemd therefore starts one process per connection:

- `devstack-mcp.socket`: `ListenStream=/run/devstack-mcp-server/mcp.sock`, `Accept=yes`, `SocketUser=root`, `SocketGroup=devstack-mcp-users`, `SocketMode=0660`, `MaxConnections=8`;
- `devstack-mcp@.service`: `ExecStart=/usr/bin/devstack-mcp-server serve --service`, `User=devstack-mcp`, `Group=devstack-mcp`, `StandardInput=socket`, `StandardOutput=socket`, `StandardError=journal`.

The server code that speaks MCP does not change. Nothing runs when nobody is connected, and one caller's crash does not affect another.

### 2.2 Client

New command `devstack-mcp-server connect [--socket <path>]`: copies stdin to the socket and the socket to stdout. The MCP client configuration is `command: devstack-mcp-server`, `args: [connect]`.

### 2.3 Service mode

`serve --service`:

- requires the system configuration (`/etc/devstack-mcp-server/config.yaml`), with all its existing rules;
- requires standard input to be a Unix socket, and reads the caller's uid from it (`SO_PEERCRED`); every audit line records it as `caller_uid`;
- refuses `key.generate` and `create_keypair`: the private key would belong to the service and the caller could not read it. Callers use `existing` or `import`. This holds whatever the `features` map says;
- refuses `public_key_path`: it would read the service's files. `public_key` text only.

The inventory and `ssh_command` name a private key file only for keys this server generated, so none appears.

### 2.4 Credentials

- **Mode 3:** `LoadCredential=clouds.yaml:/etc/devstack-mcp-server/clouds.yaml` (source file root, `0600`), in a drop-in the operator adds: in the shipped unit it would make mode 4 fail. The configuration says `clouds_file: $CREDENTIALS_DIRECTORY/clouds.yaml`. That variable survives the environment clean-up only with `--service`, and only if it is a directory under `/run/credentials/`, which a user cannot create. systemd 255 creates the file `0440 root:root` and grants access through an ACL (tried in the lab), so under `/run/credentials/` group read is accepted; elsewhere the check is unchanged.
- **Mode 4:** `credentials.source: vault`, existing code. The SPIRE entry selects `unix:uid` of `devstack-mcp` and `unix:path` of the binary. Users running the binary themselves do not match it.

### 2.5 Unit hardening

`NoNewPrivileges=yes` (so the set-group-ID bit of mode 2 has no effect), `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `LimitCORE=0`, `CapabilityBoundingSet=`, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`, `StateDirectory=devstack-mcp-server` for the audit file and the (unused) key directory.

### 2.6 Packaging

The package creates the user `devstack-mcp` and the group `devstack-mcp-users` and ships both units **disabled**. The operator writes the configuration, adds the allowed users to `devstack-mcp-users` and enables the socket. Members of that group may call the server; they are not members of `devstack-mcp`.

A machine has one system configuration, so it runs mode 2 or modes 3/4, not both.

## 3. Threat model

Assets: the project's credential, and what it can do. Trust boundary: the socket. The caller (a user, and any agent or process of that user) is untrusted beyond the policy.

| ID | Threat | Mitigation |
| :-- | :-- | :-- |
| S-1 | A user outside the team calls the server | socket group and mode; no network listener |
| S-2 | A caller reads the credential | separate uid; systemd credential directory or in-memory only; no core dumps, not traceable |
| S-3 | A caller obtains the identity of the service from SPIRE | the entry selects the service uid and binary |
| S-4 | A caller changes the server's behaviour through arguments or environment | the unit fixes the command line and environment; the client sends only MCP messages |
| S-5 | A caller makes the server read its files | `public_key_path` refused |
| S-6 | Private keys of the team pile up in the service | `generate` refused |
| S-7 | Who did what is unknown, since the cloud sees one identity | `caller_uid` in every audit line |
| S-8 | Connections exhaust the machine | `MaxConnections` |
| S-9 | A caller evades the rate limit by reconnecting: the limit is per process | accepted: modes 1 and 2 have the same limit; quotas and policy limits are counted on the cloud and still hold |
| S-10 | The service is compromised, exposing the project | hardening of 2.5; a credential limited to the project; the policy of the server does **not** protect here |
| S-11 | A team member acts on another's resources | accepted: one team; since 0.3.0 not by default: `policy.ownership: user` keeps each user to their own resources (`devstack-mcp-server-owner.md`), and a team that shares sets `shared` |

## 4. Acceptance

| ID | Pass when |
| :-- | :-- |
| SV-1 | `connect` through a socket lists the tools and calls one; two callers at once both work |
| SV-2 | `serve --service` fails without the system configuration, or if standard input is not a Unix socket |
| SV-3 | in service mode `key.generate`, `create_keypair` and `public_key_path` are refused even with the features on |
| SV-4 | each audit line carries the uid of the caller |
| SV-5 | `CREDENTIALS_DIRECTORY` is ignored without `--service` and refused outside `/run/credentials/` |
| SV-6 | lab, mode 3: a user in `devstack-mcp-users` creates a VM; a user outside it cannot connect; neither can read the credential, the process memory or its environment |
| SV-7 | lab, mode 4: the same with SPIRE and OpenBao; the user running the binary directly gets no secret (together with CR-6) |

## 5. Plan

Tests first in each step.

1. `serve --service`, its refusals and `caller_uid` (SV-2, SV-3, SV-4).
2. `connect` (SV-1), tested over a socket pair without systemd.
3. Mode 3: `$CREDENTIALS_DIRECTORY` (SV-5).
4. Units, package user and group; manual and README.
5. Lab: mode 3 (SV-6).
6. Lab: mode 4 with SPIRE and OpenBao (SV-7), in the same run as CR-6.

## 6. Results (2026-12-05)

- SV-1 to SV-5: unit tests pass.
- `test/lab/lab.sh service` (mode 3, DevStack VM, systemd 255) passes SV-1, SV-3, SV-4 and SV-6. It installs the binary, the units and `postinstall.sh` by hand: the `.deb` and `.rpm` themselves have not been installed.
- SV-7 (mode 4) has not been run.
