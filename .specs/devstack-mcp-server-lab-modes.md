# devstack-mcp-server: lab scenario, the four installation modes on a separate machine

- **Version:** 1.0 (2026-12-05), approved
- **Specs:** `devstack-mcp-server.md` (CR-6), `devstack-mcp-server-service.md` (SV-7), `devstack-mcp-server-lab.md`

## 1. Goal

On a machine that is not the DevStack host, install the server **from the `.deb` package** in each of its four modes, with a real SPIRE and a real OpenBao, check what each mode protects, and have an AI agent use the server in each.

## 2. The machine

A new libvirt VM `mcp-lab-client` (10.252.0.20, Ubuntu 24.04, 2 vCPUs, 4 GiB, 20 GiB), beside `mcp-lab-devstack`, which stays as it is and is the cloud. On the new VM:

- the package built by `make snapshot` (unsigned);
- SPIRE server and agent 1.15.5, one trust domain `lab`, join-token attestation, workload attestor `unix` with `discover_workload_path`;
- OpenBao 2.7.1 with TLS from a lab CA, KV version 2, and the JWT auth method validating with SPIRE's JWT bundle public keys;
- users `alice` and `bob`, neither with `sudo`.

SPIRE and OpenBao releases are checked against their published SHA-256 sums. Three application credentials of the lab project (alice, bob, service) make it visible which identity was used.

`test/lab/lab.sh modes up | test [1|2|3|4] | removal | rpm | down`.

## 3. Scenarios

Modes 2, 3 and 4 share the one system configuration, so each run reconfigures the machine, in the order 1 to 4.

| ID | Mode | Pass when |
| :-- | :-- | :-- |
| MD-0 | package | `apt install` of the `.deb` creates the groups, the user and the set-group-ID binary, and ships the units disabled; removing it leaves no running unit |
| MD-1 | 1: user's file | alice and bob each create and delete a VM with their own credential; neither reads the other's file |
| MD-2 | 2: set-group-ID, vault | CR-6: each user authenticates with their own secret only; `curl`, a copy of the binary and a run under `strace` or `gdb` get nothing; no user reads the configuration, the process memory or its environment; the SPIRE `unix:gid` selector is confirmed to be the effective group |
| MD-3 | 3: service, file | SV-6 |
| MD-4 | 4: service, vault | SV-7: only the service obtains the service secret; alice running the binary directly gets nothing; a changed secret is picked up without restart |
| MD-6 | 2 | each protection is shown on its own: with the group `devstack-mcp` given by root, so that the configuration is readable, SPIRE refuses a copy of the binary (`unix:path`), and refuses the binary itself without the effective group, as run plainly, under `strace` and under `gdb` (`unix:gid`); the same commands without the obstacle succeed |
| MD-7 | all | attaching with `strace` or `gdb` is refused with Yama's `ptrace_scope` set to 0, while a user can attach to a process of their own |
| MD-8 | `.rpm` | on AlmaLinux 10 with SELinux enforcing (a VM `mcp-lab-rpm`, 10.252.0.21): install, the service of mode 3 creates a VM, a reinstall keeps the socket, removal leaves none |
| MD-5 | each | the agent, given only the MCP server, creates a VM with an imported key, reports its state and deletes it |

A failure is reported with its evidence. A fix to the server is made only after agreement.

## 4. The agent

A fresh headless Claude (`claude -p`, no project or user settings, only the devstack MCP server) runs **on this host**. Its MCP command is `ssh alice@mcp-lab-client devstack-mcp-server serve` (modes 1 and 2) or `... connect` (modes 3 and 4). No Claude credential is copied into the VM. The transcripts are kept in the git-ignored `test/lab/.state`.

What a hostile agent with a shell **on the shared machine** could do is covered by the scripted attempts of MD-2 to MD-4, run as the users.

## 5. Threat model

| ID | Threat | Mitigation |
| :-- | :-- | :-- |
| MT-1 | Credentials or tokens committed or logged | generated at run time into `test/lab/.state` and the VM; never printed; secret scan before commit |
| MT-2 | Tampered SPIRE or OpenBao downloads | published SHA-256 sums |
| MT-3 | OpenBao or SPIRE reachable from outside | they listen on the VM's loopback or the NAT network only |
| MT-4 | The root token of OpenBao stays around | kept in the VM, root only; it dies with the VM |
| MT-5 | The agent acts beyond the scenario | only the MCP server as tool; the server's policy |

Accepted for the lab: join-token attestation, a single unsealed OpenBao node, SPIRE JWT keys copied by hand (no rotation).

## 6. Out of scope

SPIRE high availability, OIDC discovery, key rotation, an upgrade between two different versions.

## 7. Results (2026-12-05)

From a new VM, with the package of commit `6be449c`:

| ID | Result |
| :-- | :-- |
| MD-0 | install: pass. **Removal: fails**: `devstack-mcp.socket` keeps listening after `apt remove` |
| MD-1 to MD-4 | pass |
| MD-5 | pass in all four modes |

- CR-6: SPIRE's `unix:gid` selector matches the effective group of the set-group-ID binary.
- A copy of the binary, and a run under `strace`, are stopped by the file permissions of the system configuration, before SPIRE is asked. SPIRE's own refusal is shown with `spire-agent api fetch`, run by a user (used instead of `curl`, which cannot speak the Workload API). `gdb` was not tried.
- OpenBao refuses a `/` in a value put in a policy path (HTTP 400). The policy that works names one segment: `secret/data/devstack-mcp/user/{{identity.entity.metadata.user}}`, with one entity per identity.
- **Fixed afterwards (same day):** `packaging/preremove.sh` and `RemoveOnStop=yes`; from a new VM, a reinstall keeps the socket enabled and listening, and removal leaves neither. The `.rpm` was not tried. The manual now has the tried SPIRE and OpenBao set-up.
- Before that fix, the manual asked for "an OpenBao role" per identity, but the one system configuration holds one `role`: one role for all, and a templated policy, is what works. It also said that this set-up had never been tried.

### Later the same day, from new VMs

| ID | Result |
| :-- | :-- |
| MD-6 | pass: SPIRE itself refuses the copy (`unix:path`) and the binary without the effective group (`unix:gid`), also under `strace` and `gdb`; under `gdb` as plain user the configuration cannot be read |
| MD-7 | pass in modes 2 to 4, with `ptrace_scope=0` and the positive controls (before this, Yama alone could have explained the refused attach) |
| MD-8 | pass: AlmaLinux 10, SELinux enforcing, no denial naming the server |

These replace the limits noted above about `strace`, `gdb` and `.rpm`. The agent runs of MD-5 were not repeated: the server did not change.

Before release 0.1.0 (same day, with mcp-go 1.7.0): the acceptance suite, `lab.sh service`, MD-0 to MD-5, removal and MD-8 pass.
