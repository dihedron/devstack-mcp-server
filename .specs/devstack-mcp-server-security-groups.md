# devstack-mcp-server: security groups, so that an agent can plan an integration test

- **Version:** 1.0 (2026-12-06), approved; results in section 8
- **Release:** 0.2.0
- **Changes:** sections 4.2, 5.3 and 5.5 of `devstack-mcp-server.md`

## 1. Goal

An agent creates several VMs, installs software on them over SSH (for example with Ansible), opens the ports the test needs (for example 8080) to the networks the operator allows, and lets the VMs reach each other (the web VM reaches PostgreSQL on 5432), without any step by the operator beyond the policy file.

In 0.1.0 it cannot: the only rule the server writes is TCP/22. In addition, `create_server` accepts **any** existing security group of the project in `security_group`, while `create_port` is limited to `allowed_security_groups`. This spec closes that.

## 2. Configuration

Everything is off or empty by default.

```yaml
features:
  security_group.create: false
  security_group.delete: false
  security_group.rules: false      # add and remove rules after creation
  ingress.world_open: false        # 0.0.0.0/0 and ::/0 as sources of ports other than SSH

policy:
  allowed_ingress_ports: []        # "8080", "8000-8999", "udp/53", "icmp"; empty: no rule can be written
  ingress_source_cidrs: []         # CIDRs a rule may be opened to; empty: only other groups of this server
  max_security_groups: 10          # groups this server created (0: no limit)
  max_rules_per_group: 20          # ingress rules of one of them (0: no limit)
  allowed_security_groups: []      # existing groups, now for create_server too
```

A port entry without a protocol means TCP. Unlike other lists, an empty `allowed_ingress_ports` allows nothing. `config check` reports bad entries with their line.

## 3. Tools

| Tool | Arguments | Needs |
| :-- | :-- | :-- |
| `list_security_groups` | | read-only; registered with any `security_group` feature, `server.create` or `port.create` |
| `create_security_group` | `name`, `rules?` | `security_group.create` |
| `add_security_group_rule` | `group`, `rule` | `security_group.rules` |
| `remove_security_group_rule` | `group`, `rule_id` | `security_group.rules` |
| `delete_security_group` | `group`, `confirm_name` | `security_group.delete` |

A **rule** is `{"port": "8080", "protocol": "tcp", "source_cidr": "10.0.0.0/8"}` or `{"port": "5432", "source_group": "mcp-web"}`: exactly one of `source_cidr` and `source_group`; `port` is a number or a range, absent for `icmp`; `protocol` is `tcp` (default), `udp` or `icmp`. Ingress only: egress rules are never touched.

- A rule is accepted only if its whole port range lies inside **one** entry of `allowed_ingress_ports` for that protocol.
- `source_cidr` must lie inside `ingress_source_cidrs`. A prefix of length 0 also needs `ingress.world_open`.
- A TCP range that holds 22 is **also** held to `ssh_source_cidrs` and `ssh.world_open`: these tools cannot widen SSH.
- `source_group` is a group this server created, or the group itself.
- **Managed** groups carry the server's ownership tag and `name_prefix`. Only they can be edited or deleted. `manage.unmanaged` does not apply to security groups.
- The configured SSH group (`defaults.security_group`) cannot be edited or deleted by these tools.
- `create_security_group` writes the group and all its rules, or nothing (rollback). The same name with the same rules answers `already_existed`; with others, `conflict`.
- `delete_security_group` fails with `conflict`, naming the users, while a port uses the group or another group's rule names it. Deleting a server never deletes groups.
- `list_security_groups` returns managed, allowed and configured groups with their ingress rules. Text others control is under `untrusted`.
- All mutating tools take `dry_run`, count against the rate limit and are audited.

### 3.1 `create_server` and `create_port`

- `create_server`: `security_group` (a string) is **replaced** by `security_groups` (a list, at most 5).
- The new port always gets the configured SSH group, ensured as today, **plus** the listed groups. `ssh_source_cidr` can be combined with the list.
- `create_port`: without `security_groups` it behaves as today; with them it gets exactly those.
- Both accept only: managed groups, `allowed_security_groups`, and the configured group.
- With only existing `ports` and no new port, `security_groups` is `invalid_argument` (0.1.0 silently ignored `security_group`).
- The server records the group ids in its metadata; a repeated `create_server` with other groups is `conflict`.

### 3.2 Addresses between VMs

A `source_group` rule matches traffic from the **fixed** addresses of that group's ports, so VMs must talk over fixed addresses. The inventory gains the host variable `mcp_fixed_ip`.

## 4. Threat model

The agent is untrusted beyond the policy, as in the main spec.

| ID | Threat | Mitigation |
| :-- | :-- | :-- |
| T-37 | A service is exposed to the whole internet | off unless `ingress.world_open`; sources limited to `ingress_source_cidrs` |
| T-38 | SSH is widened through a general rule or a range holding 22 | such rules are also held to the SSH limits |
| T-39 | A permissive existing group is attached to a VM (possible in 0.1.0) | `create_server` and `create_port` share one allow list |
| T-40 | Groups of the operator or of others are changed | only managed groups are written; `manage.unmanaged` does not apply |
| T-41 | The shared SSH group is changed, affecting every VM | refused |
| T-42 | A wide range or an unusual protocol slips past the limits | `tcp`, `udp`, `icmp` only; the range must fit one allowed entry; no "any" |
| T-43 | A rule lets resources outside this server reach the VMs | `source_group` limited to managed groups |
| T-44 | Quota or rule table exhaustion | `max_security_groups`, `max_rules_per_group`, rate limit |
| T-45 | Deleting a group changes another VM's access without notice | refused while used or referenced |
| T-46 | Instructions hidden in group names or descriptions | returned under `untrusted`; descriptions are never written from agent text |

Accepted: a project member who copies the ownership tag onto a group makes it look managed, as for ports and volumes; another process editing a group between check and use is not prevented.

## 5. Acceptance

Unit tests against the fake cloud, written first:

| ID | Pass when |
| :-- | :-- |
| SG-1 | each tool is absent without its feature, and refused when called anyway |
| SG-2 | every limit of section 3 refuses with the rule's name; world-open and the SSH limits hold, IPv4 and IPv6 |
| SG-3 | unmanaged groups and the SSH group cannot be edited or deleted |
| SG-4 | a failure at any rule leaves no group; a repeated create is idempotent |
| SG-5 | delete is refused while the group is used or referenced |
| SG-6 | `create_server` and `create_port` refuse a group outside the allow list |
| SG-7 | a new server gets the SSH group plus the listed ones; other groups on a repeat are `conflict` |
| SG-8 | the inventory carries `mcp_fixed_ip` |
| SG-9 | fuzz test of the port and source parser: no panic, nothing accepted outside the allow lists |

Lab (DevStack):

| ID | Pass when |
| :-- | :-- |
| SG-10 | a web VM and a PostgreSQL VM: from the host, SSH to both and 8080 on the web VM connect, 5432 does not; from the web VM, 5432 on the database's fixed address connects |
| SG-11 | the same, done by a fresh agent that has only the MCP server and Ansible: it installs both and a request on 8080 returns a row read from the database |
| SG-12 | what Neutron does with tags on security groups and with deleting a referenced group matches this design |

## 6. Plan

Tests first in each step; documentation in the same step (the `docs/` tests require it).

1. Allow list in `create_server` and `create_port` (SG-6).
2. Configuration, policy checks and fuzz test (SG-2, SG-9).
3. Cloud client and fake cloud; `list_security_groups`.
4. Create, add, remove, delete (SG-1, SG-3, SG-4, SG-5).
5. `security_groups` on `create_server`; `mcp_fixed_ip` (SG-7, SG-8).
6. Manual, README, main spec; lab SG-10 to SG-12.

## 7. Out of scope

Egress rules; changing the groups of an existing server or port; server groups (anti-affinity); load balancers; networks and routers; inventory groups by role.

## 8. Results (2026-12-06)

| ID | Result |
| :-- | :-- |
| SG-1 to SG-9 | pass (`go test -race ./...`; the fuzz test ran 30 s) |
| SG-10 | pass, with listeners made with Python's `http.server` on both ports instead of PostgreSQL: it checks the network rules, not the database |
| SG-11 | pass: a fresh agent made the two groups, the two VMs and a playbook; a request on 8080 returns a row read from the database. Checked afterwards from the DevStack VM: 5432 is closed from the floating network on both VMs, 8080 is closed on the database VM, SSH is open. A second run of the playbook changes nothing |
| SG-12 | pass: Neutron accepts tags on security groups. It **deletes** a group that another group's rule names, silently removing those rules, so the refusal in the server (T-45) is what protects them |

Before release 0.2.0, with the fixes below: the whole acceptance suite, `lab.sh service`, and, from new VMs, `lab.sh modes test` (agent runs included), `removal` and `rpm` pass.

The playbook, inventory and instruction of SG-11 are in `test/lab/secgroups/`. The playbook as kept differs from the agent's in one place: the agent stored the database password under the home directory of the host (the instruction named no location); both now name a path in the lab state.

Cleaning up after SG-11, on DevStack, the server refused to delete a group used by a port, and one named by another group's rule.

Fixed before the release, from a review of the code and from the run:

- Neutron stores `icmp` from an IPv6 source as `ipv6-icmp`: a repeated rule was not recognised;
- `create_port` answered `already_existed` for a port of the same name with other groups: now `conflict`;
- the dry run of `create_server` showed the group names as given (`db`), not the resolved ones (`mcp-db`).

A `source_group` rule admits IPv4 addresses only; the manual says so.

What the agent found awkward, none of it changed in 0.2.0:

- the inventory has no groups of hosts (out of scope, section 7);
- no tool shows which addresses a `source_group` rule admits, or tests whether a port is reachable.
