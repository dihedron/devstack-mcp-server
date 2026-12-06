# devstack-mcp-server: an owner mark per user

- **Version:** 1.0 (2026-12-06), approved: `ownership: user` by default; unmarked resources can be changed by anyone
- **Release:** 0.3.0
- **Changes:** sections 5.1 (ownership) and 7 of `devstack-mcp-server.md`; builds on `devstack-mcp-server-service.md` and `devstack-mcp-server-security-groups.md`

## 1. Goal

Today every resource the server makes carries `managed-by=devstack-mcp-server` and the name prefix. Two users of one project with the same prefix can stop, delete or re-wire each other's machines. After this change, **a user can change only the resources that user created**; the others stay visible but untouched.

The mark is a guard in the server, not a boundary in the cloud: whoever holds the credential can still do anything through the cloud's own API. It protects users from each other's agents and mistakes, not from each other's shells.

## 2. Who is "the user"

The owner is the numeric uid of the person who runs the agent:

- as a service (`serve --service`): the uid the kernel reports for the connected socket (`SO_PEERCRED`), as the audit already records it;
- as a process of the user (`serve`, modes 1 and 2): the uid of that process.

The mark is `uid-<number>`. A session is **not** an owner: a user's second session must manage what the first made, and a session identifier is whatever the client says it is.

Where the platform gives no uid (Windows), `ownership: user` is refused at start.

Limit: the uid must mean the same person wherever the project is used. Two machines with different uids for one person see each other's resources as foreign; the operator sets `manage.others` for such a person.

## 3. Configuration

```yaml
policy:
  ownership: user      # "user": only the creator changes a resource; "shared": as in 0.2.0
features:
  manage.others: false # act on resources of other users (not on unmanaged ones: that is manage.unmanaged)
```

Default `ownership: user`. A team that shares one set of machines (the service mode's "one team" case) sets `shared`. `manage.others` is for the operator's own agent or a team lead, and does nothing under `shared`.

## 4. Where the mark lives

| Resource | Mark |
| :-- | :-- |
| server | metadata `mcp-user` |
| volume | metadata `mcp-user` |
| port | tag `mcp-user=<mark>` |
| security group | tag `mcp-user=<mark>` |
| floating IP | none: it follows its server through the tag in its description |
| key pair | none: Nova has nowhere to put one (see T-52) |

`mcp-user` is a reserved key: no tool can set or change it (T-30). It is not `mcp-owner`, which names the machine a port or volume was made for.

## 5. Behaviour

- **Acting.** Every mutating tool that today needs a managed resource also needs the mark to be the caller's: `delete_server`, the lifecycle tools, floating IP tools, `attach_*`, `detach_*`, `delete_port`, `delete_volume`, `add_security_group_rule`, `remove_security_group_rule`, `delete_security_group`, `set_tags`. A foreign resource answers `not_owner`, naming the rule (`ownership`), never the other user's mark.
- **Resources made together.** `attach_port` and `attach_volume` need the caller to own **both** the machine and the resource. Existing, unmarked ports and volumes of the operator are unaffected: they are not managed.
- **Security groups.** A group may be given to a new server or port, or named by a `source_group` rule, only if the caller owns it (or the policy lists it in `allowed_security_groups`).
- **Repeated create.** The same name with the same spec made by another user is `conflict` (not `already_existed`): the caller does not get a foreign resource back. Names stay shared: use distinct `name_prefix` values per user if names collide.
- **Unmarked resources** (made by 0.1.0 and 0.2.0) may be changed by anyone, as before. Nothing re-marks them; they go away as their owners delete them. No tool adopts one.
- **Reading.** Read tools list all managed resources and add `owner`: `you`, `other` or `nobody` (no mark). They never show the mark.
- **Limits.** `max_servers`, `max_volumes`, `max_ports` and `max_security_groups` still count all users' resources: they bound the project.
- **Audit.** Every line records `owner` (the mark) in every mode; `caller_uid` stays as it is.
- **Delete with the machine.** A port or volume made for a machine carries the machine's owner mark, so it goes with it; a foreign one with the same `mcp-owner` is not deleted.

## 6. Threat model

| ID | Threat | Mitigation |
| :-- | :-- | :-- |
| T-47 | A user, or an injected agent of that user, changes another user's machines | the mark is checked in every mutating tool; `not_owner` |
| T-48 | A project member writes the mark straight to the cloud | accepted: the guard is in the server, as T-30 for the managed tag |
| T-49 | The mark is forged through a tool | `mcp-user` is reserved; tags and metadata set by tools refuse it |
| T-50 | A recycled uid inherits the resources of its previous holder | accepted: the operator deletes the resources of a removed account; documented |
| T-51 | A caller names a foreign group in a rule or on a server | only owned or listed groups |
| T-52 | Key pairs are not separated: one user deletes another's key pair through `delete_server` or `delete_keypair` | `delete_keypair` only for a key pair this server created **and** that no server uses; the server's metadata names the key, so a key used by a foreign server is kept. Accepted: a key pair that no machine uses may be deleted by any user of the same prefix |
| T-53 | One user fills the names, quotas or rules | accepted: team-wide limits and the rate limit; an operator who needs more sets one prefix and limits per user |
| T-54 | The identity is wrong or missing and every resource looks foreign, or every one looks mine | the server refuses to start under `ownership: user` without an identity; in service mode the uid comes from the kernel, never from a request |

## 7. Acceptance

Unit tests against the fake cloud, written first, with two identities (`CallerUID` 1001 and 1002):

| ID | Pass when |
| :-- | :-- |
| OW-1 | what a user creates carries the mark: server, volume, port, group |
| OW-2 | the second user is refused (`not_owner`, no cloud change) by every mutating tool of section 5, and succeeds with `manage.others` |
| OW-3 | `shared` behaves as 0.2.0; unmarked resources can be changed by both |
| OW-4 | the second user gets `conflict` for the first one's name and spec; and cannot use or name the first one's group |
| OW-5 | `attach_port` and `attach_volume` need both marks |
| OW-6 | no tool sets, changes or removes `mcp-user`, as a tag, metadata or in `tags` of create calls |
| OW-7 | read tools show `owner` as `you`, `other` or `nobody` and never a mark; the audit shows `owner` |
| OW-8 | a delete interrupted after the machine had gone is finished by the owner only |
| OW-9 | `ownership: user` without an identity fails at start |

Lab (the four-mode machine, users alice and bob):

| ID | Pass when |
| :-- | :-- |
| OW-10 | in mode 3 (service, file) alice creates a VM; bob's stop and delete are refused, his own work succeeds; bob reads it as `owner: other`; with `manage.others` bob can delete it |
| OW-11 | in mode 1 each user's own process sees the other's VM as foreign, with one project and one prefix |

## 8. Plan

Tests first in each step; documentation in the same step.

1. Identity: uid in `Deps` for every mode; `ownership`, `manage.others`; the start check.
2. Marks written at creation (servers, volumes, ports, groups); reserved key refused (OW-1, OW-6).
3. The check in each mutating tool; `not_owner`; repeat-create `conflict` (OW-2 to OW-5, OW-8).
4. `mine` and `owner` in reads and audit (OW-7).
5. Manual, README, main spec, lab OW-10 and OW-11.

## 9. Out of scope

Marking key pairs; adopting unmarked resources; owners that are groups of users or teams; per-session ownership; a mark that the cloud itself enforces (that needs one cloud user or project per person).

## 10. Results (2026-12-06)

| ID | Result |
| :-- | :-- |
| OW-1 to OW-9 | pass (`go test -race ./...`) |
| OW-10 | pass in `lab.sh service`: a second member of the group is refused with `not_owner` on a VM of the first, who deletes it |
| OW-11 | pass in `lab.sh modes test 1`, from new VMs: bob cannot delete alice's VM, alice can; the agent run of MD-5 passes too |

- Under `ownership: user` the resources of 0.2.0, which have no mark, can still be changed by anyone, as agreed.
- Reads show `owner` as `you`, `other` or `nobody`; the mark itself is never shown.
- Key pairs have no mark (T-52).
