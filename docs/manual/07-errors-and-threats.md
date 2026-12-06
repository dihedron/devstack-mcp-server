# Errors and threat model

## Error codes

| Code | Meaning |
| :---------------------- | :--------------------------------------------- |
| `invalid_argument` | an argument is malformed or out of range |
| `policy_denied` | the policy forbids it; the message names the rule and what is allowed |
| `quota_exceeded` | a policy limit or the cloud's quota would be exceeded |
| `not_found` | the resource does not exist |
| `not_managed` | the resource is not the server's own and `manage.unmanaged` is off |
| `not_owner` | the resource was created by another user and `manage.others` is off; the answer never names that user |
| `conflict` | the name or resource is taken, or was taken meanwhile |
| `confirmation_mismatch` | `confirm_name` is not the real name |
| `timeout` | a wait ran out |
| `cloud_unavailable` | the cloud did not answer |
| `cloud_auth_failed` | the cloud refused the credentials |
| `cloud_forbidden` | the cloud's own rules forbid it; carries its reason |
| `cloud_error` | the cloud failed; carries its fault text, truncated and scrubbed |
| `internal` | a bug; recovered and logged with the request identifier |

A `policy_denied` message says which rule applied, so the agent can correct itself without being able to widen the policy.

## Threat model

The adversaries are a prompt-injected or confused agent, which is the principal threat; content in the tenancy (names, metadata, console logs) that flows into the model's context; another user of the same machine; and a network attacker between the server and the cloud. The operator and the cloud are trusted.

::: landscape

| ID | Threat | Mitigation |
| :---- | :----------------------------- | :------------------------------------------------ |
| T-1 | theft of the credentials in `clouds.yaml` | never read by the agent, returned or logged; mode `0600` enforced; application credentials recommended; `config show` masks |
| T-2 | TLS downgrade or interception | verification on; `verify: false` refused without the operator flag; endpoints only from the authenticated catalog |
| T-3 | private key reaching the model, transcripts or logs | keys go to a `0600` file and only path and fingerprint are returned; text containing `PRIVATE KEY` is refused and not echoed |
| T-4 | prompt injection through names, metadata and console output | untrusted fields are delimited, truncated and stripped of control characters; no tool takes another tool's output as a command |
| T-5 | acting on resources that are not the agent's | the ownership mark, and the owner mark per user (T-47 to T-54); mutations refuse unmanaged resources; `confirm_name` is compared with the real name |
| T-6 | cost or capacity exhaustion | counted limits, allow-lists, a rate limit and the cloud's quotas |
| T-7 | SSH opened to the world | SSH only from `ssh_source_cidrs`, also through general rules; world-open refused unless allowed |
| T-8 | code execution through cloud-init data | disabled by default; size limit; never logged, only length and digest |
| T-9 | orphaned resources after a partial failure | ordered creation with rollback; the audit records each step |
| T-10 | path traversal or overwrite through key names and paths | strict names, exclusive create through a confined directory handle, no symlink followed |
| T-11 | weak keys | ed25519 by default; RSA below 3072 bits and DSA refused |
| T-12 | another local user reading keys or the audit log | `0700` directories and `0600` files, checked at start |
| T-13 | repudiation | append-only audit of every change |
| T-14 | network exposure of the server | stdio, or as a service a local Unix socket; no network listener |
| T-15 | races between check and action | a keyed mutex and a re-read before every destructive call |
| T-16 | malicious or vulnerable dependency | few direct dependencies; `govulncheck` and a secret scan before every commit |
| T-17 | a panic ending the session | recovery per call, `internal` and the request identifier |
| T-18 | attaching someone else's volume or a system disk | existing volumes off by default; allow-list; only available, non-bootable, non-multiattach volumes |
| T-19 | hijacking a network identity through an existing port | existing ports off by default; allow-lists; only free ports; never edited; races end in `conflict` |
| T-20 | destroying a pre-existing resource through rollback or deletion | existing ports and volumes are released, never deleted; only resources made for the machine are removed |
| T-21 | the mount script destroying data on a volume | a filesystem is made only on a device with no signature; never forced; disks found by volume id |
| T-22 | command injection through mount points | a strict character set and a prefix list, checked again where the script is written; fuzzed |
| T-23 | the agent's shell obtaining the credentials from the vault | SPIRE selectors on user, group and binary path; set-group-ID; an OpenBao policy that gives each identity its own secret only |
| T-24 | the user capturing the SVID or credentials through the real binary | system configuration only, no overrides, environment dropped, no core dumps, pinned CA |
| T-25 | a user reading another user's secret | the OpenBao policy is bound to the SVID's subject |
| T-26 | secrets left on disk, in logs or in core dumps | memory only, masked type, scrubbed errors, no response bodies quoted, core dumps off |
| T-27 | the agent editing the restrictions | no tool reaches the configuration; in system mode the user can neither write nor read it |
| T-28 | address hijacking or spoofing with a new port | `port.fixed_ip` off by default, allowed ranges, port security on |
| T-29 | a wanted volume lost by a delete | `confirm_name`, `keep_volumes`, existing volumes never deleted, stop before detach |
| T-30 | tags used to claim ownership | reserved keys cannot be set; only managed resources can be tagged |
| T-31 | a detach damaging data, cutting a machine off or moving an address | detach features off by default; `confirm_name`; never the system disk or last port; warnings |
| T-32 | as a service: a user outside the team calls the server | socket group and mode; no network listener |
| T-33 | as a service: a caller reads the credential, or obtains the identity of the service | separate user; systemd credential directory or memory only; SPIRE entry for the service user and binary |
| T-34 | as a service: a caller makes the server read its files or keep private keys | `public_key_path` and key generation refused |
| T-35 | as a service: who did what is unknown to the cloud | `caller_uid` in every audit line |
| T-36 | as a service: one caller exhausts the others | `MaxConnections`; quotas and limits of the policy. The rate limit is per connection, and reconnecting resets it |
| T-37 | a service exposed to the whole internet | off unless `ingress.world_open`; sources limited to `ingress_source_cidrs` |
| T-38 | SSH widened through a general rule or a range holding 22 | such rules are also held to the SSH limits |
| T-39 | a permissive existing group attached to a machine | `create_server` and `create_port` share one allow list |
| T-40 | groups of the operator or of others changed | only groups the server created are written; `manage.unmanaged` does not apply |
| T-41 | the shared SSH group changed, affecting every machine | refused |
| T-42 | a wide range or unusual protocol slipping past the limits | `tcp`, `udp`, `icmp` only; the range must fit one allowed entry |
| T-43 | a rule letting resources outside the server reach the machines | `source_group` limited to groups the server created |
| T-44 | exhaustion of groups and rules | `max_security_groups`, `max_rules_per_group`, rate limit |
| T-45 | a delete silently changing another machine's access | refused while the group is used or referenced |
| T-46 | instructions hidden in group names or descriptions | returned as untrusted; descriptions are never written from the agent's text |
| T-47 | a user, or an injected agent of that user, changes another user's machines | the owner mark is checked in every mutating tool; `not_owner` |
| T-48 | a project member writes the mark straight to the cloud | accepted: the guard is in the server, not in the cloud |
| T-49 | the mark is forged through a tool | `mcp-user` is a reserved key: no tool sets, changes or removes it |
| T-50 | a recycled user id inherits the resources of its previous holder | accepted: the operator deletes the resources of a removed account |
| T-51 | a caller names another user's group in a rule or on a machine | only groups the caller owns, or the policy lists |
| T-52 | key pairs are not separated: another user deletes a key pair no machine uses | accepted: a key pair that a machine uses is kept; one that no machine uses can be deleted by any user of the same prefix |
| T-53 | one user fills the names, quotas or rules | accepted: the limits are those of the project and of the rate limit; one prefix and one set of limits per user, if needed |
| T-54 | the user is unknown, so every resource looks foreign or mine | the server does not start with `ownership: user` and no identity; in service mode the user id comes from the kernel, never from a request |

:::

Accepted residual risks: the SSH host key is not pinned, so the first connection is trust on first use; the agent can still spend the quota the operator granted; an operator who sets `manage.unmanaged` has given the agent the whole project; with `credentials.source: file` a shell of the same user can read `clouds.yaml`; with a system configuration root can still read everything, and the user can still call every enabled feature.
