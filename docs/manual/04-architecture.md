# Architecture and design

## The parts

![The packages and what they call](components.pdf){ width=95% }

| Package | Responsibility |
| :----------------------- | :------------------------------------------- |
| `cmd/devstack-mcp-server` | the entry point, logging set-up and the go-flags root command |
| `internal/command` | one package per command: `serve`, `connect`, `version`, `config`, `cloud` |
| `internal/config` | strict parsing of both files, permission checks, masking of secrets, the system configuration |
| `internal/credentials` | the cloud entry from OpenBao with a SPIFFE identity |
| `internal/cloudinit` | the cloud-init data that mounts volumes |
| `internal/policy` | allow-lists, limits and ownership rules, as pure functions with no I/O |
| `internal/devstack` | the client over gophercloud and the errors with stable codes |
| `internal/keys` | generation, parsing and validation of public keys, writing of key files |
| `internal/tools` | the schemas, the orchestration and the rollback of each tool |
| `internal/audit` | the append-only JSON Lines file of changes |
| `pkg/metadata` | the version information injected at link time |
| `test/fakecloud` | an in-process Keystone, Nova, Neutron, Glance and Cinder subset for tests |

The tools depend on the client, never on gophercloud. Policy is evaluated before any call to the cloud, and the list of tools is built from the policy: a disabled capability is not advertised, not merely refused. Every function that touches the network or the disk takes a `context.Context`, and each tool call has a deadline and honours MCP cancellation.

## Creating a machine

![The order of `create_server` and what undoes it](create-server.pdf){ width=100% }

Everything is validated against the policy and the quotas before the first change: flavour, image and network allow-lists, the counts and sizes against the managed usage and the cloud's own limits, the name, the CIDR of the SSH rule, cloud-init data, mount points, and every existing port and volume. Then the key pair, the security group with its TCP/22 rules, the port, the new volumes, the machine and the floating IP are created, in that order. The server creates the port itself because Nova deletes the ports it creates, and never those it is given: only so can a port be kept.

If a step fails, what **this call** created is removed and the error names it. Rollback runs on a context of its own, so a cancelled call still cleans up, and anything that could not be undone is named in the error ("remove by hand"). The machine is gone before its ports and volumes are removed. Pre-existing ports and volumes are released, never deleted. A machine that reaches `ERROR` rolls everything back and the error carries the cloud's fault text, labelled untrusted. A wait that runs out keeps the machine.

A second call with the same name returns the existing machine with `already_existed: true` when image, flavour, network, key and the sets of ports and volumes are the same, and fails with `conflict` when they differ.

## Ownership

A machine is managed when its metadata says `managed-by=devstack-mcp-server` **and** its name carries the policy's prefix. Ports carry the same mark as a tag, volumes as metadata. Key pairs are recognised by the prefix, floating IPs by a tag in their description naming the server. A port or volume made for one machine also carries `mcp-owner=<machine>`; the mark is on the resource, so that a delete interrupted after the machine had gone can be finished. It is removed from what is kept or detached before anything is deleted. Mutating tools act on managed resources only, unless the operator sets `manage.unmanaged`. Servers, volumes, ports and security groups also carry `mcp-user=uid-N`, the user id of whoever created them (the caller of the service in service mode, else the user of the process); with `policy.ownership: user`, the default, a mutating tool refuses a resource marked with another id (`not_owner`) unless the operator sets `manage.others`. Resources made before 0.3.0 have no mark and can be changed by anyone. Key pairs have no mark. Reads say `owner`: `you`, `other` or `nobody`, never the mark itself. Existing ports and volumes are recorded in the reserved metadata keys `mcp-ports` and `mcp-volumes` (at most six identifiers, sorted), which is how a later `delete_server` knows what to release rather than delete. Mount points are recorded in `mcp-mount-N`.

## Concurrency and limits

Mutating calls for the same resource are serialised by a keyed mutex (server, key pair, port and volume keys), so two concurrent creations of one name cannot both pass the uniqueness check. A token bucket limits mutating calls per minute. Panics in a tool are recovered, returned as `internal` and logged with the request identifier.

## Design decisions

| Decision | Choice | Reason |
| :------------- | :---------------------- | :--------------------------------------- |
| Transport | stdio, or as a service a local Unix socket | there is no network listener to defend |
| Generated private keys | a `0600` file, only path and fingerprint returned | a key in a result lands in transcripts and logs |
| Cloud-init data | refused unless `server.user_data` | it is code run as root, injected by a model |
| Ownership | a mark on every created resource | an injected agent cannot delete other machines |
| Existing ports and volumes | opt-in, allow-listed, attach and release only | they are not the agent's |
| Delete | ports and volumes made for a machine go with it unless kept | no leftovers by accident |
| Mount points | the server writes the cloud-init from validated fields | the model never writes code that runs as root |
| Shared machine | system configuration and a set-group-ID binary | the agent's shell runs as the same user |
| Tests | the real client against a fake cloud over HTTP | no mock can drift from what gophercloud sends |
