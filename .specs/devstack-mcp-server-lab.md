# devstack-mcp-server: local DevStack lab

- **Version:** 1.0 (2026-12-04), approved
- **Spec:** `.specs/devstack-mcp-server.md`, section 10, item 1 (real-cloud smoke lab)
- **Source:** the `openstack-spiffe` lab (`test/lab/`), copied and reduced to one VM

## 1. Why

The tests run against `test/fakecloud`. They cannot show that the server works against a real Keystone, Nova, Neutron, Glance and Cinder, or that the returned `ssh_command` and Ansible inventory log into a real guest.

## 2. Design

One DevStack all-in-one VM on the host's libvirt (`qemu:///system`), with nested KVM for its guests. The MCP server and the tests run on the lab host, as a user would run them.

| Item | Default |
| :-- | :-- |
| VM | Ubuntu 24.04, 8 vCPUs, 16 GiB, 100 GiB (thin) |
| libvirt network and pool | `mcp-lab`, `10.252.0.0/24` (no overlap with the other labs on the reference host) |
| DevStack | latest `stable/*`; Keystone, Nova, Neutron, Glance, Placement, **Cinder** (LVM), `tls-proxy`; no Horizon, no Tempest |
| Guest images | CirrOS (from DevStack) and Ubuntu 24.04 (Ansible needs Python) |
| Flavor | `lab.small`: 1 vCPU, 1 GiB, 10 GiB |

**Tenancy.** `up` creates the project `mcp-lab`, a user with the `member` role only, an application credential, a private network with a router to `public`, and a second private network for the multi-NIC case. It writes `clouds.yaml` (`0600`, DevStack CA as `cacert`) and the server's policy file into the git-ignored state directory.

**Reaching guests.** Floating IPs live on DevStack's public network, inside the VM. The host reaches them with `ssh -J lab@<devstack>` (Ansible: `ansible_ssh_common_args`). No route and no root on the host. The tests add only the jump option to the command the server returns.

**Files** (`test/lab/`): `lab.sh`, `lab.env`, `lib/{common,preflight,versions,vm,devstack,snapshot}.sh`, `acceptance/*_test.go` (build tag `lab`, so `go test ./...` never runs them). The acceptance tests start the real binary and speak MCP over stdio with the mcp-go client. No new dependency.

**Commands:** `preflight [--no-install]`, `up`, `down`, `status`, `ssh`, `logs`, `snapshot`, `reset`, `stop`, `start`, `test [-run REGEX]`. Same behaviour as in the source lab; `test` builds the binary first, so there is no `deploy`.

**Duration:** first `up` 20 to 40 minutes; `reset` about a minute. Not an overnight run.

The VM's automatic upgrades are masked: they restarted `nova-api` in the middle of a test (2026-12-05). The 0.2 scenarios are in section 10 of the main specification; the provider network is made and removed by its own test.

## 3. Acceptance scenarios

| ID | Scenario | Pass when |
| :-- | :-- | :-- |
| L-1 | `config check`, `cloud check` | both succeed with the application credential |
| L-2 | Read-only tools | lists show only what the policy allows; `get_quota` matches the cloud |
| L-3 | `create_server` with each key mode (generate, import, existing) | `ACTIVE`; the returned `ssh_command` logs in |
| L-4 | Inventory | `ansible -m ping` answers with the returned inventory (Ubuntu guest) |
| L-5 | `stop_server`, `start_server`, `reboot_server`, repeated | the state follows; repeats are no-ops |
| L-6 | Floating IP attach and detach | the address appears and is released |
| L-7 | Existing port, existing volume, combined (spec 5.3.1) | attached; after `delete_server` the port is unbound and the volume `available`, neither deleted |
| L-8 | Boot volume (`volume_gb`) | the server boots from it and it goes with the server |
| L-9 | Refusals: policy limits, unmanaged server, wrong `confirm_name` | refused; the cloud is unchanged |
| L-10 | `delete_server`, `delete_keypair` | nothing of the test is left in the project (checked as admin) |
| L-11 | `get_console_log`, audit log, secrets | console wrapped as untrusted; one audit line per mutation; no secret or private key in results, logs or audit |

Each test deletes what it created. A failure against the real cloud that the fake did not show is fixed in the server, with a matching `test/fakecloud` test.

## 4. Threat model

| ID | Threat | Mitigation |
| :-- | :-- | :-- |
| LT-1 | Lab credentials committed | all generated, in the git-ignored `test/lab/.state` (`0700`); secret scan before commit |
| LT-2 | The lab exposed to the LAN | libvirt NAT network; nothing listens on the host |
| LT-3 | Tampered downloads | cloud images verified against the distributor's checksums |
| LT-4 | The lab damages the host or other labs | own names for network, pool and domains; `down` removes only those; `sudo` only for preflight's package installation, after confirmation |
| LT-5 | Tests pointed at a real cloud | the tests read only the state directory's `clouds.yaml`, never the user's |

## 5. Out of scope

CI, the soak and chaos run (`.specs/devstack-mcp-server-chaos.md`), distros other than Ubuntu for the DevStack VM, testing the packages.
