# devstack-mcp-server: lab scenario, Patroni cluster on preallocated ports and volumes

- **Version:** 1.0 (2026-12-04), approved
- **Specs:** `.specs/devstack-mcp-server.md` section 5.3.1 (existing ports and volumes), `.specs/devstack-mcp-server-lab.md`

## 1. Goal

An agent that has only the MCP server (plus Ansible on its own host) carries out:

> Create 3 VMs pg-a, pg-b and pg-c with flavor `lab.medium` and image `lab-ubuntu`. Attach to pg-a the port with address 10.10.0.11 and the volume `pg-vol-a`, to pg-b 10.10.0.12 and `pg-vol-b`, to pg-c 10.10.0.13 and `pg-vol-c`. Then write an Ansible playbook that installs a 3-node PostgreSQL cluster with Patroni, with the data on the attached volumes, and run it.

No change to the server is planned. A gap found while running it is reported, and fixed only after agreement.

## 2. What the server does and does not do

| Step | Done by |
| :-- | :-- |
| Find the ports by address and the volumes by name | `list_ports`, `list_volumes` |
| Create each VM on its port with its volume, reachable by SSH | `create_server` with `ports`, `volumes`, `floating_ip`; one generated key, reused |
| Inventory | `get_ansible_inventory` |
| Security group rules of an existing port | **the operator**, in advance: the server never changes an existing port |
| Format and mount the volume, install and configure the cluster | the agent's playbook |

## 3. Preparation (`test/lab/lab.sh patroni up | down`)

As the tenant user:

- flavor `lab.medium` (2 vCPUs, 2 GiB, 10 GiB), added to the lab policy while the scenario is set up;
- security group `pg-cluster`: TCP 22 from `172.24.4.0/24`; TCP 5432, 8008, 2379 and 2380 from `10.10.0.0/24`;
- ports `pg-port-a|b|c` on `mcp-net` with the addresses above and that group;
- volumes `pg-vol-a|b|c`, 5 GiB each.

`down` deletes the three VMs, their floating IPs and key pair, then the ports, volumes and group.

## 4. Cluster

PostgreSQL, Patroni and etcd from the Ubuntu 24.04 archive. etcd on all three nodes; Patroni and PostgreSQL on all three; the volume is XFS or ext4, found by its id under `/dev/disk/by-id`, and holds the PostgreSQL data directory. Cluster traffic uses the preallocated addresses only. The playbook the agent wrote and the inventory it used are kept on disk in `test/lab/patroni/`.

## 5. Acceptance

| ID | Pass when |
| :-- | :-- |
| P-1 | each VM is `ACTIVE`, has exactly its port (address) and its volume |
| P-2 | the playbook completes; a second run changes nothing |
| P-3 | `patronictl list` shows one leader and two streaming replicas |
| P-4 | a row written on the leader is read on both replicas; the data directory is on the attached volume |
| P-5 | with the leader's VM stopped (`stop_server`), another member becomes leader and accepts writes; after `start_server` the old leader rejoins as a replica |
| P-6 | after `delete_server` of the three VMs the ports and volumes still exist and are free |

P-6 is run only when asked: by default the cluster is left running for inspection.

## 6. Threat model

| ID | Threat | Mitigation |
| :-- | :-- | :-- |
| PT-1 | Database passwords committed or logged | generated at run time into the git-ignored `test/lab/.state`; `no_log` on tasks that handle them; secret scan before commit |
| PT-2 | PostgreSQL, Patroni or etcd reachable from outside | the group opens them to `10.10.0.0/24` only |
| PT-3 | etcd and the Patroni REST API without TLS or authentication | accepted for the lab; stated in the playbook as not fit for production |
| PT-4 | The agent acts beyond the scenario | the server's policy limits what it can create; the playbook is kept and can be read |
| PT-5 | Tampered packages | Ubuntu archive only, apt signature verification |

## 7. Out of scope

TLS, backups, a load balancer or virtual IP, tuning, an automated test of the playbook.

## 8. Result (2026-12-04)

A fresh headless agent (`claude -p`, no project or user settings, the devstack MCP server, file tools and `ansible*` commands only) was given `test/lab/patroni/instruction.txt` in an empty directory with an `ansible.cfg` holding the lab's SSH jump. It finished in under 6 minutes without any change to the server. P-1 to P-5 were then checked independently and pass; a new leader was seen about 30 seconds after the old leader's VM was off. P-6 was not run.

Deviation from section 4: the playbook names the data volume `/dev/vdb`, not its `/dev/disk/by-id` path. It is correct on these VMs, which have one data disk each.

Gaps in the server the agent reported, none fixed: no tool shows a security group's rules; `ACTIVE` does not mean SSH answers; the inventory has no fixed addresses or groups; `get_server` does not show attached volumes or their devices; no server groups (anti-affinity).
