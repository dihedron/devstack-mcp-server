# devstack-mcp-server: lab and overnight chaos plan

- **Status:** smoke lab (section 1) built and passing, see `.specs/devstack-mcp-server-lab.md`; the soak and chaos run (section 2) is **not started** and needs the user's go-ahead (AGENTS.md rules 10 and 14)
- **Spec:** `.specs/devstack-mcp-server.md`, section 10

## 1. Smoke lab (about 1 hour once the environment exists)

Environment: a throw-away DevStack (a dedicated VM, about 2 hours to build) or a dedicated project of a test cloud, with an application credential and a policy file allowing one image, one flavour, one network and the floating network.

| Case | Steps | Pass when |
| :-- | :-- | :-- |
| fresh | `cloud check`; `create_server` with each key mode (existing, import, generate) | `ACTIVE`; the returned `ssh_command` logs in; `ansible -i inventory all -m ping` answers |
| existing port | create a free port by hand; `create_server` with `ports` | booted on that port; the port is the server's only NIC |
| existing volume | create a volume by hand; `create_server` with `volumes` | the volume is attached as a data disk; it is `delete_on_termination: false` |
| combined | one existing port plus a fresh port on a second network, two existing volumes and a fresh boot volume | all attached; `ports` and `volumes` report `existing` correctly |
| teardown | `delete_server` for each | the port is unbound and the volumes `available`, not deleted; nothing else of the project is left |

## 2. Soak and chaos run (about 8 hours, overnight, unattended)

**Driver.** A script starts several `devstack-mcp-server serve` processes (separate clients, one cloud) and drives each through random sequences of `create_server` (random shapes of 5.3.1), `stop_server`, `start_server`, `reboot_server`, `delete_server`, floating IP attach and detach, with random `dry_run` and cancelled calls. A seed is printed and logged, so that a failing sequence can be replayed.

**Faults.** A proxy in front of the cloud's APIs adds latency, 5xx answers, dropped connections and token expiry (401), at random and in bursts. The cloud's own limits are lowered so that quota errors occur.

**Assertions**, every 15 minutes and at the end:

- no orphaned managed servers, key pairs, floating IPs, security-group rules or volumes created by a call that failed; the free pre-existing ports and volumes are still present, free and unmodified;
- the policy limits (servers, vCPUs, RAM, NICs, volumes) are never exceeded;
- the audit log has one line per change and the lines agree with the cloud's final state;
- no secret, private key, `user_data` or console content in any log (planted patterns);
- goroutines and memory flat over the run (`pprof` at start, middle and end).

**Procedure.** Start in the evening on the lab cloud, never in working hours; stop on the first violated assertion, keeping the logs, the seed and a dump of the cloud's state; the morning report lists the duration, the number of calls per tool, the faults injected, the violations and the seed.

## 3. Also proposed

- fuzzing in CI for 30 seconds per target (`make fuzz FUZZTIME=30s`), and 10 minutes nightly;
- benchmarks of policy evaluation and of inventory rendering for 1 000 servers.
