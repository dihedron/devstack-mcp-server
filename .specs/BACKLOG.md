# Backlog

Agreed ideas, not yet specified. Each needs an approved spec before implementation.

## A skill to design and build a layout

A skill that instructs an agent on how to:

- design a layout for a task: machines, ports, volumes, security groups and key pairs;
- build it with the tools of this server, including what to do when the policy refuses a step;
- hand it to Ansible, and remove it afterwards.

It follows the 0.2.0 tools, and is to be tried with a fresh agent run.

**Tried and withdrawn from 0.3.0 (2026-12-06).** A skill of about 90 lines plus three references (`skill install`, `skill show`, packaged under `/usr/share`) was built and run once with a fresh agent and once without, on the web/application/database task. Both built it correctly with no refused call; with the skill it took 49 turns and 1.19 USD, without it 27 turns and 0.67 USD. What it added (dry runs, an idempotence run, a signed netcheck, a stated verdict on closed flows) did not change the outcome, so it was judged counterproductive. If it is tried again: a skill of about 30 lines, a harder layout, several runs of each arm, and the measure the outcome, not the method. The flow checker (`test/lab/netcheck/check-flows.sh`) stays in the lab until netcheck has `expect: close` (netcheck backlog item 16), then goes.

What the 0.2.0 agent run found awkward is a starting point: the inventory has no groups of hosts, and no tool shows which addresses a `source_group` rule admits (see `devstack-mcp-server-security-groups.md`, section 8).
