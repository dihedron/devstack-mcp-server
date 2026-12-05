# Backlog

Agreed ideas, not yet specified. Each needs an approved spec before implementation.

## A skill to design and build a layout

A skill that instructs an agent on how to:

- design a layout for a task: machines, ports, volumes, security groups and key pairs;
- build it with the tools of this server, including what to do when the policy refuses a step;
- hand it to Ansible, and remove it afterwards.

It follows the 0.2.0 tools, and is to be tried with a fresh agent run.

What the 0.2.0 agent run found awkward is a starting point: the inventory has no groups of hosts, and no tool shows which addresses a `source_group` rule admits (see `devstack-mcp-server-security-groups.md`, section 8).
