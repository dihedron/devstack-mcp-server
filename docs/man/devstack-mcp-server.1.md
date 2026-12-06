---
title: DEVSTACK-MCP-SERVER
section: 1
header: User Commands
footer: devstack-mcp-server
date: 2026-12-06
---

# NAME

devstack-mcp-server - an MCP server to create and manage virtual machines on a DevStack cloud

# SYNOPSIS

**devstack-mcp-server serve** [**-c** *FILE*] [**\--cloud**=*NAME*] [**\--service**]

**devstack-mcp-server connect** [**\--socket**=*PATH*]

**devstack-mcp-server config check** [**-c** *FILE*] [**\--cloud**=*NAME*]

**devstack-mcp-server config show** [**-c** *FILE*] [**\--cloud**=*NAME*]

**devstack-mcp-server cloud check** [**-c** *FILE*] [**\--cloud**=*NAME*]

**devstack-mcp-server version** [**-v**] [**-D** *FILE*]

# DESCRIPTION

**devstack-mcp-server** lets an AI agent that speaks the Model Context Protocol (MCP) create, wire and delete virtual machines, ports, volumes, key pairs and security groups on a DevStack (OpenStack) cloud, inside limits set by the operator. It talks MCP on its standard input and output.

Every change is checked against a policy file before it reaches the cloud: allow-lists of images, flavors, networks and ports, counted limits, the sources SSH and other ingress may be opened to, and a rate limit. What the server creates carries a mark, and it changes only what it created and, by default, only what the same user created. Every change is written to an audit log. A failed call rolls back what it had created.

The policy file is **not** a guard against a hostile user of the machine: an agent that can run a shell as the same user can read that user's files. For that, run the server as a service of its own user (**serve \--service**, with **connect** on the caller's side), so that the configuration and the credentials are out of the caller's reach.

The Manual (a PDF, attached to each release) covers setup, operation, the architecture and the full list of tools, configuration keys, errors and threats.

# COMMANDS

**serve**
:   Run the MCP server over standard input and output. This is the command an MCP client starts. **\--service** is for the systemd unit: standard input is then the caller's Unix socket, the configuration is the system configuration, and the kernel, not the caller, says who the caller is.

**connect**
:   Carry MCP between standard input and output and the socket of the service. This is the command an MCP client starts when the server runs as a service.

**config check**
:   Validate the policy file and **clouds.yaml**, their permissions and the policy, without the network. Every error is reported at once, with its line.

**config show**
:   Print the effective configuration with every secret masked. With a system configuration it is for root only.

**cloud check**
:   Authenticate to the cloud, probe compute, network and image, and print the quota. It changes nothing.

**version**
:   Print one line: name, version, platform, copyright and description. The alias is **v**.

# OPTIONS

**-c**, **\--config**=*FILE*
:   The policy file. The default is the first found of **$DEVSTACK_MCP_CONFIG**, **./devstack-mcp-server.yaml** and **~/.config/devstack-mcp-server/config.yaml**. Refused under a system configuration.

**\--cloud**=*NAME*
:   The cloud in **clouds.yaml**; it overrides the policy file. Refused under a system configuration.

**\--service**
:   (**serve**) Run as a systemd service.

**\--socket**=*PATH*
:   (**connect**) The socket of the service. The default is **/run/devstack-mcp-server/mcp.sock**.

**-v**, **\--verbose**
:   (**version**) Print name, version, license, vendor, maintainer, build date, Go version, commit and platform.

**-D**, **\--dotenv**=*FILE*
:   (**version**) The path of a **.env** file. Environment: **DEVSTACK_MCP_SERVER_DOTENV**.

**-h**, **\--help**
:   Show the help message of the program or of a command.

# FILES

**~/.config/devstack-mcp-server/config.yaml**
:   The policy file of a user. Unknown keys, a default outside its allow-list, a key directory that is not mode 0700 and a bad CIDR stop the server at start.

**/etc/devstack-mcp-server/config.yaml**
:   The system configuration, owned by **root:devstack-mcp**, mode 0640. When it exists it is the only configuration.

**clouds.yaml**
:   The OpenStack credentials, searched in **$OS_CLIENT_CONFIG_FILE**, **./clouds.yaml**, **~/.config/openstack/clouds.yaml** and **/etc/openstack/clouds.yaml**, unless the policy names one. Only the selected cloud is read.

**~/.local/share/devstack-mcp-server/keys**
:   Where generated private keys are written, mode 0700.

**~/.local/state/devstack-mcp-server/audit.jsonl**
:   The append-only audit log: one JSON line for each change, with the caller, the owner mark and the result. It never holds a secret.

**/usr/lib/systemd/system/devstack-mcp.socket**, **/usr/lib/systemd/system/devstack-mcp@.service**
:   The units of the service mode. They are installed disabled.

# ENVIRONMENT

**DEVSTACK_MCP_CONFIG**
:   The policy file, when **\--config** is not given.

**DEVSTACK_MCP_SERVER_LOG_LEVEL**
:   The logging verbosity.

**OS_CLIENT_CONFIG_FILE**
:   The path of **clouds.yaml**.

A server that runs as a service takes none of these from its caller.

# EXIT STATUS

**0**
:   Success, or help was shown.

**1**
:   The command line, the configuration or the command failed. The reason is written on standard error.

# EXAMPLES

Check the configuration, then the cloud, before registering the server with a client:

    devstack-mcp-server config check -c config.yaml
    devstack-mcp-server cloud check -c config.yaml

Register it with Claude Code:

    claude mcp add devstack -- devstack-mcp-server serve -c /home/me/config.yaml

Use the server that runs as a service:

    devstack-mcp-server connect

# SECURITY

The server acts with the credential it is given. The policy limits what an agent can ask of it, not what a user who holds the credential can do through the cloud's own interface. Resources carry the numeric user id of their creator, and the server refuses to change another user's resources unless the operator allows it; this is a guard between the users of one project, not a boundary in the cloud.

# SEE ALSO

The Manual attached to each release; the project page, https://github.com/dihedron/devstack-mcp-server.
