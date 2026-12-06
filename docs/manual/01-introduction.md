# Introduction

devstack-mcp-server is a [Model Context Protocol](https://modelcontextprotocol.io) server that lets an AI agent create and manage virtual machines on **one project** of a DevStack (OpenStack) cloud. It exposes a small, typed set of tools instead of a shell with the `openstack` command and a full set of credentials: the agent can list what exists, create a machine with a way in over SSH, manage its life cycle, create and attach ports and volumes, tag them and delete them, each only if the operator switched it on.

The result of creating a machine is enough for a person to take over with any tool: an address, a login name, the key to use, an `ssh` command line and an Ansible inventory entry.

![The server between the agent's host and the cloud](overview.pdf){ width=95% }

## How to read this Manual

This is the only document of the project. It covers, in order:

- setup: building or installing the server, preparing the cloud credentials and the policy file, and registering the server with an MCP client;
- operation: the commands, the environment, the audit log and how to read the errors;
- architecture and design: the parts, how a machine is created and undone, and why the server is built as it is;
- the reference of the tools, of the configuration, of the error codes and of the threat model;
- the library: the Go packages and how to test against the fake cloud.

## Principles

The agent's choices are untrusted input. The server therefore applies the operator's policy before it calls the cloud, creates only what the policy allows, recognises its own resources by a mark and refuses to touch the others, and writes down every change. Secrets never leave the server: a private key is written to a file and only its path and fingerprint are returned.

Three provisioning shapes combine freely in one call: everything created afresh, booted on pre-existing free network ports, and with pre-existing volumes attached as data disks. Pre-existing resources are never edited or deleted by the server, only attached and released.

## Scope of this release

Version 0.2.0 serves one cloud and one project per process, over stdio. Section "Out of scope" of the specification lists what is left to later releases: an HTTP transport, several clouds per process, booting from an existing volume, resizing volumes, editing ports, snapshots and host-key pinning. Until version 1.0.0 no backward compatibility is kept between releases.
