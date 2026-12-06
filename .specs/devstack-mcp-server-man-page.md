# devstack-mcp-server: a man page

- **Version:** 1.0 (2026-12-06), requested: "add man pages", as in ligo and netcheck
- **Release:** 0.3.0

## 1. Goal

`man devstack-mcp-server` works after installing the package: commands, options, files, environment and exit status in one page, pointing to the Manual for the rest.

## 2. Design

- One page, `devstack-mcp-server(1)`, not one per command: the program has five commands, and the Manual is the full reference. (ligo has a generator because it has dozens; revisit if the commands grow.)
- Source `docs/man/devstack-mcp-server.1.md`, built to `docs/man/devstack-mcp-server.1` with the Manual's pinned pandoc image (`make man`); both committed, `make man-check` fails when stale.
- Release: gzipped without a timestamp (reproducible) into `/usr/share/man/man1/` of the `.deb` and `.rpm`, and as `man/devstack-mcp-server.1` in each archive.

## 3. Acceptance

| ID | Pass when |
| :-- | :-- |
| MP-1 | `docs` test: the Markdown names every command, option, the config and log environment variables and the audit file |
| MP-2 | `make man-check` passes; `man -l` renders the page |
| MP-3 | the packages built by `make snapshot` carry `/usr/share/man/man1/devstack-mcp-server.1.gz`; the archives carry `man/devstack-mcp-server.1` |

## 4. Threats

None new: the page is static text. It repeats no policy value and no credential.
