# Operation

## Commands

The command line follows `<object> <verb>`.

| Command | What it does |
| :---------- | :----------------------------------------- |
| `serve` | runs the MCP server on stdio until the client closes it or the process gets SIGINT or SIGTERM, a normal stop |
| `serve --service` | how the systemd unit starts the server: standard input is the caller's socket (see Setup) |
| `connect` | carries MCP between standard input and output and the service's socket (`--socket`) |
| `config check` | validates the policy file and `clouds.yaml`, their permissions and the policy, without the network |
| `config show` | prints the effective configuration with every secret masked; root only with a system configuration |
| `cloud check` | authenticates, probes compute, network and image and prints the quota, changing nothing; with a vault it first reports the SPIFFE ID, secret path and the outcome of login and read |
| `version` | prints one line: name, version, platform, copyright, description |
| `version --verbose` | prints name, version, license, vendor, maintainer, build date, Go version, commit, platform and packaging |

`serve`, `config` and `cloud` take `--config` (also `$DEVSTACK_MCP_CONFIG`) and `--cloud`, which overrides the cloud named in the file; neither is accepted when a system configuration exists.

## Environment

| Variable | Meaning |
| :------------------------ | :--------------------------------------- |
| `DEVSTACK_MCP_CONFIG` | the path of the policy file |
| `DEVSTACK_MCP_SERVER_LOG_LEVEL` | the log level: `debug`, `info`, `warn` or `error` |
| `DEVSTACK_MCP_SERVER_LOG_STREAM` | where the log goes; never stdout, which carries the protocol |
| `DEVSTACK_MCP_SERVER_DOTENV` | a `.env` file to load before reading the other variables |

Environment variables never carry configuration values, only the path of the file.

## What an agent sees

Only the tools the policy allows are advertised: with the feature `server.delete` off `delete_server` is not listed, and `list_ports`, `list_volumes` and the `ports` and `volumes` arguments appear only when a feature needs them. A mutating tool accepts `dry_run: true` and then reports the verdict of policy and quota without calling the cloud.

Waiting tools send MCP progress notifications while the cloud works. A wait is bounded by `max_wait_seconds`: when it runs out the machine is **kept**, the call succeeds with status `BUILD` and a warning, and the machine shows in `list_servers`.

The packages install the page `devstack-mcp-server(1)` (`man devstack-mcp-server`), and the archives carry it as `man/devstack-mcp-server.1`. It lists the commands, options, files and environment variables; this Manual is the full reference.

## The audit log

Every call that created, changed or removed something, or rolled something back, appends one line of JSON to the audit file: time, request identifier, tool, arguments, outcome and the identifiers of the resources. Refusals, dry runs, reads and no-ops (a repeated `stop_server`) leave no line. When the server runs as a service, each line also holds `caller_uid`, the user who called. Cloud-init data and public keys appear as a length and a SHA-256 prefix. The file is created `0600` in a `0700` directory, and `serve` refuses to start if it cannot open it.

## Troubleshooting by error code

| Code | What to do |
| :---------------------- | :--------------------------------------------- |
| `policy_denied` | the message names the rule and what is allowed; widen the policy file only if the operator means to |
| `quota_exceeded` | delete managed machines or raise the policy limit or the cloud's quota |
| `cloud_auth_failed` | the credentials were refused, revoked or could not be read from the vault: run `cloud check` |
| `cloud_forbidden` | the cloud's own rules refuse it; the message says why |
| `cloud_unavailable` | the cloud did not answer; retry later |
| `conflict` | the name is taken with other parameters, or a port or volume was taken meanwhile; read the message, nothing was left behind |
| `timeout` | the wait ran out; the machine is kept, look at it with `get_server` |
| `confirmation_mismatch` | `confirm_name` is not the machine's real name |

The complete list is in the error reference. Logs go to stderr and never contain credentials, key material, cloud-init data or console content.

## Releases

`make release-patch`, `make release-minor` and `make release-major` tag and publish a release; goreleaser builds the archives and packages, and the release workflow builds this Manual and attaches the PDF.
