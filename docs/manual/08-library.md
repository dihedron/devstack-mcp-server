# The library

The packages under `internal/` are private to the module. The public part is `pkg/metadata`, which holds the build information that the linker injects (name, version, commit, date, vendor, license) and prints it in compact and verbose forms.

## Testing against the fake cloud

`test/fakecloud` is an in-process Keystone, Nova, Neutron, Glance and Cinder subset served over HTTP, with the version discovery documents gophercloud requires. It keeps its resources in memory, counts the calls it receives by method and path, and injects faults: failing paths and requests, builds that end in `ERROR`, slow builds, expired tokens, a resource taken by a third party at the next creation.

The tests run the real client and the real MCP session against it, so that what the tests prove is what gophercloud and the protocol actually do. A test of a refusal asserts that **no changing call** reached the fake.

## Quality gates

| Command | What it checks |
| :--------------- | :------------------------------------------ |
| `go test -race ./...` | all tests with the race detector |
| `make lint` | golangci-lint |
| `make vuln` | govulncheck on the module and the binary |
| `make secrets` | gitleaks and trufflehog |
| `make fuzz` | the fuzz targets: key parsing, resource references, names, untrusted text, the configuration, tags, mount points, the vault secret and the SPIFFE path |

## Building this Manual

`docs/build.sh` renders the diagrams with mermaid-cli and the Manual with pandoc, LaTeX and the Eisvogel template, in pinned container images, into `build/docs/`. `make docs` runs it, and the release workflow attaches the PDF to the release. Tests in `docs/` keep the reference chapters complete: every tool, configuration key, error code, command, environment variable and threat must be written down.
