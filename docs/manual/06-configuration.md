# Configuration reference

The policy file is strict: unknown keys, a default outside its allow-list, a `key_directory` that is not `0700` and a CIDR that is not a valid prefix are start-up errors, all reported at once with their lines. An allow-list that is empty allows everything; a limit of `0` means no limit. Paths may start with `~/`. The file has the sections `defaults`, `images`, `policy` and `audit` besides the keys `cloud`, `clouds_file` and `allow_insecure_tls`.

::: landscape

| Key | Default | Meaning |
| :--------------------------- | :--------- | :---------------------------------------------- |
| `cloud` | none, required | the name of the cloud in `clouds.yaml` |
| `clouds_file` | standard search | the path of `clouds.yaml` |
| `allow_insecure_tls` | false | lets `clouds.yaml` switch off certificate verification or use a plain `http://` URL |
| `defaults.image` | none | the image used when the agent omits it |
| `defaults.flavor` | none | the flavour used when the agent omits it |
| `defaults.network` | none | the network used when the agent omits it |
| `defaults.security_group` | none | the group ensured with the TCP/22 rules |
| `defaults.availability_zone` | none | the availability zone |
| `defaults.floating_ip_network` | none | the network floating IPs come from; empty means none unless asked |
| `defaults.key_directory` | `~/.local/share/devstack-mcp-server/keys` | where generated private keys are written, mode `0700` |
| `images.<name>.ssh_user` | none | the login name of an image |
| `policy.allowed_flavors` | any | flavours the agent may use |
| `policy.allowed_images` | any | images the agent may use |
| `policy.allowed_networks` | any | networks the agent may use, also for existing ports |
| `policy.max_servers` | 5 | managed machines alive at once |
| `policy.max_vcpus` | 8 | vCPUs over the managed machines |
| `policy.max_ram_mb` | 16384 | RAM over the managed machines |
| `policy.max_volume_gb` | 200 | the size of a volume the server creates |
| `policy.name_prefix` | `mcp-` | prepended to machine and key pair names |
| `policy.ssh_source_cidrs` | none | the only CIDRs SSH may be opened to |
| `policy.allow_world_open_ssh` | false | accepts `0.0.0.0/0` and `::/0` |
| `policy.allow_user_data` | false | accepts cloud-init data |
| `policy.allow_floating_ips` | false | enables the floating IP argument and tools |
| `policy.manage_unmanaged` | false | lets the agent act on machines the server did not create |
| `policy.allow_delete` | true | when false the delete tools are not registered |
| `policy.max_wait_seconds` | 600 | the longest wait for the cloud |
| `policy.max_mutations_per_minute` | 30 | rate limit on changing calls |
| `policy.allow_existing_ports` | false | enables existing ports |
| `policy.allow_existing_volumes` | false | enables existing volumes |
| `policy.allowed_ports` | any free | names or ids of ports that may be attached |
| `policy.allowed_volumes` | any free | names or ids of volumes that may be attached |
| `policy.max_nics_per_server` | 4 | ports of one server, at most six |
| `policy.max_volumes_per_server` | 4 | existing volumes of one server, at most six |
| `policy.allowed_public_key_dirs` | none | directories, besides the key directory, public key files may be read from |
| `audit.file` | `~/.local/state/devstack-mcp-server/audit.jsonl` | the append-only audit log |

:::

## clouds.yaml

Only the selected cloud is parsed. Inside `auth` an unknown key is an error, so that a mistyped `usrname` cannot fall back to another way of logging in; elsewhere unknown keys are ignored as OpenStack tools do. Supported `auth_type` values are `password` (also `v3password`) and `v3applicationcredential`. A file readable by group or others is refused. No credential is printed, logged or returned: `config show` prints `********`.
