# Configuration reference

The policy file is strict: unknown keys, a default outside its allow-list, a `key_directory` that is not `0700` and a CIDR that is not a valid prefix are start-up errors, all reported at once with their lines. The file is YAML; JSON is accepted. An allow-list that is empty allows everything; a limit of `0` means no limit. Paths may start with `~/`. The file has the sections `defaults`, `images`, `features`, `policy`, `audit` and `credentials` besides the keys `cloud`, `clouds_file` and `allow_insecure_tls`.

::: landscape

| Key | Default | Meaning |
| :--------------------------- | :--------- | :---------------------------------------------- |
| `cloud` | none, required | the name of the cloud in `clouds.yaml` |
| `clouds_file` | standard search | the path of `clouds.yaml` |
| `allow_insecure_tls` | false | lets `clouds.yaml` switch off certificate verification or use a plain `http://` URL |
| `defaults.image` | none | the image used when the agent omits it |
| `defaults.flavor` | none | the flavour used when the agent omits it |
| `defaults.network` | none | the network used when the agent omits it |
| `defaults.security_group` | none | the SSH group: ensured with the TCP/22 rules and given to every new port |
| `defaults.availability_zone` | none | the availability zone |
| `defaults.floating_ip_network` | none | the network floating IPs come from; empty means none unless asked |
| `defaults.key_directory` | `~/.local/share/devstack-mcp-server/keys` | where generated private keys are written, mode `0700` |
| `images.<name>.ssh_user` | none | the login name of an image |
| `features` | all off | switches features on, see below |
| `policy.allowed_flavors` | any | flavours the agent may use |
| `policy.allowed_images` | any | images the agent may use |
| `policy.allowed_networks` | any | networks the agent may use, also for existing ports |
| `policy.max_servers` | 5 | managed machines alive at once |
| `policy.max_vcpus` | 8 | vCPUs over the managed machines |
| `policy.max_ram_mb` | 16384 | RAM over the managed machines |
| `policy.max_volume_gb` | 200 | all the volumes the server created, boot volumes included |
| `policy.name_prefix` | `mcp-` | prepended to machine and key pair names |
| `policy.ssh_source_cidrs` | none | the only CIDRs SSH may be opened to |
| `policy.max_wait_seconds` | 600 | the longest wait for the cloud |
| `policy.max_mutations_per_minute` | 30 | rate limit on changing calls |
| `policy.allowed_ports` | any free | names or ids of ports that may be attached |
| `policy.allowed_volumes` | any free | names or ids of volumes that may be attached |
| `policy.max_nics_per_server` | 4 | ports of one server, at most six |
| `policy.max_volumes_per_server` | 4 | data volumes of one server, at most six |
| `policy.max_volumes` | 10 | data volumes the server created |
| `policy.max_ports` | 10 | ports the server created |
| `policy.allowed_volume_types` | default type only | types a new volume may have |
| `policy.allowed_security_groups` | none | existing groups a new server or port may have, besides the SSH group and those the server created |
| `policy.allowed_ingress_ports` | none | what a rule may open: `8080`, `8000-8999`, `udp/53`, `icmp`; a port without a protocol is TCP; empty allows **nothing** |
| `policy.ingress_source_cidrs` | none | the CIDRs a rule may be opened to; empty means only other groups of the server |
| `policy.ownership` | `user` | `user`: only the user who created a resource changes it; `shared`: any user of the project does, as before 0.3.0 |
| `policy.max_security_groups` | 10 | groups the server created |
| `policy.max_rules_per_group` | 20 | ingress rules of one of them |
| `policy.allowed_fixed_ip_ranges` | none | CIDRs a chosen address must be in |
| `policy.allowed_mount_prefixes` | `/data`, `/mnt`, `/srv` | guest directories volumes may be mounted under |
| `policy.allowed_public_key_dirs` | none | directories, besides the key directory, public key files may be read from |
| `audit.file` | `~/.local/state/devstack-mcp-server/audit.jsonl` | the append-only audit log |
| `credentials.source` | `file` | `file` (`clouds.yaml`) or `vault`, the latter in the system configuration only |
| `credentials.vault.address` | none | `https://host[:port]` of OpenBao |
| `credentials.vault.ca_file` | none, required | the CA of OpenBao; the system roots are not used |
| `credentials.vault.cloud_ca_file` | none | a CA of the cloud, besides the system roots |
| `credentials.vault.spiffe_socket` | `unix:///run/spire/agent/public/api.sock` | the Workload API |
| `credentials.vault.audience` | `openbao` | the audience of the JWT-SVID |
| `credentials.vault.auth_mount` | `jwt` | the mount of the JWT auth method |
| `credentials.vault.role` | none, required | the role to log in with |
| `credentials.vault.kv_mount` | `secret` | a KV version 2 mount |
| `credentials.vault.secret` | `devstack-mcp/{spiffe_id_path}` | the path of the secret |

:::

## Features

`features` is a map of `<name>: <boolean>`. What it does not name is **off**, and an unknown name is a start-up error. A tool or argument of a feature that is off is not advertised, and is refused with `policy_denied` if sent anyway.

| Feature | Allows |
| :---------------------------- | :------------------------------------------------ |
| `server.create` | `create_server` |
| `server.delete` | `delete_server` |
| `server.start` | `start_server` |
| `server.stop` | `stop_server` |
| `server.reboot` | `reboot_server` |
| `server.pause` | `pause_server` |
| `server.unpause` | `unpause_server` |
| `server.shelve` | `shelve_server` |
| `server.unshelve` | `unshelve_server` |
| `server.floating_ip` | floating IPs, at creation and by their tools |
| `server.user_data` | free cloud-init data from the agent |
| `server.existing_ports` | booting on ports that already exist |
| `server.existing_volumes` | attaching volumes that already exist |
| `server.mounts` | mount points of data volumes |
| `port.create` | `create_port` |
| `port.delete` | `delete_port` |
| `port.fixed_ip` | choosing the address of a new port |
| `port.attach` | `attach_port` |
| `port.detach` | `detach_port` |
| `volume.create` | `create_volume` |
| `volume.delete` | `delete_volume` |
| `volume.attach` | `attach_volume` |
| `volume.detach` | `detach_volume` |
| `tag.write` | `tag_resource` |
| `keypair.create` | `create_keypair` and generated keys |
| `keypair.import` | `import_keypair` and imported keys |
| `keypair.delete` | `delete_keypair` |
| `manage.unmanaged` | acting on resources the server did not create |
| `manage.others` | acting on resources another user created (with `policy.ownership: user`) |
| `ssh.world_open` | `0.0.0.0/0` and `::/0` as SSH sources |

## clouds.yaml

Only the selected cloud is parsed. Inside `auth` an unknown key is an error, so that a mistyped `usrname` cannot fall back to another way of logging in; elsewhere unknown keys are ignored as OpenStack tools do. Supported `auth_type` values are `password` (also `v3password`) and `v3applicationcredential`. A file readable by group or others is refused. No credential is printed, logged or returned: `config show` prints `********`.

## Credentials from a vault

With `credentials.source: vault` no `clouds.yaml` is read. At the first call to the cloud the server asks the SPIRE Workload API for a JWT-SVID, logs in to OpenBao and reads the secret. The secret holds one cloud entry as in `clouds.yaml`, with `auth_type`, `auth`, `region_name`, `interface` and `verify` only; plain `http://` and `verify: false` are always refused. `{spiffe_id_path}` is the path of the server's SPIFFE ID without the leading `/`.

Credentials, SVID and OpenBao token are kept in memory only. When the cloud refuses the credentials the secret is read once more, so a rotation needs no restart. There is no fallback to a file. **Which identity may read which secret is decided by the OpenBao policy**, never by the server.

### Setting up SPIRE and OpenBao

These steps were tried with SPIRE 1.15.5 and OpenBao 2.7.1. The trust domain here is `example.org`; the server's default secret path is `devstack-mcp/{spiffe_id_path}`.

**SPIRE.** The agent's `unix` workload attestor needs `discover_workload_path = true`. `$AGENT` is the SPIFFE ID of the agent on the machine (`spire-server agent list`). On a machine shared with the agent, create one entry per user:

```bash
spire-server entry create -parentID "$AGENT" -spiffeID spiffe://example.org/user/alice \
  -selector unix:uid:"$(id -u alice)" \
  -selector unix:gid:"$(getent group devstack-mcp | cut -d: -f3)" \
  -selector unix:path:/usr/bin/devstack-mcp-server
```

For the server running as a service, create one entry for the service user:

```bash
spire-server entry create -parentID "$AGENT" -spiffeID spiffe://example.org/service/devstack-mcp \
  -selector unix:uid:"$(id -u devstack-mcp)" \
  -selector unix:path:/usr/bin/devstack-mcp-server
```

**OpenBao.** One JWT role serves every identity, because the configuration names one `role`. What separates the identities is the policy: it is a template, filled from the metadata of the OpenBao entity of each identity. OpenBao refuses a `/` in a value put in a policy path (it answers 400 when the secret is read), so the metadata holds the last segment only.

```bash
bao secrets enable -path=secret -version=2 kv
bao auth enable jwt
# jwt.pem: the public keys that sign SPIRE's JWT-SVIDs. They are the keys with
# "use": "jwt-svid" in "spire-server bundle show -format spiffe" (JWK), as PEM
bao write auth/jwt/config jwt_validation_pubkeys=@jwt.pem jwt_supported_algs=ES256,ES384,RS256
bao write auth/jwt/role/devstack-mcp - <<JSON
{"role_type": "jwt", "user_claim": "sub", "bound_audiences": ["openbao"],
 "bound_claims_type": "glob", "bound_claims": {"sub": "spiffe://example.org/*"},
 "token_policies": ["devstack-mcp"], "token_ttl": "5m"}
JSON
bao policy write devstack-mcp - <<'HCL'
path "secret/data/devstack-mcp/user/{{identity.entity.metadata.user}}" {
  capabilities = ["read"]
}
path "secret/data/devstack-mcp/service/{{identity.entity.metadata.service}}" {
  capabilities = ["read"]
}
HCL
```

Then, for each identity, an entity, its alias and its secret (for the service use `metadata=service=devstack-mcp` and the path `service/devstack-mcp`):

```bash
accessor="$(bao auth list -format=json | jq -r '."jwt/".accessor')"
entity="$(bao write -format=json identity/entity name=user-alice metadata=user=alice | jq -r .data.id)"
bao write identity/entity-alias name=spiffe://example.org/user/alice canonical_id="$entity" mount_accessor="$accessor"
bao kv put secret/devstack-mcp/user/alice - <alice-cloud.json
```

`alice-cloud.json` holds `auth_type`, `auth`, `region_name` and `interface`, as one cloud of `clouds.yaml`.

Keys pasted into `jwt_validation_pubkeys` must be updated whenever SPIRE rotates its JWT signing keys. To avoid that, point OpenBao at SPIRE's OIDC discovery provider (`oidc_discovery_url`); this has not been tried with this server.

Finally, run `devstack-mcp-server cloud check` as each user: it shows the SPIFFE ID, the secret path and whether login and read succeeded.

The security group features are `security_group.create`, `security_group.delete`, `security_group.rules` (add and remove rules afterwards) and `ingress.world_open` (allows `0.0.0.0/0` and `::/0` as sources of rules; for port 22 `ssh.world_open` is needed too).
