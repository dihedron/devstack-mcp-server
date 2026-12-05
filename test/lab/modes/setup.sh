#!/usr/bin/env bash
# Run as root in the client VM: the package (MD-0), users, SPIRE and OpenBao.
set -euo pipefail
cd /root/modes
export DEBIAN_FRONTEND=noninteractive
fail() { echo "FAIL: $*" >&2; exit 1; }

apt-get -qq update
apt-get -qq install -y strace gdb jq python3-cryptography >/dev/null

# MD-0: what the package does
apt-get -qq install -y ./devstack-mcp-server.deb >/dev/null
getent group devstack-mcp devstack-mcp-users >/dev/null || fail "MD-0: groups"
getent passwd devstack-mcp >/dev/null || fail "MD-0: user"
[[ "$(stat -c '%a %U:%G' /usr/bin/devstack-mcp-server)" == "2755 root:devstack-mcp" ]] || fail "MD-0: the binary is $(stat -c '%a %U:%G' /usr/bin/devstack-mcp-server)"
[[ "$(systemctl is-enabled devstack-mcp.socket)" == disabled ]] || fail "MD-0: the socket is not disabled"
[[ ! -e /etc/devstack-mcp-server/config.yaml ]] || fail "MD-0: the package shipped a configuration"
echo "ok: MD-0: $(devstack-mcp-server version)"

for user in alice bob; do
	id "$user" >/dev/null 2>&1 || useradd -m -s /bin/bash "$user"
	install -d -o "$user" -g "$user" -m 0700 "/home/$user/.ssh"
	install -o "$user" -g "$user" -m 0600 id_ed25519.pub "/home/$user/.ssh/authorized_keys"
done
install -m 0755 -d /opt/modes
install -m 0644 client.py /opt/modes/client.py
install -m 0644 id_ed25519.pub /opt/modes/key.pub
install -m 0644 devstack-ca.pem /opt/modes/devstack-ca.pem

# a CA for OpenBao
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 -subj /CN=modes-ca \
	-keyout ca.key -out ca.pem 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj /CN=openbao -keyout bao.key -out bao.csr 2>/dev/null
openssl x509 -req -in bao.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 30 -out bao.pem \
	-extfile <(printf 'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n') 2>/dev/null
install -m 0644 ca.pem /opt/modes/openbao-ca.pem

# SPIRE: server and agent on this machine
mkdir -p /opt/spire /etc/spire /var/lib/spire/server /var/lib/spire/agent
tar -xzf spire.tar.gz -C /opt/spire --strip-components=1
cat >/etc/spire/server.conf <<HCL
server {
  bind_address = "127.0.0.1"
  bind_port = "8081"
  socket_path = "/run/spire-server.sock"
  trust_domain = "lab"
  data_dir = "/var/lib/spire/server"
  ca_ttl = "168h"
}
plugins {
  DataStore "sql" {
    plugin_data {
      database_type = "sqlite3"
      connection_string = "/var/lib/spire/server/datastore.sqlite3"
    }
  }
  KeyManager "disk" {
    plugin_data {
      keys_path = "/var/lib/spire/server/keys.json"
    }
  }
  NodeAttestor "join_token" {
    plugin_data {}
  }
}
HCL
cat >/etc/systemd/system/spire-server.service <<UNIT
[Service]
ExecStart=/opt/spire/bin/spire-server run -config /etc/spire/server.conf
Restart=on-failure
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --quiet --now spire-server
server() { /opt/spire/bin/spire-server "$@" -socketPath /run/spire-server.sock; }
for _ in $(seq 60); do server healthcheck >/dev/null 2>&1 && break; sleep 1; done
server bundle show >/etc/spire/bundle.pem
token="$(server token generate -spiffeID spiffe://lab/agent | awk '{ print $2 }')"
cat >/etc/spire/agent.conf <<HCL
agent {
  data_dir = "/var/lib/spire/agent"
  server_address = "127.0.0.1"
  server_port = "8081"
  socket_path = "/run/spire/agent/public/api.sock"
  trust_bundle_path = "/etc/spire/bundle.pem"
  trust_domain = "lab"
  join_token = "$token"
}
plugins {
  NodeAttestor "join_token" {
    plugin_data {}
  }
  KeyManager "disk" {
    plugin_data {
      directory = "/var/lib/spire/agent"
    }
  }
  WorkloadAttestor "unix" {
    plugin_data {
      discover_workload_path = true
    }
  }
}
HCL
chmod 0600 /etc/spire/agent.conf
cat >/etc/systemd/system/spire-agent.service <<UNIT
[Unit]
After=spire-server.service
[Service]
RuntimeDirectory=spire/agent/public
RuntimeDirectoryMode=0755
ExecStart=/opt/spire/bin/spire-agent run -config /etc/spire/agent.conf
Restart=on-failure
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --quiet --now spire-agent
for _ in $(seq 60); do /opt/spire/bin/spire-agent healthcheck -socketPath /run/spire/agent/public/api.sock >/dev/null 2>&1 && break; sleep 1; done
echo "ok: SPIRE is up"

# OpenBao, with TLS on the loopback
apt-get -qq install -y ./openbao.deb >/dev/null
install -d -m 0750 -o openbao -g openbao /etc/openbao/tls /var/lib/openbao
install -m 0640 -o openbao -g openbao bao.pem bao.key /etc/openbao/tls/
cat >/etc/openbao/openbao.hcl <<HCL
storage "raft" {
  path = "/var/lib/openbao"
  node_id = "lab"
}
api_addr = "https://127.0.0.1:8200"
cluster_addr = "https://127.0.0.1:8201"
listener "tcp" {
  address = "127.0.0.1:8200"
  tls_cert_file = "/etc/openbao/tls/bao.pem"
  tls_key_file = "/etc/openbao/tls/bao.key"
}
HCL
systemctl enable --quiet openbao
systemctl restart openbao
export BAO_ADDR=https://127.0.0.1:8200 BAO_CACERT=/root/modes/ca.pem
for _ in $(seq 60); do
	status=0
	bao status >/dev/null 2>&1 || status=$?
	((status != 1)) && break
	sleep 1
done
(umask 077 && bao operator init -key-shares=1 -key-threshold=1 -format=json >init.json)
bao operator unseal "$(jq -r '.unseal_keys_b64[0]' init.json)" >/dev/null
BAO_TOKEN="$(jq -r .root_token init.json)"
export BAO_TOKEN
bao secrets enable -path=secret -version=2 kv >/dev/null
bao auth enable jwt >/dev/null

# the public keys that sign JWT-SVIDs, from SPIRE's bundle
server bundle show -format spiffe | python3 -c '
import base64, json, sys
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
def number(s): return int.from_bytes(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)), "big")
for key in json.load(sys.stdin)["keys"]:
    if key.get("use") != "jwt-svid": continue
    public = (ec.EllipticCurvePublicNumbers(number(key["x"]), number(key["y"]), {"P-256": ec.SECP256R1(), "P-384": ec.SECP384R1()}[key["crv"]]).public_key()
              if key["kty"] == "EC" else rsa.RSAPublicNumbers(number(key["e"]), number(key["n"])).public_key())
    sys.stdout.write(public.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode())
' >jwt.pem
bao write auth/jwt/config jwt_validation_pubkeys=@jwt.pem jwt_supported_algs=ES256,ES384,RS256 >/dev/null
bao write auth/jwt/role/devstack-mcp - >/dev/null <<JSON
{"role_type": "jwt", "user_claim": "sub", "bound_audiences": ["openbao"], "bound_claims_type": "glob",
 "bound_claims": {"sub": "spiffe://lab/*"}, "token_policies": ["devstack-mcp"], "token_ttl": "5m"}
JSON
# one role for all (the configuration holds one), one secret for each
# identity. OpenBao refuses a "/" in a value put in a policy path, so the
# template names the last segment only.
bao policy write devstack-mcp - >/dev/null <<'HCL'
path "secret/data/devstack-mcp/user/{{identity.entity.metadata.user}}" {
  capabilities = ["read"]
}
path "secret/data/devstack-mcp/service/{{identity.entity.metadata.service}}" {
  capabilities = ["read"]
}
HCL
accessor="$(bao auth list -format=json | jq -r '."jwt/".accessor')"
for path in user/alice user/bob service/devstack-mcp; do
	entity="$(bao write -format=json identity/entity name="${path//\//-}" metadata="${path%%/*}=${path#*/}" | jq -r .data.id)"
	bao write identity/entity-alias name="spiffe://lab/$path" canonical_id="$entity" mount_accessor="$accessor" >/dev/null
done
echo "ok: OpenBao is up"
