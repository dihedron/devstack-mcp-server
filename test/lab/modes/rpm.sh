#!/usr/bin/env bash
# MD-8, run as root in the AlmaLinux VM beside the files "lab.sh modes rpm"
# copied: the .rpm, the service of mode 3 under SELinux, reinstall and removal.
# usage: rpm.sh DEVSTACK_IP
set -euo pipefail
cd "$(dirname "$0")"
devstack="$1"
failed=0
pass() { echo "ok: $*"; }
bad() { echo "FAIL: $*"; failed=1; }
check() { local what="$1"; shift; if "$@" >/dev/null 2>&1; then pass "$what"; else bad "$what"; fi; }
refuse() { local what="$1"; shift; if "$@" >/dev/null 2>&1; then bad "$what"; else pass "$what"; fi; }
enabled=/etc/systemd/system/sockets.target.wants/devstack-mcp.socket

[[ "$(getenforce)" == Enforcing ]] && pass "MD-8: SELinux is enforcing" || bad "MD-8: SELinux is $(getenforce)"
dnf remove -q -y devstack-mcp-server >/dev/null 2>&1 || true # a rerun
dnf install -q -y --nogpgcheck ./devstack-mcp-server.rpm >/dev/null
check "MD-8: groups" getent group devstack-mcp devstack-mcp-users
check "MD-8: user" getent passwd devstack-mcp
check "MD-8: the binary is set-group-ID" test "$(stat -c '%a %U:%G' /usr/bin/devstack-mcp-server)" = "2755 root:devstack-mcp"
refuse "MD-8: the socket is shipped disabled" test -e "$enabled"

jq_free_clouds() {
	python3 - "$devstack" <<'PY'
import json, sys
c = json.load(open("service.json"))
print(json.dumps({"clouds": {"lab": {"auth_type": "v3applicationcredential", "region_name": "RegionOne", "interface": "public",
    "identity_api_version": 3, "cacert": "/etc/devstack-mcp-server/devstack-ca.pem",
    "auth": {"auth_url": f"https://{sys.argv[1]}/identity/v3", "application_credential_id": c["id"], "application_credential_secret": c["secret"]}}}}))
PY
}
install -m 0644 devstack-ca.pem /etc/devstack-mcp-server/devstack-ca.pem
{ cat policy.yaml; echo 'clouds_file: $CREDENTIALS_DIRECTORY/clouds.yaml'; } >config.tmp
install -o root -g devstack-mcp -m 0640 config.tmp /etc/devstack-mcp-server/config.yaml
(umask 077 && jq_free_clouds >clouds.tmp)
install -o root -g root -m 0600 clouds.tmp /etc/devstack-mcp-server/clouds.yaml
rm -f clouds.tmp config.tmp service.json
mkdir -p /etc/systemd/system/devstack-mcp@.service.d
printf '[Service]\nLoadCredential=clouds.yaml:/etc/devstack-mcp-server/clouds.yaml\n' >/etc/systemd/system/devstack-mcp@.service.d/credentials.conf
id alice >/dev/null 2>&1 || useradd -m alice
usermod -aG devstack-mcp-users alice
install -d -m 0755 /opt/modes
install -m 0644 client.py id_ed25519.pub /opt/modes/
systemctl daemon-reload
systemctl enable --quiet --now devstack-mcp.socket

name="mcp-rpm-$RANDOM"
out="$(sudo -u alice -H python3 /opt/modes/client.py \
	create_server "{\"name\":\"$name\",\"key\":{\"import\":{\"name\":\"$name\",\"public_key\":\"$(cat /opt/modes/id_ed25519.pub)\"}}}" \
	delete_server "{\"server\":\"$name\",\"confirm_name\":\"$name\",\"delete_keypair\":true}" || true)"
if [[ "$(grep -c '"error": false' <<<"$out")" == 2 ]]; then
	pass "MD-8: the service creates and deletes a VM"
else
	bad "MD-8: the service"
	cut -c1-300 <<<"$out"
	journalctl --no-pager -n 20 -u 'devstack-mcp@*'
fi
refuse "MD-8: alice cannot read the credential" sudo -u alice cat /etc/devstack-mcp-server/clouds.yaml

dnf reinstall -q -y --nogpgcheck ./devstack-mcp-server.rpm >/dev/null
check "MD-8: after a reinstall the socket still listens" systemctl is-active devstack-mcp.socket
check "MD-8: after a reinstall the socket is still enabled" test -e "$enabled"
dnf remove -q -y devstack-mcp-server >/dev/null
refuse "MD-8: after removal the socket does not listen" systemctl is-active devstack-mcp.socket
refuse "MD-8: after removal the socket is not enabled" test -e "$enabled"
refuse "MD-8: after removal no socket file is left" test -S /run/devstack-mcp-server/mcp.sock

denials="$(ausearch -m avc -ts boot 2>/dev/null | grep -i 'devstack\|mcp' || true)"
[[ -z "$denials" ]] && pass "MD-8: no SELinux denial names the server" || { bad "MD-8: SELinux denials"; tail -5 <<<"$denials"; }
rm -rf /etc/devstack-mcp-server
exit "$failed"
