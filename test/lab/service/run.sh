#!/usr/bin/env bash
# SV-1, SV-3, SV-4 and SV-6 of .specs/devstack-mcp-server-service.md, run as
# root in the lab VM on the files "lab.sh service" copied beside this script.
# It installs what the package would, and removes it at the end.
set -euo pipefail
cd "$(dirname "$0")"

fail() {
	echo "FAIL: $*" >&2
	journalctl --no-pager -n 40 -u 'devstack-mcp@*' >&2 || true
	exit 1
}
pass() { echo "ok: $*"; }

remove() {
	systemctl disable --now devstack-mcp.socket 2>/dev/null || true
	systemctl stop 'devstack-mcp@*' 2>/dev/null || true
	rm -rf /usr/lib/systemd/system/devstack-mcp.socket /usr/lib/systemd/system/devstack-mcp@.service \
		/etc/systemd/system/devstack-mcp@.service.d /etc/devstack-mcp-server /var/lib/devstack-mcp-server \
		/usr/bin/devstack-mcp-server
	for user in svc-in svc-in2 svc-out devstack-mcp; do userdel -r "$user" 2>/dev/null || true; done
	groupdel devstack-mcp-users 2>/dev/null || true
	groupdel devstack-mcp 2>/dev/null || true
	systemctl daemon-reload
}
[[ ! -e /etc/devstack-mcp-server ]] || fail "a devstack-mcp-server is already installed here"
trap remove EXIT

install -m 0755 devstack-mcp-server /usr/bin/devstack-mcp-server
install -m 0644 devstack-mcp.socket devstack-mcp@.service /usr/lib/systemd/system/
sh postinstall.sh
install -o root -g devstack-mcp -m 0640 config.yaml /etc/devstack-mcp-server/config.yaml
install -o root -g root -m 0600 clouds.yaml /etc/devstack-mcp-server/clouds.yaml
install -o root -g root -m 0644 ca.pem /etc/devstack-mcp-server/ca.pem
mkdir -p /etc/systemd/system/devstack-mcp@.service.d
printf '[Service]\nLoadCredential=clouds.yaml:/etc/devstack-mcp-server/clouds.yaml\n' \
	>/etc/systemd/system/devstack-mcp@.service.d/credentials.conf
useradd -m svc-in
useradd -m svc-out
useradd -m svc-in2
usermod -aG devstack-mcp-users svc-in
usermod -aG devstack-mcp-users svc-in2
systemctl daemon-reload
systemctl enable --now devstack-mcp.socket
install -m 0644 client.py /tmp/devstack-mcp-client.py
client() { sudo -u "$1" python3 /tmp/devstack-mcp-client.py "${@:2}"; }

key="$(ssh-keygen -q -t ed25519 -N '' -f ./id <<<y >/dev/null && cat id.pub)"
name="mcp-svc-$$"
out="$(client svc-in \
	create_server "{\"name\":\"$name\",\"key\":{\"import\":{\"name\":\"$name\",\"public_key\":\"$key\"}}}" \
	create_server "{\"name\":\"$name-g\",\"key\":{\"generate\":{\"name\":\"g\"}}}" \
	import_keypair '{"name":"p","public_key_path":"/etc/passwd"}' \
	delete_server "{\"server\":\"$name\",\"confirm_name\":\"$name\",\"delete_keypair\":true}")" || fail "SV-1: the session: $out"
echo "$out" | cut -c1-300
line() { sed -n "$1p" <<<"$out"; }
jq -e 'index("create_server") and (index("create_keypair") | not)' <<<"$(line 1)" >/dev/null || fail "SV-3: the tools"
jq -e '.error == false' <<<"$(line 2)" >/dev/null || fail "SV-6: create_server"
jq -e '.error and (.text | contains("service"))' <<<"$(line 3)" >/dev/null || fail "SV-3: key.generate"
jq -e '.error and (.text | contains("service"))' <<<"$(line 4)" >/dev/null || fail "SV-3: public_key_path"
jq -e '.error == false' <<<"$(line 5)" >/dev/null || fail "SV-6: delete_server"
pass "SV-1, SV-3, SV-6: a member of devstack-mcp-users creates and deletes a VM"

# OW-10: a second member of the group cannot change the first one's VM
own="mcp-own-$$"
out="$(client svc-in create_server "{\"name\":\"$own\",\"key\":{\"import\":{\"name\":\"$own\",\"public_key\":\"$key\"}}}")" || fail "OW-10: create_server: $out"
foreign="$(client svc-in2 delete_server "{\"server\":\"$own\",\"confirm_name\":\"$own\"}")" || fail "OW-10: the session: $foreign"
jq -se 'map(select(type == "object" and has("tool"))) | .[0].error == true and (.[0].text | contains("not_owner"))' <<<"$foreign" >/dev/null || fail "OW-10: svc-in2 deleted or was refused otherwise: $foreign"
client svc-in delete_server "{\"server\":\"$own\",\"confirm_name\":\"$own\",\"delete_keypair\":true}" >/dev/null || fail "OW-10: the owner could not delete"
pass "OW-10: another member is refused (not_owner), the owner deletes"

jq -se --argjson uid "$(id -u svc-in)" 'length >= 2 and all(.caller_uid == $uid)' \
	/var/lib/devstack-mcp-server/.local/state/devstack-mcp-server/audit.jsonl >/dev/null || fail "SV-4: caller_uid"
pass "SV-4: the audit names the caller"

if client svc-out 2>/dev/null; then fail "SV-6: a user outside the group connected"; fi
pass "SV-6: a user outside the group cannot connect"

client svc-in --hold 20 >/dev/null &
first=$!
client svc-in --hold 20 >/dev/null &
second=$!
sleep 5
mapfile -t pids < <(pgrep -u devstack-mcp -f 'serve --service')
((${#pids[@]} == 2)) || fail "SV-1: ${#pids[@]} servers for two callers"
pass "SV-1: two callers, two servers"
pid="${pids[0]}"
credential="$(systemctl list-units --plain --no-legend 'devstack-mcp@*' | awk 'NR == 1 { print $1 }')"
credential="/run/credentials/$credential/clouds.yaml"
test -e "$credential" || fail "no credential at $credential"
for user in svc-in svc-out; do
	for secret in /etc/devstack-mcp-server/clouds.yaml "$credential" "/proc/$pid/environ" "/proc/$pid/mem"; do
		if sudo -u "$user" head -c 1 "$secret" >/dev/null 2>&1; then fail "SV-6: $user reads $secret"; fi
	done
done
wait "$first" "$second" || fail "SV-1: a held session failed"
pass "SV-6: neither user reads the credential, the memory or the environment of the server"

# the binary run directly is the set-group-ID one: it must get nothing
if direct="$(sudo -u svc-in devstack-mcp-server serve </dev/null 2>&1)"; then fail "SV-6: serve ran as svc-in"; fi
grep -q -- '--service' <<<"$direct" || fail "SV-6: unexpected refusal: $direct"
pass "SV-6: the binary run directly by a user gets no credential"
