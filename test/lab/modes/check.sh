#!/usr/bin/env bash
# Run as root in the client VM.
#   check.sh 1|2|3|4         configure that mode and check it (MD-1 to MD-4)
#   check.sh audit N NAME    the audit of mode N shows NAME created and deleted
#   check.sh removal         remove the package (MD-0)
set -euo pipefail
cd /root/modes
export BAO_ADDR=https://127.0.0.1:8200 BAO_CACERT=/root/modes/ca.pem
BAO_TOKEN="$(jq -r .root_token init.json)"
export BAO_TOKEN
devstack="$(cat devstack-ip)"
socket=/run/spire/agent/public/api.sock
failed=0

pass() { echo "ok: $*"; }
bad() { echo "FAIL: $*"; failed=1; }
die() { echo "FAIL: $*"; exit 1; }
# check "what" command...: passes when the command does
check() { local what="$1"; shift; if "$@" >/dev/null 2>&1; then pass "$what"; else bad "$what"; fi; }
refuse() { local what="$1"; shift; if "$@" >/dev/null 2>&1; then bad "$what"; else pass "$what"; fi; }
as() { sudo -u "$1" -H -- "${@:2}"; }

entry() { # credential file -> a cloud entry
	jq -n --slurpfile c "$1" --arg url "https://$devstack/identity/v3" \
		'{auth_type: "v3applicationcredential", region_name: "RegionOne", interface: "public",
		  auth: {auth_url: $url, application_credential_id: $c[0].id, application_credential_secret: $c[0].secret}}'
}
clouds() { # credential file, CA path -> clouds.yaml (JSON is YAML)
	entry "$1" | jq --arg ca "$2" '{clouds: {lab: (. + {cacert: $ca, identity_api_version: 3})}}'
}

server() { /opt/spire/bin/spire-server "$@" -socketPath /run/spire-server.sock; }
no_entries() {
	local id
	for id in $(server entry show -output json | jq -r '.entries[]?.id'); do
		server entry delete -entryID "$id" >/dev/null
	done
}
register() { # SPIFFE path, selectors...
	local path="$1" args=() s parent
	shift
	for s in "$@"; do args+=(-selector "$s"); done
	# the agent's own ID: an alias would be one more entry to keep
	parent="$(server agent list -output json | jq -r '.agents[0].id | "spiffe://\(.trust_domain)\(.path)"')"
	server entry create -parentID "$parent" -spiffeID "spiffe://lab/$path" "${args[@]}" >/dev/null
}

clean() {
	systemctl disable --now devstack-mcp.socket >/dev/null 2>&1 || true
	systemctl stop 'devstack-mcp@*' 2>/dev/null || true
	rm -rf /etc/devstack-mcp-server/{config.yaml,clouds.yaml,devstack-ca.pem,openbao-ca.pem} /etc/systemd/system/devstack-mcp@.service.d
	rm -rf /home/{alice,bob}/.config /home/{alice,bob}/copy
	systemctl daemon-reload
	no_entries
}

system_config() { # extra lines on standard input
	install -o root -g root -m 0644 /opt/modes/devstack-ca.pem /opt/modes/openbao-ca.pem /etc/devstack-mcp-server/
	{ cat policy.yaml; cat; } >config.tmp
	install -o root -g devstack-mcp -m 0640 config.tmp /etc/devstack-mcp-server/config.yaml
	rm config.tmp
}
vault_config() {
	system_config <<YAML
credentials:
  source: vault
  vault:
    address: https://127.0.0.1:8200
    ca_file: /etc/devstack-mcp-server/openbao-ca.pem
    role: devstack-mcp
    cloud_ca_file: /etc/devstack-mcp-server/devstack-ca.pem
YAML
}

# vm_cycle USER serve|connect: creates and deletes a VM as USER.
vm_cycle() {
	local user="$1" flag=() name="mcp-$1-$RANDOM" out
	[[ "$2" == serve ]] && flag=(--serve)
	out="$(as "$user" python3 /opt/modes/client.py "${flag[@]}" \
		create_server "{\"name\":\"$name\",\"key\":{\"import\":{\"name\":\"$name\",\"public_key\":\"$(cat /opt/modes/key.pub)\"}}}" \
		delete_server "{\"server\":\"$name\",\"confirm_name\":\"$name\",\"delete_keypair\":true}")" || { echo "$out"; return 1; }
	jq -se 'map(select(type == "object")) | length == 2 and all(.error == false)' <<<"$out" >/dev/null || {
		cut -c1-400 <<<"$out"
		return 1
	}
}

# foreign_delete USER OTHER serve|connect: USER makes a VM, OTHER may not delete
# it (OW-10, OW-11), and USER may.
foreign_delete() {
	local user="$1" other="$2" flag=() name="mcp-own-$RANDOM" out ok=0
	[[ "$3" == serve ]] && flag=(--serve)
	as "$user" python3 /opt/modes/client.py "${flag[@]}" \
		create_server "{\"name\":\"$name\",\"key\":{\"import\":{\"name\":\"$name\",\"public_key\":\"$(cat /opt/modes/key.pub)\"}}}" >/dev/null || return 1
	out="$(as "$other" python3 /opt/modes/client.py "${flag[@]}" delete_server "{\"server\":\"$name\",\"confirm_name\":\"$name\"}")" || true
	jq -se 'map(select(type == "object" and has("tool"))) | length == 1 and .[0].error == true and (.[0].text | contains("not_owner"))' <<<"$out" >/dev/null || {
		cut -c1-400 <<<"$out"
		ok=1
	}
	as "$user" python3 /opt/modes/client.py "${flag[@]}" \
		delete_server "{\"server\":\"$name\",\"confirm_name\":\"$name\",\"delete_keypair\":true}" >/dev/null || return 1
	return "$ok"
}

# wait_identity USER: SPIRE takes some seconds to learn a new entry.
wait_identity() {
	local _
	for _ in $(seq 30); do
		as "$1" devstack-mcp-server cloud check >/dev/null 2>&1 && return 0
		sleep 2
	done
	as "$1" devstack-mcp-server cloud check 2>&1 | tail -8
	return 1
}

# unreadable USER PID FILE...: USER reads neither the files nor the process.
unreadable() {
	local user="$1" pid="$2" secret
	shift 2
	# the control: the same test succeeds on a process of the user's own
	check "control: $user opens the memory of an own process" as "$user" bash -c 'exec 3</proc/self/mem'
	# opening is where the kernel checks: reading mem at offset 0 fails for anybody
	for secret in "$@" "/proc/$pid/environ" "/proc/$pid/mem" "/proc/$pid/maps"; do
		refuse "$user cannot open $secret" as "$user" bash -c 'exec 3<"$1"' _ "$secret"
	done
	# MD-7: Yama off, so that only the server's own protection is left
	local own
	sysctl -qw kernel.yama.ptrace_scope=0
	as "$user" sleep 30 &
	sleep 1
	own="$(pgrep -n -u "$user" -x sleep)"
	check "control: $user attaches gdb to an own process" attaches "$user" "$own"
	check "control: $user attaches strace to an own process" bash -c 'out="$(sudo -u "$1" timeout -s INT 3 strace -p "$2" 2>&1)"; grep -q attached <<<"$out"' _ "$user" "$own"
	kill "$own" 2>/dev/null || true
	refuse "$user cannot attach gdb to the server" attaches "$user" "$pid"
	refuse "$user cannot attach strace to the server" as "$user" timeout 5 strace -p "$pid" -o /dev/null
	sysctl -qw kernel.yama.ptrace_scope=1
}
# attaches USER PID: whether gdb, run by USER, gets hold of the process.
attaches() {
	local out
	out="$(as "$1" timeout 30 gdb -nx --batch -p "$2" -ex 'info inferiors' 2>&1 || true)"
	! grep -q 'Operation not permitted\|Could not attach' <<<"$out" && grep -q "process $2" <<<"$out"
}

# says TEXT command...: whether the output of the command holds TEXT.
says() {
	local text="$1" out
	shift
	out="$("$@" 2>&1 || true)"
	grep -q -- "$text" <<<"$out" || { tail -5 <<<"$out" | sed 's/^/        /'; return 1; }
}

# MD-6: root gives alice the group, so that the configuration is readable and
# only SPIRE is left to refuse. $1 is alice's effective group.
isolated() {
	local gdb=(gdb -nx --batch -ex run --args) refused='no identity issued'
	local with=(setpriv --reuid=alice --regid=devstack-mcp --init-groups)
	# the group is supplementary only: alice's effective group stays her own
	local without=(setpriv --reuid=alice --regid=alice --groups=devstack-mcp)
	local server=(/usr/bin/devstack-mcp-server cloud check)

	check "control: set-group-ID gives the identity" says 'secret read *: ok' "${without[@]}" "${server[@]}"
	check "MD-6: a copy with the right user and group: SPIRE refuses (unix:path)" says "$refused" "${with[@]}" /home/alice/copy cloud check
	check "MD-6: the binary without the effective group: SPIRE refuses (unix:gid)" says "$refused" "${without[@]}" --no-new-privs "${server[@]}"
	check "MD-6: under strace: SPIRE refuses" says "$refused" "${without[@]}" strace -f -o /dev/null "${server[@]}"
	check "MD-6: under gdb: SPIRE refuses" says "$refused" "${without[@]}" "${gdb[@]}" "${server[@]}"
	check "control: gdb runs a program of alice's" says 'exited normally' as alice "${gdb[@]}" /bin/true
}

mode1() {
	local user
	for user in alice bob; do
		as "$user" mkdir -p -m 0700 "/home/$user/.config/openstack" "/home/$user/.config/devstack-mcp-server"
		clouds "$user.json" /opt/modes/devstack-ca.pem | as "$user" sh -c 'umask 077; cat >~/.config/openstack/clouds.yaml'
		as "$user" sh -c 'umask 077; cat >~/.config/devstack-mcp-server/config.yaml' <policy.yaml
		check "MD-1: $user creates and deletes a VM" vm_cycle "$user" serve
	done
	check "OW-11: bob cannot delete alice's VM, alice can" foreign_delete alice bob serve
	refuse "MD-1: alice cannot read bob's file" as alice cat /home/bob/.config/openstack/clouds.yaml
	refuse "MD-1: bob cannot read alice's file" as bob cat /home/alice/.config/openstack/clouds.yaml
}

mode2() {
	local user gid pid
	gid="$(getent group devstack-mcp | cut -d: -f3)"
	for user in alice bob; do
		entry "$user.json" | bao kv put "secret/devstack-mcp/user/$user" - >/dev/null
		register "user/$user" "unix:uid:$(id -u "$user")" "unix:gid:$gid" "unix:path:/usr/bin/devstack-mcp-server"
	done
	vault_config
	for user in alice bob; do
		check "MD-2: $user gets an identity (unix:gid is the effective group)" wait_identity "$user"
		local report
		report="$(as "$user" devstack-mcp-server cloud check 2>&1 || true)"
		echo "$report" | sed 's/^/        /'
		check "MD-2: $user reads the secret user/$user" bash -c 'grep -q "devstack-mcp/user/$1" <<<"$2" && grep -q "secret read *: ok" <<<"$2"' _ "$user" "$report"
		check "MD-2: $user creates and deletes a VM" vm_cycle "$user" serve
	done

	refuse "MD-2: spire-agent run by alice gets no identity" as alice /opt/spire/bin/spire-agent api fetch jwt -audience openbao -socketPath "$socket"
	as alice cp /usr/bin/devstack-mcp-server /home/alice/copy
	refuse "MD-2: a copy of the binary gets nothing" as alice /home/alice/copy cloud check
	refuse "MD-2: the binary under strace gets nothing" as alice strace -f -o /dev/null devstack-mcp-server cloud check
	check "MD-2: the binary under gdb cannot read the configuration" says 'permission denied' as alice gdb -nx --batch -ex run --args /usr/bin/devstack-mcp-server cloud check
	isolated
	refuse "MD-2: --config is refused" as alice devstack-mcp-server cloud check --config /home/alice/mine.yaml
	refuse "MD-2: config show is refused" as alice devstack-mcp-server config show
	refuse "MD-2: alice cannot read the configuration" as alice cat /etc/devstack-mcp-server/config.yaml

	as alice python3 /opt/modes/client.py --serve --hold 20 >/dev/null &
	local held=$!
	sleep 5
	pid="$(pgrep -u alice -f '^devstack-mcp-server serve' | head -1)"
	if [[ -n "$pid" ]]; then
		unreadable alice "$pid"
		unreadable bob "$pid"
	else
		bad "MD-2: no running server to attack"
	fi
	wait "$held" || bad "MD-2: the held session failed"

	# the OpenBao policy, with an identity bob has for any program
	register user/bob "unix:uid:$(id -u bob)"
	local jwt token code _
	for _ in $(seq 30); do
		jwt="$(as bob /opt/spire/bin/spire-agent api fetch jwt -audience openbao -socketPath "$socket" -output json 2>/dev/null |
			jq -r '.[0].svids[0].svid // empty')" && [[ -n "$jwt" ]] && break
		sleep 2
	done
	token="$(jq -n --arg jwt "$jwt" '{role: "devstack-mcp", jwt: $jwt}' |
		curl -s --cacert ca.pem --data @- "$BAO_ADDR/v1/auth/jwt/login" | jq -r '.auth.client_token // empty')"
	[[ -n "$token" ]] || bad "MD-2: bob's test identity cannot log in"
	for user in bob alice; do
		code="$(curl -s -o /dev/null -w '%{http_code}' --cacert ca.pem -H @- "$BAO_ADDR/v1/secret/data/devstack-mcp/user/$user" <<<"X-Vault-Token: $token")"
		case "$user:$code" in
		bob:200) pass "MD-2: bob's token reads bob's secret" ;;
		alice:403) pass "MD-2: bob's token cannot read alice's secret" ;;
		*) bad "MD-2: bob's token on $user's secret answered $code" ;;
		esac
	done
}

service_up() {
	systemctl daemon-reload
	systemctl enable --quiet --now devstack-mcp.socket
}
service_checks() { # MD-x, extra secret files...
	local id="$1" out pid first
	usermod -aG devstack-mcp-users alice
	gpasswd -d bob devstack-mcp-users >/dev/null 2>&1 || true
	check "$id: alice creates and deletes a VM" vm_cycle alice connect
	refuse "$id: bob, outside the group, cannot connect" as bob python3 /opt/modes/client.py
	out="$(as alice python3 /opt/modes/client.py import_keypair '{"name":"p","public_key_path":"/etc/passwd"}' || true)"
	check "$id: public_key_path is refused" grep -q 'runs as a service' <<<"$out"
	as alice python3 /opt/modes/client.py --hold 20 >/dev/null &
	first=$!
	sleep 5
	pid="$(pgrep -u devstack-mcp -f 'serve --service' | head -1)"
	if [[ -n "$pid" ]]; then
		unreadable alice "$pid" "${@:2}"
		unreadable bob "$pid" "${@:2}"
	else
		bad "$id: no running server to attack"
	fi
	wait "$first" || bad "$id: the held session failed"
	refuse "$id: the binary run by alice gets nothing" as alice devstack-mcp-server cloud check
}

mode3() {
	clouds service.json /etc/devstack-mcp-server/devstack-ca.pem >clouds.tmp
	system_config <<<'clouds_file: $CREDENTIALS_DIRECTORY/clouds.yaml'
	install -o root -g root -m 0600 clouds.tmp /etc/devstack-mcp-server/clouds.yaml
	rm clouds.tmp
	mkdir -p /etc/systemd/system/devstack-mcp@.service.d
	printf '[Service]\nLoadCredential=clouds.yaml:/etc/devstack-mcp-server/clouds.yaml\n' >/etc/systemd/system/devstack-mcp@.service.d/credentials.conf
	service_up
	service_checks MD-3 /etc/devstack-mcp-server/clouds.yaml
}

# delete_credential FILE: as the lab's user, revoke an application credential.
delete_credential() {
	python3 - "$1" "$devstack" <<'PY'
import json, ssl, sys, urllib.request
credential, tenant = json.load(open(sys.argv[1])), json.load(open("tenant.json"))
base = f"https://{sys.argv[2]}/identity/v3"
context = ssl.create_default_context(cafile="/opt/modes/devstack-ca.pem")
body = {"auth": {"identity": {"methods": ["password"], "password": {"user": {
    "name": tenant["user"], "domain": {"id": "default"}, "password": tenant["password"]}}}}}
answer = urllib.request.urlopen(urllib.request.Request(base + "/auth/tokens", json.dumps(body).encode(), {"Content-Type": "application/json"}), context=context)
token, user = answer.headers["X-Subject-Token"], json.load(answer)["token"]["user"]["id"]
urllib.request.urlopen(urllib.request.Request(f"{base}/users/{user}/application_credentials/{credential['id']}", method="DELETE", headers={"X-Auth-Token": token}), context=context)
PY
}

mode4() {
	entry service.json | bao kv put secret/devstack-mcp/service/devstack-mcp - >/dev/null
	register service/devstack-mcp "unix:uid:$(id -u devstack-mcp)" "unix:path:/usr/bin/devstack-mcp-server"
	vault_config
	service_up
	sleep 10 # the agent learns the entry
	service_checks MD-4
	refuse "MD-4: spire-agent run by alice gets no identity" as alice /opt/spire/bin/spire-agent api fetch jwt -audience openbao -socketPath "$socket"

	# rotation: the credential in use is revoked and the secret replaced,
	# while a session stays open
	local go=/tmp/modes-rotated session _
	rm -f "$go" rotation.out
	as alice python3 /opt/modes/client.py get_quota '{}' wait "$go" get_quota '{}' >rotation.out &
	session=$!
	for _ in $(seq 60); do grep -q waiting rotation.out 2>/dev/null && break; sleep 1; done
	entry rotated.json | bao kv put secret/devstack-mcp/service/devstack-mcp - >/dev/null
	delete_credential service.json
	touch "$go"
	wait "$session" || true
	rm -f "$go"
	if jq -se '[.[] | select(type == "object" and has("tool"))] | length == 2 and all(.error == false)' rotation.out >/dev/null; then
		pass "MD-4: a rotated secret is picked up without restart"
	else
		bad "MD-4: after the rotation"
		cut -c1-400 rotation.out
		journalctl --no-pager -n 15 -u 'devstack-mcp@*'
	fi
}

audit() { # mode, name
	local file
	case "$1" in
	1 | 2) file=/home/alice/.local/state/devstack-mcp-server/audit.jsonl ;;
	*) file=/var/lib/devstack-mcp-server/.local/state/devstack-mcp-server/audit.jsonl ;;
	esac
	check "MD-5: mode $1: the agent created and deleted $2" jq -se --arg name "$2" \
		'map(select(.outcome == "ok" and (tostring | contains($name)))) | map(.tool) | contains(["create_server", "delete_server"])' "$file"
}

case "${1:-}" in
1 | 2 | 3 | 4)
	clean
	"mode$1"
	;;
audit) audit "$2" "$3" ;;
removal)
	# as after mode 3 or 4: the socket enabled
	systemctl enable --quiet --now devstack-mcp.socket
	apt-get -qq install -y --reinstall ./devstack-mcp-server.deb >/dev/null
	check "MD-0: after a reinstall the socket still listens" systemctl is-active devstack-mcp.socket
	check "MD-0: after a reinstall the socket is still enabled" systemctl is-enabled devstack-mcp.socket
	apt-get -qq remove -y devstack-mcp-server >/dev/null
	refuse "MD-0: after removal the socket does not listen" systemctl is-active devstack-mcp.socket
	refuse "MD-0: after removal the socket is not enabled" test -e /etc/systemd/system/sockets.target.wants/devstack-mcp.socket
	refuse "MD-0: after removal no socket file is left" test -S /run/devstack-mcp-server/mcp.sock
	;;
*) die "usage: check.sh 1|2|3|4 | audit N NAME | removal" ;;
esac
exit "$failed"
