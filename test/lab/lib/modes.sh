# shellcheck shell=bash
# "lab.sh modes": the four installation modes on a VM of their own, installed
# from the package, with SPIRE and OpenBao
# (.specs/devstack-mcp-server-lab-modes.md).

readonly MODES_SPIRE_VERSION=1.15.5
readonly MODES_SPIRE_SHA256=f0d1740504fc95e49860ea22dcbe878ebbfee4c9bb077c6a586ed66b9c82a62e
readonly MODES_BAO_VERSION=2.7.1
readonly MODES_BAO_SHA256=aa5dd78f590a89256dffae7c7f8664b11e4380478da86454d8030020f6af0add
readonly MODES_DIR=/root/modes

modes_scp() { scp -q "${SSH_OPTS[@]}" "$@"; }
modes_root() { vm_ssh client "sudo bash $MODES_DIR/$1 $(printf '%q ' "${@:2}")" </dev/null; }

ensure_modes_vm() {
	local vm="$1" mac ip
	mac="$(vm_mac "$vm")" ip="$(vm_ip "$vm")"
	if ! vsh net-dumpxml "$LAB_NETWORK" | grep -q "$mac"; then
		vsh net-update "$LAB_NETWORK" add ip-dhcp-host "<host mac='$mac' name='$vm' ip='$ip'/>" --live --config >/dev/null
	fi
	# a VM made anew has a new host key
	vsh dominfo "$(vm_domain "$vm")" >/dev/null 2>&1 || ssh-keygen -q -f "$LAB_STATE_DIR/known_hosts" -R "$ip" >/dev/null 2>&1 || true
	ensure_vm "$vm"
	wait_for_vm "$vm"
}

# the secrets of the run: an application credential for each identity
modes_credentials() {
	local dir="$LAB_STATE_DIR/modes" name
	(umask 077 && mkdir -p "$dir")
	for name in alice bob service rotated; do
		tenant_openstack application credential delete "modes-$name" >/dev/null 2>&1 || true
		(umask 077 && tenant_openstack application credential create "modes-$name" -f json |
			jq 'with_entries(.key |= ascii_downcase) | {id, secret}' >"$dir/$name.json")
		jq -e '.id and .secret' "$dir/$name.json" >/dev/null || die "no application credential for $name"
	done
	(umask 077 && jq -n --arg password "$(user_password "$TENANT_USER")" --arg user "$TENANT_USER" \
		'{user: $user, password: $password}' >"$dir/tenant.json")
}

modes_up() {
	local spire bao stage="$LAB_STATE_DIR/modes"
	section "VM"
	ensure_modes_vm client
	section "Downloads"
	spire="$(fetch "https://github.com/spiffe/spire/releases/download/v$MODES_SPIRE_VERSION/spire-$MODES_SPIRE_VERSION-linux-amd64-musl.tar.gz" "$MODES_SPIRE_SHA256")"
	bao="$(fetch "https://github.com/openbao/openbao/releases/download/v$MODES_BAO_VERSION/openbao_${MODES_BAO_VERSION}_linux_amd64.deb" "$MODES_BAO_SHA256")"
	section "Package"
	(cd "$REPO_DIR" && make snapshot >"$LAB_STATE_DIR/snapshot-build.log" 2>&1) || die "make snapshot failed: $LAB_STATE_DIR/snapshot-build.log"
	local debs=("$REPO_DIR"/dist/*linux_amd64.deb)
	[[ -f "${debs[0]}" ]] || debs=("$REPO_DIR"/dist/*amd64*.deb)
	[[ -f "${debs[0]}" ]] || die "no amd64 .deb in dist/"
	section "Credentials"
	modes_credentials
	sed -e '/^clouds_file:/d' -e '/key_directory:/d' -e '/^audit:/,$d' "$LAB_STATE_DIR/devstack-mcp-server.yaml" >"$stage/policy.yaml"
	section "Copy"
	vm_ssh client "sudo rm -rf $MODES_DIR /tmp/modes && mkdir -m 0700 /tmp/modes"
	modes_scp "$spire" "$LAB_USER@$(vm_ip client):/tmp/modes/spire.tar.gz"
	modes_scp "$bao" "$LAB_USER@$(vm_ip client):/tmp/modes/openbao.deb"
	modes_scp "${debs[0]}" "$LAB_USER@$(vm_ip client):/tmp/modes/devstack-mcp-server.deb"
	modes_scp "$stage"/{alice,bob,service,rotated,tenant}.json "$stage/policy.yaml" "$LAB_STATE_DIR/devstack-ca.pem" \
		"$LAB_DIR"/modes/{setup.sh,check.sh} "$LAB_DIR/service/client.py" "$(ssh_key).pub" "$LAB_USER@$(vm_ip client):/tmp/modes/"
	vm_ssh client "sudo mv /tmp/modes $MODES_DIR && sudo chown -R root:root $MODES_DIR && echo $(vm_ip devstack) >/tmp/devstack-ip && sudo mv /tmp/devstack-ip $MODES_DIR/"
	section "SPIRE and OpenBao"
	modes_root setup.sh
}

# modes_agent N: a fresh agent on this host, with the server of mode N as its
# only tool, over SSH as alice.
modes_agent() {
	local mode="$1" verb=serve dir="$LAB_STATE_DIR/modes/agent-$1" name="mcp-agent$1-$$" key
	((mode > 2)) && verb=connect
	rm -rf "$dir" && mkdir -p "$dir"
	key="$(cat "$(ssh_key).pub")"
	jq -n --arg verb "$verb" --arg host "alice@$(vm_ip client)" --args \
		'{mcpServers: {devstack: {command: "ssh", args: ($ARGS.positional + [$host, "devstack-mcp-server", $verb])}}}' \
		-- "${SSH_OPTS[@]}" >"$dir/mcp.json"
	(cd "$dir" && timeout 900 claude -p "Using only the devstack tools: create a VM named $name that I can log into with this public key, which you import (do not generate a key): $key
No floating IP. Then report its status and fixed IP address, delete it together with its key pair, and finish with a short report, including anything the server did not let you do." \
		--mcp-config mcp.json --strict-mcp-config --setting-sources "" --tools "" --allowedTools mcp__devstack \
		--output-format stream-json --verbose </dev/null >transcript.jsonl) || return 1
	jq -r 'select(.type == "result") | .result' "$dir/transcript.jsonl" | sed 's/^/        | /'
	modes_root check.sh audit "$mode" "$name"
}

modes_test() {
	local mode status=0
	for mode in "${@:-1 2 3 4}"; do
		# shellcheck disable=SC2086 # the default is a list
		for mode in $mode; do
			section "Mode $mode"
			modes_root check.sh "$mode" || {
				status=1
				info "mode $mode: the checks failed"
				continue
			}
			modes_agent "$mode" || {
				status=1
				info "mode $mode: the agent run failed"
			}
		done
	done
	return "$status"
}

# modes_rpm (MD-8): the .rpm on AlmaLinux with SELinux enforcing. It uses the
# credentials and the package that "modes up" made.
modes_rpm() {
	local stage="$LAB_STATE_DIR/modes" url sha image volume
	local rpms=("$REPO_DIR"/dist/*linux_amd64.rpm)
	[[ -f "${rpms[0]}" && -f "$stage/service.json" ]] || die "run lab.sh modes up first"
	url=https://repo.almalinux.org/almalinux/10/cloud/x86_64/images/AlmaLinux-10-GenericCloud-latest.x86_64.qcow2
	sha="$(published_sha256 "$url")" || die "no published checksum for $url"
	section "VM"
	image="$(fetch "$url" "$sha")"
	volume="base-alma-${sha:0:12}.qcow2"
	upload_volume "$volume" "$image"
	LAB_BASE_VOLUME="$volume" ensure_modes_vm rpm
	section "Package"
	vm_ssh rpm "rm -rf /tmp/modes && mkdir -m 0700 /tmp/modes"
	modes_credentials
	modes_scp "${rpms[0]}" "$LAB_USER@$(vm_ip rpm):/tmp/modes/devstack-mcp-server.rpm"
	modes_scp "$stage"/{service.json,policy.yaml} "$LAB_STATE_DIR/devstack-ca.pem" "$LAB_DIR/modes/rpm.sh" \
		"$LAB_DIR/service/client.py" "$(ssh_key).pub" "$LAB_USER@$(vm_ip rpm):/tmp/modes/"
	vm_ssh rpm "sudo bash /tmp/modes/rpm.sh $(vm_ip devstack)" </dev/null
}

cmd_modes() {
	local action="${1:-}"
	shift || true
	case "$action" in
	up) modes_up ;;
	test)
		modes_test "$@"
		;;
	removal) modes_root check.sh removal ;;
	rpm) modes_rpm ;;
	down)
		local vm
		for vm in client rpm; do
			vsh destroy "$(vm_domain "$vm")" >/dev/null 2>&1 || true
			vsh undefine "$(vm_domain "$vm")" --remove-all-storage >/dev/null 2>&1 || true
		done
		local name
		for name in alice bob service rotated; do
			tenant_openstack application credential delete "modes-$name" >/dev/null 2>&1 || true
		done
		rm -rf "$LAB_STATE_DIR/modes"
		;;
	*) die "usage: lab.sh modes up | test [1|2|3|4] | removal | rpm | down" ;;
	esac
}
