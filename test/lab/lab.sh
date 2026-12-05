#!/usr/bin/env bash
# The devstack-mcp-server lab: a disposable DevStack on a libvirt VM with
# nested KVM. See .specs/devstack-mcp-server-lab.md and "lab.sh help".
set -euo pipefail

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$LAB_DIR/../.." && pwd)"

# shellcheck source=lib/common.sh
source "$LAB_DIR/lib/common.sh"
# shellcheck source=lib/preflight.sh
source "$LAB_DIR/lib/preflight.sh"
# shellcheck source=lib/versions.sh
source "$LAB_DIR/lib/versions.sh"
# shellcheck source=lib/vm.sh
source "$LAB_DIR/lib/vm.sh"
# shellcheck source=lib/devstack.sh
source "$LAB_DIR/lib/devstack.sh"
# shellcheck source=lib/snapshot.sh
source "$LAB_DIR/lib/snapshot.sh"
# shellcheck source=lib/patroni.sh
source "$LAB_DIR/lib/patroni.sh"
# shellcheck source=lib/modes.sh
source "$LAB_DIR/lib/modes.sh"

usage() {
	cat <<USAGE
usage: lab.sh <command> [options]

commands:
  preflight [--no-install]  check that this machine can run the lab
  up                        build the lab (or complete a partial one)
  down                      destroy the lab: VM, network, storage, state
  status                    show the VM, the versions and DevStack
  ssh [command]             open a shell, or run a command, on the VM
  logs [unit]               show stack.sh's log, or a systemd unit's journal
  snapshot                  save the running lab as its baseline
  reset                     return the lab to its baseline
  stop                      save the VM, memory included, and stop it
  start                     resume the VM saved by stop
  test [-run REGEX]         run the acceptance tests
  patroni up|down           preallocate, or remove, the Patroni scenario
  service                   test running as a systemd service, in the VM
  modes up|test [N]|rpm|down   the four installation modes, on a VM of their own
  help                      show this help

Settings are in lab.env, overridden by lab.local.env and by the environment.
USAGE
}

require_state() {
	[[ -f "$(env_file)" ]] || die "no lab here: run lab.sh up first"
}

# resolve_versions: records in env.json what the lab uses, unless a previous
# (possibly partial) "up" already did; "down" forgets it.
resolve_versions() {
	if [[ -f "$(env_file)" ]]; then
		info "reusing the versions resolved at the first up (lab.sh status)"
		return
	fi
	section "Versions"
	local branch url sha
	branch="$(resolve_devstack_branch)"
	url="$(ubuntu_image_url)"
	sha="${LAB_UBUNTU_IMAGE_SHA256:-$(published_sha256 "$url")}" ||
		die "no published checksum for $url: set LAB_UBUNTU_IMAGE_SHA256"
	jq -n --arg branch "$branch" --arg url "$url" --arg sha "$sha" --arg ip "$(vm_ip devstack)" \
		--arg user "$LAB_USER" --arg key "$(ssh_key)" \
		'{versions: {devstack_branch: $branch}, image: {url: $url, sha256: $sha},
		  devstack: {ip: $ip}, ssh: {user: $user, key: $key}}' >"$(env_file)"
	info "DevStack $branch, Ubuntu $LAB_UBUNTU_RELEASE"
}

cmd_up() {
	run_preflight || die "the preflight failed: fix the failures above and run lab.sh up again"
	mkdir -p "$LAB_STATE_DIR"
	chmod 0700 "$LAB_STATE_DIR"
	ensure_ssh_key
	resolve_versions

	if lab_saved; then
		section "Start"
		lab_start
	fi

	section "VM"
	ensure_pool
	ensure_base_image
	ensure_network
	ensure_vm devstack
	wait_for_vm devstack

	section "DevStack"
	devstack_up
	devstack_configure
	devstack_smoke

	if ! all_snapshots_exist; then
		section "Snapshot"
		LAB_ASSUME_YES=1 lab_snapshot
	fi

	section "Done"
	info "the lab is up: lab.sh test"
}

cmd_down() {
	if ! confirm "Destroy the lab (VMs, network $LAB_NETWORK, storage pool $LAB_POOL and $LAB_STATE_DIR)?"; then
		info "nothing destroyed"
		return 1
	fi
	destroy_all
	rm -rf "$LAB_STATE_DIR"
	info "the lab is gone (the download cache in $LAB_CACHE_DIR stays)"
}

cmd_status() {
	require_state
	info "DevStack:  $(env_get '.versions.devstack_branch') $(env_get '.versions.devstack_commit // "" | .[0:12]')"
	local state
	state="$(vsh domstate "$(vm_domain devstack)" 2>/dev/null || echo absent)"
	vm_saved devstack && state="saved (lab.sh start)"
	info "VM:        $(vm_ip devstack) $state"
	if all_snapshots_exist; then
		info "snapshot:  $(env_get '.snapshot.taken')"
	else
		info "snapshot:  none (lab.sh snapshot)"
	fi
	if devstack_stacked; then
		info "stack.sh:  completed"
	else
		info "stack.sh:  not completed"
	fi
}

cmd_logs() {
	if [[ -n "${1:-}" ]]; then
		vm_ssh devstack "sudo journalctl --no-pager -n 300 -u $(printf '%q' "$1")"
	elif vm_ssh devstack "test -e $DEVSTACK_LOG"; then
		vm_ssh devstack "sudo tail -n 300 $DEVSTACK_LOG"
	else
		vm_ssh devstack "sudo tail -n 300 /var/log/cloud-init-output.log"
	fi
}

cmd_test() {
	local args=()
	if [[ "${1:-}" == -run && $# -eq 2 ]]; then
		args=(-run "$2")
	elif (($#)); then
		die "usage: lab.sh test [-run REGEX]"
	fi
	[[ -f "$LAB_STATE_DIR/clouds.yaml" ]] || die "the lab is not complete: run lab.sh up"
	cd "$REPO_DIR"
	go build -o "$LAB_STATE_DIR/devstack-mcp-server" ./cmd/devstack-mcp-server
	LAB_STATE_DIR="$LAB_STATE_DIR" go test -tags lab -count=1 -v -timeout 60m "${args[@]}" ./test/lab/acceptance
}

# cmd_service: the server as a systemd service, installed in the lab VM with
# the credential in a file, tested there and removed.
cmd_service() {
	[[ -f "$LAB_STATE_DIR/clouds.yaml" ]] || die "the lab is not complete: run lab.sh up"
	local stage dir=/tmp/devstack-mcp-service
	stage="$(mktemp -d)" # 0700: it holds the credential
	(cd "$REPO_DIR" && CGO_ENABLED=0 go build -o "$stage/devstack-mcp-server" ./cmd/devstack-mcp-server)
	cp "$REPO_DIR"/packaging/{devstack-mcp.socket,devstack-mcp@.service,postinstall.sh} "$LAB_DIR"/service/{run.sh,client.py} "$stage/"
	cp "$LAB_STATE_DIR/devstack-ca.pem" "$stage/ca.pem"
	sed 's|cacert: .*|cacert: /etc/devstack-mcp-server/ca.pem|' "$LAB_STATE_DIR/clouds.yaml" >"$stage/clouds.yaml"
	# the lab's policy, with the paths of the service
	sed -e 's|^clouds_file: .*|clouds_file: $CREDENTIALS_DIRECTORY/clouds.yaml|' -e '/key_directory:/d' -e '/^audit:/,$d' \
		"$LAB_STATE_DIR/devstack-mcp-server.yaml" >"$stage/config.yaml"
	local status=0
	tar -C "$stage" -c . | vm_ssh devstack "umask 077 && rm -rf $dir && mkdir $dir && tar -C $dir -x && sudo bash $dir/run.sh" || status=$?
	vm_ssh devstack "sudo rm -rf $dir /tmp/devstack-mcp-client.py" || true
	rm -rf "$stage"
	return "$status"
}

main() {
	local command="${1:-help}"
	shift || true
	load_settings
	load_ssh
	case "$command" in
	preflight) run_preflight "$@" ;;
	up) cmd_up ;;
	down) cmd_down ;;
	status) cmd_status ;;
	ssh)
		require_state
		require_started
		exec ssh -t "${SSH_OPTS[@]}" "$LAB_USER@$(vm_ip devstack)" "$@"
		;;
	logs)
		require_state
		require_started
		cmd_logs "$@"
		;;
	snapshot)
		require_state
		require_started
		lab_snapshot
		;;
	reset)
		require_state
		lab_reset
		# the key files of servers the reverted cloud no longer has
		rm -f "$LAB_STATE_DIR"/keys/*
		;;
	stop)
		require_state
		lab_stop
		;;
	start)
		require_state
		lab_start
		;;
	test)
		require_state
		require_started
		cmd_test "$@"
		;;
	service)
		require_state
		require_started
		cmd_service
		;;
	modes)
		require_state
		require_started
		cmd_modes "$@"
		;;
	patroni)
		require_state
		require_started
		case "${1:-}" in
		up) patroni_up ;;
		down) patroni_down ;;
		*) die "usage: lab.sh patroni up|down" ;;
		esac
		;;
	help | -h | --help) usage ;;
	*)
		usage >&2
		exit 2
		;;
	esac
}

main "$@"
