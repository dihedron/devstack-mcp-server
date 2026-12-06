# shellcheck shell=bash
# DevStack on the devstack VM: installation, the tenancy the tests use, and a
# smoke test.
readonly DEVSTACK_DIR=/opt/stack/devstack
readonly DEVSTACK_MARKER=/opt/stack/.lab-stacked
readonly DEVSTACK_UNIT=lab-stack
readonly DEVSTACK_LOG=/opt/stack/logs/stack.sh.log

devstack_password() {
	local file="$LAB_STATE_DIR/devstack-admin-password"
	[[ -f "$file" ]] || openssl rand -hex 16 >"$file"
	cat "$file"
}

devstack_stacked() { vm_ssh devstack "test -f $DEVSTACK_MARKER" 2>/dev/null; }

# devstack_up: installs DevStack and runs stack.sh, unless already done.
# no_auto_upgrades: unattended-upgrades restarts DevStack's services in the
# middle of a test (seen as 503 from Nova).
no_auto_upgrades() {
	vm_ssh devstack "sudo systemctl mask --now apt-daily.timer apt-daily-upgrade.timer apt-daily.service apt-daily-upgrade.service unattended-upgrades.service >/dev/null 2>&1 || true"
}

devstack_up() {
	no_auto_upgrades
	if devstack_stacked; then
		info "DevStack is already running"
		return
	fi
	local branch state
	branch="$(jq -r .versions.devstack_branch "$LAB_STATE_DIR/env.json")"
	state="$(vm_ssh devstack "systemctl show -p ActiveState --value $DEVSTACK_UNIT" 2>/dev/null || true)"
	case "$state" in
	active | activating) info "stack.sh is already running" ;;
	failed) die "a previous stack.sh failed (lab.sh logs); start over with lab.sh down && lab.sh up" ;;
	*)
		info "installing DevStack $branch"
		vm_ssh devstack "bash -s -- $(printf '%q ' "$branch" "$DEVSTACK_DIR")" <<'SCRIPT'
set -euo pipefail
branch="$1" dir="$2"
sudo apt-get update -q >/dev/null
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q git >/dev/null
[[ -d /tmp/devstack-bootstrap ]] || git clone -q --depth 1 -b "$branch" https://opendev.org/openstack/devstack /tmp/devstack-bootstrap
id stack >/dev/null 2>&1 || sudo /tmp/devstack-bootstrap/tools/create-stack-user.sh >/dev/null
[[ -d "$dir" ]] || sudo -u stack git clone -q -b "$branch" https://opendev.org/openstack/devstack "$dir"
SCRIPT
		devstack_local_conf | vm_ssh devstack "sudo -u stack tee $DEVSTACK_DIR/local.conf >/dev/null"
		local commit
		commit="$(vm_ssh devstack "sudo -u stack git -C $DEVSTACK_DIR rev-parse HEAD")"
		env_set ".versions.devstack_commit" "$commit"
		info "running stack.sh (10 to 30 minutes, depending on the host and the network; follow it with: lab.sh logs)"
		vm_ssh devstack "sudo systemd-run --quiet --unit=$DEVSTACK_UNIT -p User=stack -p RemainAfterExit=yes \
			-p WorkingDirectory=$DEVSTACK_DIR --setenv=HOME=/opt/stack \
			/bin/bash -c './stack.sh && touch $DEVSTACK_MARKER'"
		;;
	esac
	devstack_wait
}

devstack_local_conf() {
	local password ip
	password="$(devstack_password)"
	ip="$(vm_ip devstack)"
	cat <<CONF
[[local|localrc]]
ADMIN_PASSWORD=$password
DATABASE_PASSWORD=$password
RABBIT_PASSWORD=$password
SERVICE_PASSWORD=$password
HOST_IP=$ip
SERVICE_HOST=$ip
LIBVIRT_TYPE=kvm
LIBVIRT_CPU_MODE=host-passthrough
LOGFILE=$DEVSTACK_LOG
LOG_COLOR=False
# every API behind DevStack's TLS proxy, with its own CA
enable_service tls-proxy
# Keystone, Nova, Neutron, Glance, Placement and Cinder (DevStack's defaults)
VOLUME_BACKING_FILE_SIZE=${LAB_VOLUME_GIB}G
disable_service horizon
disable_service c-bak
disable_service tempest
disable_service dstat
CONF
}

# devstack_wait: waits for stack.sh, reporting its progress.
devstack_wait() {
	local deadline=$((SECONDS + 7200)) state last="" line
	while :; do
		state="$(vm_ssh devstack "systemctl show -p ActiveState --value $DEVSTACK_UNIT" 2>/dev/null || echo unknown)"
		if devstack_stacked; then
			info "stack.sh completed"
			return
		fi
		case "$state" in
		failed | inactive)
			vm_ssh devstack "sudo tail -n 30 $DEVSTACK_LOG" 2>/dev/null | sed 's/^/        | /'
			die "stack.sh failed on devstack (full log: lab.sh logs)"
			;;
		esac
		((SECONDS < deadline)) || die "stack.sh did not complete within 2 hours"
		line="$(vm_ssh devstack "sudo grep -E '^[0-9-]+ [0-9:.]+ \| ' $DEVSTACK_LOG.summary 2>/dev/null | tail -n1" 2>/dev/null || true)"
		if [[ -n "$line" && "$line" != "$last" ]]; then
			info "stack.sh: ${line#* | }"
			last="$line"
		fi
		sleep 30
	done
}

# devstack_openstack ARGS...: runs the openstack CLI on devstack as the admin
# user in the admin project, or as OS_LAB_USER in OS_LAB_PROJECT.
devstack_openstack() {
	local user="${OS_LAB_USER:-admin}" project="${OS_LAB_PROJECT:-admin}"
	vm_ssh devstack "cd /opt/stack && sudo -u stack bash -c $(printf '%q' "set +u; source $DEVSTACK_DIR/openrc $user $project >/dev/null 2>&1; set -u; openstack $(printf '%q ' "$@")")"
}
# user_password USER: the password the lab generated for a Keystone user.
user_password() {
	local file="$LAB_STATE_DIR/$1-password"
	[[ -f "$file" ]] || openssl rand -hex 16 >"$file"
	cat "$file"
}

# The tenancy: a project of its own, where a user with the member role only
# owns what the server and the tests make.
readonly PROJECT=mcp-lab
readonly TENANT_USER=mcp
readonly GUEST_IMAGE=lab-ubuntu
readonly GUEST_FLAVOR=lab.small
# DevStack's CA chain, which signs its TLS proxy's certificates
readonly DEVSTACK_CA=/opt/stack/data/CA/int-ca/ca-chain.pem
# DevStack's default floating range: the host's SSH reaches the guests from it
readonly FLOATING_CIDR=172.24.4.0/24

# tenant_openstack ARGS...: the openstack CLI as the tenant user.
tenant_openstack() {
	vm_ssh devstack "cd /opt/stack && sudo -u stack bash -c $(printf '%q' "set +u; source $DEVSTACK_DIR/openrc admin admin >/dev/null 2>&1; export OS_USERNAME=$TENANT_USER OS_PASSWORD=$(user_password "$TENANT_USER") OS_PROJECT_NAME=$PROJECT OS_TENANT_NAME=$PROJECT; unset OS_PROJECT_ID OS_TENANT_ID OS_USER_ID; openstack $(printf '%q ' "$@")")"
}

devstack_tenant() {
	info "creating the project $PROJECT and its member user $TENANT_USER"
	devstack_openstack project show "$PROJECT" -f value -c id >/dev/null 2>&1 ||
		devstack_openstack project create --domain Default "$PROJECT" >/dev/null
	devstack_openstack user show "$TENANT_USER" -f value -c id >/dev/null 2>&1 ||
		devstack_openstack user create --domain Default --password "$(user_password "$TENANT_USER")" "$TENANT_USER" >/dev/null
	devstack_openstack role add --user "$TENANT_USER" --project "$PROJECT" member
	env_set .openstack.project_id "$(devstack_openstack project show "$PROJECT" -f value -c id)"

	local net cidr
	tenant_openstack router show mcp-router >/dev/null 2>&1 ||
		tenant_openstack router create --external-gateway public mcp-router >/dev/null
	for net in mcp-net:10.10.0.0/24 mcp-net2:10.20.0.0/24; do
		cidr="${net#*:}" net="${net%%:*}"
		tenant_openstack network show "$net" >/dev/null 2>&1 && continue
		tenant_openstack network create "$net" >/dev/null
		tenant_openstack subnet create --network "$net" --subnet-range "$cidr" --dns-nameserver "$(lab_ip 1)" "$net-subnet" >/dev/null
		tenant_openstack router add subnet mcp-router "$net-subnet"
	done
}

# devstack_guests: the Ubuntu guest image (the same cloud image as the VM's)
# and the flavor of the guests.
devstack_guests() {
	if ! devstack_openstack image show "$GUEST_IMAGE" >/dev/null 2>&1; then
		info "uploading the $GUEST_IMAGE image to Glance"
		local path
		path="$(fetch "$(env_get .image.url)" "$(env_get .image.sha256)")"
		scp -q "${SSH_OPTS[@]}" "$path" "$LAB_USER@$(vm_ip devstack):/tmp/$GUEST_IMAGE.qcow2"
		devstack_openstack image create --public --disk-format qcow2 --container-format bare \
			--file "/tmp/$GUEST_IMAGE.qcow2" "$GUEST_IMAGE" >/dev/null
		vm_ssh devstack "rm -f /tmp/$GUEST_IMAGE.qcow2"
	fi
	devstack_openstack flavor show "$GUEST_FLAVOR" >/dev/null 2>&1 ||
		devstack_openstack flavor create --public --vcpus 1 --ram 1024 --disk 10 "$GUEST_FLAVOR" >/dev/null
	env_set .openstack.cirros_image "$(devstack_openstack image list -f value -c Name | grep -m1 -i cirros)"
	env_set .openstack.ubuntu_image "$GUEST_IMAGE"
	env_set .openstack.flavor "$GUEST_FLAVOR"
}

# devstack_client_files: what the server needs to use the cloud, in the state
# directory: clouds.yaml with an application credential, DevStack's CA and a
# policy file.
devstack_client_files() {
	vm_ssh devstack "sudo cat $DEVSTACK_CA" >"$LAB_STATE_DIR/devstack-ca.pem"
	if [[ ! -s "$LAB_STATE_DIR/clouds.yaml" ]]; then
		info "creating the application credential"
		local credential
		tenant_openstack application credential delete mcp-server >/dev/null 2>&1 || true
		# the client's JSON keys are "ID" or "id" depending on its release
		credential="$(tenant_openstack application credential create mcp-server -f json | jq 'with_entries(.key |= ascii_downcase)')"
		jq -e '.id and .secret' <<<"$credential" >/dev/null || die "the application credential has no id or secret"
		(
			umask 077
			cat >"$LAB_STATE_DIR/clouds.yaml" <<CLOUDS
clouds:
  lab:
    auth_type: v3applicationcredential
    auth:
      auth_url: https://$(vm_ip devstack)/identity/v3
      application_credential_id: "$(jq -r .id <<<"$credential")"
      application_credential_secret: "$(jq -r .secret <<<"$credential")"
    region_name: RegionOne
    interface: public
    identity_api_version: 3
    cacert: $LAB_STATE_DIR/devstack-ca.pem
CLOUDS
		)
	fi
	mkdir -p -m 0700 "$LAB_STATE_DIR/keys" "$LAB_STATE_DIR/audit"
	local cirros
	cirros="$(env_get .openstack.cirros_image)"
	cat >"$LAB_STATE_DIR/devstack-mcp-server.yaml" <<POLICY
cloud: lab
clouds_file: $LAB_STATE_DIR/clouds.yaml
defaults:
  image: $cirros
  flavor: $GUEST_FLAVOR
  network: mcp-net
  security_group: mcp-ssh
  floating_ip_network: public
  key_directory: $LAB_STATE_DIR/keys
images:
  $cirros: { ssh_user: cirros }
  $GUEST_IMAGE: { ssh_user: ubuntu }
features:
  server.create: true
  server.delete: true
  server.start: true
  server.stop: true
  server.reboot: true
  server.pause: true
  server.unpause: true
  server.shelve: true
  server.unshelve: true
  server.floating_ip: true
  server.mounts: true
  port.create: true
  port.delete: true
  port.fixed_ip: true
  port.attach: true
  port.detach: true
  volume.create: true
  volume.delete: true
  volume.attach: true
  volume.detach: true
  tag.write: true
  server.existing_ports: true
  server.existing_volumes: true
  keypair.create: true
  keypair.import: true
  keypair.delete: true
  security_group.create: true
  security_group.delete: true
  security_group.rules: true
policy:
  allowed_flavors: [$GUEST_FLAVOR]
  allowed_images: [$cirros, $GUEST_IMAGE]
  allowed_networks: [mcp-net, mcp-net2, lab-provider]
  max_servers: 5
  max_vcpus: 8
  max_ram_mb: 8192
  max_volume_gb: 20
  allowed_fixed_ip_ranges: ["10.10.0.0/24", "10.30.0.0/24"]
  ssh_source_cidrs: ["$FLOATING_CIDR", "10.30.0.0/24"]
  allowed_ingress_ports: ["5432", "8080", "9000"]
  ingress_source_cidrs: ["$FLOATING_CIDR"]
  max_mutations_per_minute: 0
audit:
  file: $LAB_STATE_DIR/audit/audit.jsonl
POLICY
}

devstack_configure() {
	devstack_tenant
	devstack_guests
	devstack_client_files
}

# devstack_smoke: a nested guest boots and a volume is created.
devstack_smoke() {
	info "smoke test: a nested instance and a volume"
	tenant_openstack server delete --wait lab-smoke >/dev/null 2>&1 || true
	# retried: after a reset, Neutron's OVN hash ring is empty until its workers
	# report in again, and a port bound meanwhile never becomes active
	local attempt=1
	until tenant_openstack server create --image "$(env_get .openstack.cirros_image)" --flavor "$GUEST_FLAVOR" \
		--network mcp-net --wait lab-smoke >/dev/null; do
		tenant_openstack server delete --wait lab-smoke >/dev/null 2>&1 || true
		((attempt++ < 3)) || die "the smoke test instance did not boot (lab.sh logs devstack@n-cpu)"
		info "the instance did not boot, trying again"
		sleep 30
	done
	tenant_openstack server delete --wait lab-smoke >/dev/null
	tenant_openstack volume delete lab-smoke >/dev/null 2>&1 || true
	tenant_openstack volume create --size 1 lab-smoke >/dev/null
	local deadline=$((SECONDS + 120))
	until [[ "$(tenant_openstack volume show lab-smoke -f value -c status)" == available ]]; do
		((SECONDS < deadline)) || die "Cinder did not create a volume (lab.sh logs devstack@c-vol)"
		sleep 3
	done
	tenant_openstack volume delete lab-smoke >/dev/null
}
