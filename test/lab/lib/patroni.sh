# shellcheck shell=bash
# The Patroni scenario (.specs/devstack-mcp-server-lab-patroni.md): what the
# operator preallocates before the agent is asked for the cluster.
readonly PG_FLAVOR=lab.medium
readonly PG_GROUP=pg-cluster
readonly PG_NETWORK=mcp-net
readonly PG_NETWORK_CIDR=10.10.0.0/24
readonly PG_NODES=(a:10.10.0.11 b:10.10.0.12 c:10.10.0.13)
readonly PG_VOLUME_GIB=5

patroni_up() {
	info "preallocating the flavor, the security group, 3 ports and 3 volumes"
	devstack_openstack flavor show "$PG_FLAVOR" >/dev/null 2>&1 ||
		devstack_openstack flavor create --public --vcpus 2 --ram 2048 --disk 10 "$PG_FLAVOR" >/dev/null
	if ! tenant_openstack security group show "$PG_GROUP" >/dev/null 2>&1; then
		tenant_openstack security group create "$PG_GROUP" >/dev/null
		tenant_openstack security group rule create --protocol tcp --dst-port 22 --remote-ip "$FLOATING_CIDR" "$PG_GROUP" >/dev/null
		local port
		for port in 5432 8008 2379 2380; do
			tenant_openstack security group rule create --protocol tcp --dst-port "$port" --remote-ip "$PG_NETWORK_CIDR" "$PG_GROUP" >/dev/null
		done
	fi
	local node name ip
	for node in "${PG_NODES[@]}"; do
		name="${node%%:*}" ip="${node#*:}"
		tenant_openstack port show "pg-port-$name" >/dev/null 2>&1 ||
			tenant_openstack port create --network "$PG_NETWORK" --fixed-ip "ip-address=$ip" --security-group "$PG_GROUP" "pg-port-$name" >/dev/null
		tenant_openstack volume show "pg-vol-$name" >/dev/null 2>&1 ||
			tenant_openstack volume create --size "$PG_VOLUME_GIB" "pg-vol-$name" >/dev/null
	done
	# the policy allows the flavor only while the scenario is set up
	sed -i "s/^  allowed_flavors: .*/  allowed_flavors: [$GUEST_FLAVOR, $PG_FLAVOR]/" "$LAB_STATE_DIR/devstack-mcp-server.yaml"
	tenant_openstack port list --network "$PG_NETWORK" -c Name -c "Fixed IP Addresses" -c Status
	tenant_openstack volume list -c Name -c Size -c Status
}

# patroni_down: the scenario's servers, then what was preallocated.
patroni_down() {
	confirm "Delete the servers mcp-pg-a, -b, -c with their data, ports and volumes?" || {
		info "nothing deleted"
		return 1
	}
	local node name id key fip keys=()
	for node in "${PG_NODES[@]}"; do
		name="mcp-pg-${node%%:*}"
		id="$(tenant_openstack server show "$name" -f value -c id 2>/dev/null || true)"
		[[ -n "$id" ]] || continue
		key="$(tenant_openstack server show "$id" -f value -c key_name)"
		keys+=("$key")
		for fip in $(tenant_openstack floating ip list --long -f json | jq -r --arg id "$id" '.[] | select((.Description // "") | endswith("server=" + $id)) | .ID'); do
			tenant_openstack floating ip delete "$fip"
		done
		tenant_openstack server delete --wait "$id"
	done
	for key in $(printf '%s\n' "${keys[@]}" | sort -u); do
		tenant_openstack keypair delete "$key" || true
		rm -f "$LAB_STATE_DIR/keys/$key" "$LAB_STATE_DIR/keys/$key.pub"
	done
	for node in "${PG_NODES[@]}"; do
		name="${node%%:*}"
		tenant_openstack port delete "pg-port-$name" 2>/dev/null || true
		tenant_openstack volume delete "pg-vol-$name" 2>/dev/null || true
	done
	tenant_openstack security group delete "$PG_GROUP" 2>/dev/null || true
	devstack_client_files # the policy file without the flavor
}
