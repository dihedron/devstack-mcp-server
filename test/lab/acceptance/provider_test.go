//go:build lab

package acceptance

import (
	"fmt"
	"strings"
	"testing"
)

// root runs a command as root on the DevStack VM.
func root(t *testing.T, command string) string {
	t.Helper()
	out, err := run("ssh", append(vmSSHArgs(), lab.env.SSH.User+"@"+lab.env.Devstack.IP, "sudo bash -c "+quote("set -e; "+command))...)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func admin(t *testing.T, args ...string) string {
	t.Helper()
	out, err := openstack(t, true, args...)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// providerNetwork simulates a provider network: VLAN 100 on DevStack's
// physical network, owned by admin, shared with the tenant, its gateway on a
// VLAN interface of the VM.
func providerNetwork(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		root(t, "ovs-vsctl --if-exists del-port br-ex vlan100")
		admin(t, "network", "delete", "lab-provider")
	})
	admin(t, "network", "create", "--provider-network-type", "vlan", "--provider-physical-network", "public", "--provider-segment", "100", "lab-provider")
	admin(t, "subnet", "create", "--network", "lab-provider", "--subnet-range", "10.30.0.0/24", "--gateway", "10.30.0.1",
		"--allocation-pool", "start=10.30.0.100,end=10.30.0.200", "lab-provider-subnet")
	project := admin(t, "project", "show", "mcp-lab", "-f", "value", "-c", "id")
	admin(t, "network", "rbac", "create", "--target-project", project, "--action", "access_as_shared", "--type", "network", "lab-provider")
	root(t, "ovs-vsctl --may-exist add-port br-ex vlan100 tag=100 -- set interface vlan100 type=internal; ip addr replace 10.30.0.1/24 dev vlan100; ip link set vlan100 up")
}

// grantFixedIPs overrides Neutron's policy so that a member may choose the
// address on a network shared with the project; the file is restored after.
func grantFixedIPs(t *testing.T) {
	t.Helper()
	const file = "/etc/neutron/policy.json"
	root(t, "cp -p "+file+" "+file+".lab-saved")
	t.Cleanup(func() { root(t, "mv "+file+".lab-saved "+file+"; touch "+file) })
	root(t, `python3 - <<'PY'
import json
p = "/etc/neutron/policy.json"
d = json.load(open(p))
d["create_port:fixed_ips:ip_address"] = "rule:admin_only or rule:service_api or role:member and (rule:network_owner or rule:shared)"
json.dump(d, open(p, "w"))
PY`)
}

// PN-1.
func TestProviderNetwork(t *testing.T) {
	unchanged(t)
	providerNetwork(t)
	s := start(t)
	chosen := map[string]any{"name": "prov", "network": "lab-provider", "fixed_ip": "10.30.0.20"}
	remove := func(name string) { s.call("delete_port", map[string]any{"port": name, "confirm_name": name}) }

	s.refused("cloud_forbidden", "create_port", chosen)
	s.ok("create_port", map[string]any{"name": "any", "network": "lab-provider"})
	remove("mcp-any")

	grantFixedIPs(t)
	t.Cleanup(func() { remove("mcp-prov") })
	eventually(t, 0, "the chosen address", func() error {
		if answer, code := s.call("create_port", chosen); code != "" {
			return fmt.Errorf("%v", answer)
		}
		return nil
	})
	created := s.create(map[string]any{"name": "onprov", "image": lab.env.Openstack.Ubuntu, "key": generate("onprov"), "ports": []any{"mcp-prov"}})
	if created["address"] != "10.30.0.20" || !strings.Contains(fmt.Sprint(created["ssh_command"]), "10.30.0.20") {
		t.Fatalf("the address of the server: %v", created)
	}
	login(t, created) // directly: no router, no floating IP
}
