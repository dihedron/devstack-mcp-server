//go:build lab

package acceptance

// .specs/devstack-mcp-server-security-groups.md

import (
	"fmt"
	"os"
	"regexp"
	"testing"
	"time"
)

// SG-10: a web server and a database server, with only the ports of the test
// open. Listeners stand for the software, which SG-11 installs for real.
func TestSecurityGroupsBetweenServers(t *testing.T) {
	unchanged(t)
	s := start(t)
	source := s.floatingSource()
	group := func(name string, rule map[string]any) {
		t.Helper()
		// registered before the servers, so it runs after they are gone
		t.Cleanup(func() {
			eventually(t, 2*time.Minute, "the group "+name+" to be deleted", func() error {
				if _, code := s.call("delete_security_group", map[string]any{"group": name, "confirm_name": name}); code != "" {
					return fmt.Errorf("code %q", code)
				}
				return nil
			})
		})
		s.ok("create_security_group", map[string]any{"name": name, "rules": []any{rule}})
	}
	group("web", map[string]any{"port": "8080", "source_cidr": source})
	group("db", map[string]any{"port": "5432", "source_group": "web"})
	s.refused("conflict", "delete_security_group", map[string]any{"group": "web", "confirm_name": "web"})
	s.refused("policy_denied", "add_security_group_rule", map[string]any{"group": "web", "rule": map[string]any{"port": "3306", "source_cidr": source}})

	server := func(name, groupName string) map[string]any {
		t.Helper()
		return s.create(map[string]any{"name": name, "image": lab.env.Openstack.Ubuntu, "key": generate(name), "floating_ip": true, "security_groups": []any{groupName}})
	}
	db := server("sgdb", "db")
	web := server("sgweb", "web")
	login(t, db)
	login(t, web)
	listen := func(created map[string]any, port int) {
		t.Helper()
		inGuest(t, created, 3*time.Minute, fmt.Sprintf("nohup python3 -m http.server %d >/dev/null 2>&1 </dev/null & sleep 2; curl -s -o /dev/null --max-time 5 http://127.0.0.1:%d/", port, port))
	}
	listen(db, 5432)
	listen(web, 8080)

	// from the host of the floating network
	reach := func(address any, port int) error {
		_, err := run("ssh", append(vmSSHArgs(), lab.env.SSH.User+"@"+lab.env.Devstack.IP,
			fmt.Sprintf("curl -s -o /dev/null --max-time 8 http://%v:%d/", address, port))...)
		return err
	}
	eventually(t, time.Minute, "8080 of the web server", func() error { return reach(web["address"], 8080) })
	if reach(db["address"], 5432) == nil {
		t.Error("5432 of the database answers outside the web group")
	}
	// from the web server, over the fixed address
	inGuest(t, web, time.Minute, fmt.Sprintf("curl -s -o /dev/null --max-time 8 http://%v:5432/", db["fixed_ip"]))
}

// floatingSource is the CIDR the lab's policy lets rules be opened to.
func (s *session) floatingSource() string {
	s.t.Helper()
	data, err := os.ReadFile(lab.config)
	if err != nil {
		s.t.Fatal(err)
	}
	found := regexp.MustCompile(`ingress_source_cidrs: \["([^"]+)"`).FindStringSubmatch(string(data))
	if found == nil {
		s.t.Fatal("the lab's policy has no ingress_source_cidrs: run test/lab/lab.sh up again")
	}
	return found[1]
}
