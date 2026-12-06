//go:build lab

package acceptance

// .specs/devstack-mcp-server-security-groups.md

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"
)

// SG-10: a web server and a database server, with only the ports of the test
// open. Listeners stand for the software, which SG-11 installs for real.
func TestSecurityGroupsBetweenServers(t *testing.T) {
	unchanged(t)
	s := start(t)
	deb, archive := netcheckAssets(t)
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

	dbIP, webIP := fmt.Sprint(db["fixed_ip"]), fmt.Sprint(web["fixed_ip"])
	installNetcheck(t, db, deb)
	installNetcheck(t, web, deb)

	// the flows of the layout, from the machine that is the source of each
	eventually(t, time.Minute, "web to reach the database", func() error {
		_, err := flows(web, "open", bundle("web-open", "web reaches the database="+dbIP+":5432"), "web-open", t)
		return err
	})
	if out, err := flows(web, "closed", bundle("web-closed", "web must not reach the database SSH port="+dbIP+":22", "web must not reach another port of the database="+dbIP+":8080"), "web-closed", t); err != nil || strings.Count(out, "blocked (timeout)") != 2 {
		t.Errorf("web, closed flows: %v\n%s", err, out)
	}
	if out, err := flows(db, "closed", bundle("db-closed", "the database must not reach web="+webIP+":8080", "the database must not reach web SSH="+webIP+":22"), "db-closed", t); err != nil || strings.Count(out, "blocked (timeout)") != 2 {
		t.Errorf("db, closed flows: %v\n%s", err, out)
	}
	// SK-4: the checker tells a flow that is closed from one that is open or refused
	if out, err := flows(db, "open", bundle("db-open", "an open flow that is closed="+webIP+":8080"), "db-open", t); err == nil || !strings.Contains(out+err.Error(), "FAIL") {
		t.Errorf("an open check of a closed flow passed: %v\n%s", err, out)
	}
	if out, err := flows(web, "closed", bundle("web-leak", "a listener of the machine itself=127.0.0.1:8080"), "web-leak", t); err == nil || !strings.Contains(out+err.Error(), "LEAK") {
		t.Errorf("a flow that connects counted as closed: %v\n%s", err, out)
	}
	if out, err := flows(web, "closed", bundle("web-refused", "a port with no listener=127.0.0.1:9"), "web-refused", t); err == nil || !strings.Contains(out+err.Error(), "refused") {
		t.Errorf("a refusal counted as closed: %v\n%s", err, out)
	}

	// from outside: the host of the floating network, with the same checker
	outside := func(mode, name, text string) (string, error) {
		return hostRun(t, "", "cat > /tmp/ncl/"+name+".yaml", text, "PATH=/tmp/ncl:$PATH /tmp/ncl/check-flows.sh "+mode+" /tmp/ncl/"+name+".yaml 2>&1")
	}
	hostRun(t, archive, "rm -rf /tmp/ncl && mkdir -p /tmp/ncl && tar -xzf - -C /tmp/ncl netcheck", "", "")
	hostRun(t, "../netcheck/check-flows.sh", "cat > /tmp/ncl/check-flows.sh && chmod +x /tmp/ncl/check-flows.sh", "", "")
	t.Cleanup(func() {
		_, _ = run("ssh", append(vmSSHArgs(), lab.env.SSH.User+"@"+lab.env.Devstack.IP, "rm -rf /tmp/ncl")...)
	})
	eventually(t, time.Minute, "8080 of the web server from outside", func() error {
		_, err := outside("open", "out-open", bundle("out-open", "web 8080="+fmt.Sprint(web["address"])+":8080"))
		return err
	})
	closed := bundle("out-closed", "web 5432="+fmt.Sprint(web["address"])+":5432", "db 5432="+fmt.Sprint(db["address"])+":5432", "db 8080="+fmt.Sprint(db["address"])+":8080")
	if out, err := outside("closed", "out-closed", closed); err != nil || strings.Count(out, "blocked (timeout)") != 3 {
		t.Errorf("from outside, closed flows: %v\n%s", err, out)
	}
}

// hostRun runs a command on the host of the floating network (the DevStack VM),
// with a local file or a text as its standard input, then, if there is one,
// another command (the checker) whose output and error it returns.
func hostRun(t *testing.T, file, command, text, then string) (string, error) {
	t.Helper()
	var stdin io.Reader
	switch {
	case file != "":
		f, err := os.Open(file)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		stdin = f
	case text != "":
		stdin = strings.NewReader(text)
	}
	remote := command
	if then != "" {
		// the text goes in first, then the checker runs
		remote = command + " && " + then
	}
	cmd := exec.Command("ssh", append(vmSSHArgs(), lab.env.SSH.User+"@"+lab.env.Devstack.IP, remote)...)
	cmd.Stdin = stdin
	out, err := cmd.CombinedOutput()
	if err != nil && then == "" {
		t.Fatalf("%s: %v: %s", command, err, out)
	}
	return string(out), err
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
