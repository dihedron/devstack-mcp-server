// Package cloud holds the "cloud" commands: check.
package cloud

import (
	"context"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/dihedron/devstack-mcp-server/internal/config"
	"github.com/dihedron/devstack-mcp-server/internal/credentials"
	"github.com/dihedron/devstack-mcp-server/internal/devstack"
)

// checkTimeout bounds the whole check.
const checkTimeout = 60 * time.Second

// Cloud is the group of commands on the cloud itself.
type Cloud struct {
	// Check authenticates and probes the services.
	Check Check `command:"check" description:"Authenticate, probe the compute, network and image services, and print the quota."`
}

// Check is the command that authenticates against the cloud and probes it. It
// reads, and changes nothing.
type Check struct {
	config.Options
	out io.Writer // stdout unless a test says otherwise
}

// Execute is the real implementation of the Check command.
func (cmd *Check) Execute(args []string) error {
	resolved, err := config.Resolve(cmd.Options)
	if err != nil {
		return fmt.Errorf("configuration check failed: %w", err)
	}
	client, vault, err := credentials.Client(resolved)
	if err != nil {
		return fmt.Errorf("preparing the client: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), checkTimeout)
	defer cancel()
	out := io.Writer(os.Stdout)
	if cmd.out != nil {
		out = cmd.out
	}
	if vault != nil {
		// how far the way to the credentials got, without any of their values
		_, seen, err := vault.Cloud(ctx)
		_, _ = fmt.Fprintf(out, "SPIFFE ID     : %s\nsecret        : %s\nvault login   : %s\nsecret read   : %s\n",
			orNone(seen.SPIFFEID), orNone(seen.SecretPath), outcome(seen.LoggedIn), outcome(seen.Read))
		if err != nil {
			return fmt.Errorf("cloud check failed: %w", err)
		}
	}
	report, err := client.Check(ctx)
	if err != nil {
		return fmt.Errorf("cloud check failed: %w", err)
	}

	_, _ = fmt.Fprintf(out, "authenticated : %s in project %s (%s)\n", report.User, report.Project, resolved.Cloud.Name)
	for _, s := range report.Services {
		if s.Err != nil {
			_, _ = fmt.Fprintf(out, "%-14s: FAILED %s\n", s.Name, s.Err)
			continue
		}
		_, _ = fmt.Fprintf(out, "%-14s: ok (%s)\n", s.Name, s.Endpoint)
	}
	if l := report.Limits; l != nil {
		_, _ = fmt.Fprintf(out, "instances     : %s\n", quota(l.Instances, ""))
		_, _ = fmt.Fprintf(out, "cores         : %s\n", quota(l.Cores, ""))
		_, _ = fmt.Fprintf(out, "RAM           : %s\n", quota(l.RAMMB, " MB"))
		_, _ = fmt.Fprintf(out, "floating IPs  : %s\n", quota(l.FloatingIPs, ""))
	}
	if report.Failed() {
		return fmt.Errorf("cloud check failed: %d service(s) did not answer", failures(report))
	}
	return nil
}

func orNone(value string) string {
	if value == "" {
		return "none"
	}
	return value
}

func outcome(done bool) string {
	if done {
		return "ok"
	}
	return "FAILED"
}

func failures(r *devstack.Report) int {
	n := 0
	for _, s := range r.Services {
		if s.Err != nil {
			n++
		}
	}
	return n
}

// quota renders used/max; a negative maximum means no limit.
func quota(q devstack.Quota, unit string) string {
	if q.Max < 0 {
		return fmt.Sprintf("%d%s used, no limit", q.Used, unit)
	}
	return fmt.Sprintf("%d/%d%s", q.Used, q.Max, unit)
}
