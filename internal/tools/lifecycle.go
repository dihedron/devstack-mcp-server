package tools

import (
	"context"
	"slices"

	"github.com/dihedron/devstack-mcp-server/internal/config"
	"github.com/dihedron/devstack-mcp-server/internal/devstack"
	"github.com/mark3labs/mcp-go/mcp"
)

// transition is what a lifecycle tool does to a server's state.
type transition struct {
	verb, feature, description string
	// from are the states the action applies to; to are the states it ends in,
	// in which the call has nothing to do.
	from, to []string
}

var shelved = []string{"SHELVED_OFFLOADED", "SHELVED"}

var transitions = []transition{
	{"start", config.FeatureServerStart, "Starts a stopped server this server created.", []string{"SHUTOFF"}, []string{"ACTIVE"}},
	{"stop", config.FeatureServerStop, "Stops a running server this server created.", []string{"ACTIVE"}, []string{"SHUTOFF"}},
	{"reboot", config.FeatureServerReboot, "Reboots a running server this server created; a hard reboot also starts a stopped one.", []string{"ACTIVE"}, []string{"ACTIVE"}},
	{"pause", config.FeatureServerPause, "Pauses a running server this server created: its memory stays on the host.", []string{"ACTIVE"}, []string{"PAUSED"}},
	{"unpause", config.FeatureServerUnpause, "Resumes a paused server.", []string{"PAUSED"}, []string{"ACTIVE"}},
	{"shelve", config.FeatureServerShelve, "Shelves a server this server created: it leaves its host and keeps its disks. It still counts against the limits.", []string{"ACTIVE", "SHUTOFF", "PAUSED"}, shelved},
	{"unshelve", config.FeatureServerUnshelve, "Brings a shelved server back.", shelved, []string{"ACTIVE"}},
}

func (d Deps) lifecycleTools(server, wait mcp.ToolOption) []entry {
	var tools []entry
	for _, t := range transitions {
		if !d.Policy.Enabled(t.feature) {
			continue
		}
		options := []mcp.ToolOption{server, wait}
		reboot := t.verb == "reboot"
		if reboot {
			options = append(options, mcp.WithBoolean("hard", mcp.Description("Power-cycle instead of asking the guest to restart.")))
		}
		name := t.verb + "_server"
		description := t.description
		if !reboot {
			description += " A server already in that state is not an error."
		}
		tools = append(tools, entry{tool: mutatingTool(name, description, false, !reboot, options...),
			handler: d.mutate(name, d.power(t)), timeout: d.waitTimeout()})
	}
	return tools
}

func (d Deps) power(t transition) mutateFunc {
	return func(ctx context.Context, req mcp.CallToolRequest, m *mutation) (*mcp.CallToolResult, error) {
		args := argsOf(req)
		allowed := []string{"server", "wait", "dry_run"}
		if t.verb == "reboot" {
			allowed = append(allowed, "hard")
		}
		if err := args.only(allowed...); err != nil {
			return fail(ctx, err), nil
		}
		wait, err := args.flag("wait", true)
		if err != nil {
			return fail(ctx, err), nil
		}
		dry, err := args.flag("dry_run", false)
		if err != nil {
			return fail(ctx, err), nil
		}
		hard, err := args.flag("hard", false)
		if err != nil {
			return fail(ctx, err), nil
		}
		s, err := d.managedServer(ctx, args)
		if err != nil {
			return fail(ctx, err), nil
		}
		defer d.locks.lock(serverLock + s.Name)()
		if s, err = d.Client.FindServer(ctx, s.ID); err != nil {
			return fail(ctx, err), nil
		}

		action := devstack.Action(t.verb)
		switch {
		case t.verb != "reboot" && slices.Contains(t.to, s.Status):
			return ok(ctx, map[string]any{"id": s.ID, "name": s.Name, "status": s.Status, "changed": false})
		case t.verb == "reboot" && hard && (s.Status == "ACTIVE" || s.Status == "SHUTOFF"):
			action = devstack.ActionHardReboot
		case !slices.Contains(t.from, s.Status):
			return fail(ctx, conflictf("a server in status %s cannot be asked to %s", sanitizeLine(s.Status, 20), t.verb)), nil
		}
		if dry {
			return ok(ctx, map[string]any{"dry_run": true, "would": t.verb, "server": s.Name})
		}
		if err := d.Client.Do(ctx, s.ID, action); err != nil {
			return fail(ctx, err), nil
		}
		m.did("server", s.ID)
		answer := map[string]any{"id": s.ID, "name": s.Name, "status": s.Status, "changed": true}
		if wait {
			if err := d.awaitState(ctx, req, t, s.ID, answer); err != nil {
				return fail(ctx, err), nil
			}
		}
		return ok(ctx, answer)
	}
}

// awaitState waits for the state a transition ends in and records in the answer
// where the server got to.
func (d Deps) awaitState(ctx context.Context, req mcp.CallToolRequest, t transition, id string, answer map[string]any) error {
	report := progressReporter(ctx, req)
	waitCtx, cancel := context.WithTimeout(ctx, d.Policy.Wait(0))
	defer cancel()
	last, err := d.Client.Wait(waitCtx, id, d.PollInterval, func(s devstack.Server) bool { return slices.Contains(t.to, s.Status) },
		func(s devstack.Server) { report("the server is " + s.Status) })
	switch {
	case err == nil:
		answer["status"] = last.Status
	case ctx.Err() == nil && waitCtx.Err() != nil:
		answer["warnings"] = []string{"the server had not reached " + t.to[0] + " when the policy's wait limit ended: check get_server"}
	default:
		return err
	}
	return nil
}
