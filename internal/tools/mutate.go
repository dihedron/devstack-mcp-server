package tools

import (
	"context"
	"fmt"
	"sync"

	"github.com/dihedron/devstack-mcp-server/internal/audit"
	"github.com/dihedron/devstack-mcp-server/internal/devstack"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

// serverLock and keypairLock prefix the name in the key of a keyedMutex.
const (
	serverLock  = "server:"
	keypairLock = "keypair:"
)

// kindFloatingIP is the kind of a floating IP in the audit log.
const kindFloatingIP = "floating-ip"

// keyedMutex serialises the calls that work on the same resource name, so that
// two concurrent "create this server" cannot both pass the uniqueness check.
type keyedMutex struct {
	mu      sync.Mutex
	entries map[string]*lockEntry
}

type lockEntry struct {
	mu   sync.Mutex
	refs int
}

func newKeyedMutex() *keyedMutex { return &keyedMutex{entries: map[string]*lockEntry{}} }

// lock waits for the key and returns the function that releases it.
func (k *keyedMutex) lock(key string) func() {
	k.mu.Lock()
	e := k.entries[key]
	if e == nil {
		e = &lockEntry{}
		k.entries[key] = e
	}
	e.refs++
	k.mu.Unlock()
	e.mu.Lock()
	return func() {
		e.mu.Unlock()
		k.mu.Lock()
		e.refs--
		if e.refs == 0 {
			delete(k.entries, key)
		}
		k.mu.Unlock()
	}
}

// mutation is what a mutating tool reports to the audit log while it works.
type mutation struct {
	// resources are what the call created, changed or removed ("kind:id").
	resources []string
	// rolledBack are what a failed call undid.
	rolledBack []string
}

func (m *mutation) did(kind, id string) { m.resources = append(m.resources, kind+":"+id) }

type mutateFunc func(ctx context.Context, req mcp.CallToolRequest, m *mutation) (*mcp.CallToolResult, error)

// mutate wraps a tool that changes the cloud: it takes a token of the rate
// limit (a dry run takes none) and writes the audit entry, whatever the
// outcome, when something was changed.
func (d Deps) mutate(tool string, run mutateFunc) handler {
	return func(ctx context.Context, req mcp.CallToolRequest) (result *mcp.CallToolResult, err error) {
		args := argsOf(req)
		dry, _ := args["dry_run"].(bool)
		if !dry {
			if limitErr := d.limiter.Allow(); limitErr != nil {
				return fail(ctx, limitErr), nil
			}
		}
		m := &mutation{}
		defer func() {
			if dry || len(m.resources)+len(m.rolledBack) == 0 {
				return
			}
			entry := audit.Entry{
				Tool: tool, Cloud: d.Cloud, Outcome: "ok", Arguments: auditArguments(args),
				Resources: m.resources, RolledBack: m.rolledBack, CallerUID: d.CallerUID, Owner: d.Owner,
			}
			if state := stateFrom(ctx); state != nil {
				entry.RequestID, entry.Outcome = state.requestID, state.outcome
			}
			if r := recover(); r != nil {
				entry.Outcome = "internal"
				d.Audit.Record(entry)
				panic(r)
			}
			d.Audit.Record(entry)
		}()
		return run(ctx, req, m)
	}
}

// auditArguments is what the audit log keeps of a call's arguments: the
// values, except the ones that are secret or large, which are replaced by a
// digest (length and the start of the SHA-256).
func auditArguments(args arguments) map[string]any {
	out := make(map[string]any, len(args))
	for k, v := range args {
		out[k] = auditValue(k, v)
	}
	return out
}

func auditValue(key string, v any) any {
	switch value := v.(type) {
	case string:
		if key == "user_data" || key == "public_key" {
			return audit.Digest(value)
		}
		return sanitizeLine(value, 200)
	case map[string]any:
		out := make(map[string]any, len(value))
		for k, inner := range value {
			out[sanitizeLine(k, 64)] = auditValue(k, inner)
		}
		return out
	default:
		return v
	}
}

// mutatingTool is the definition of a tool that changes the cloud.
func mutatingTool(name, description string, destructive, idempotent bool, options ...mcp.ToolOption) mcp.Tool {
	all := []mcp.ToolOption{
		mcp.WithDescription(description),
		mcp.WithReadOnlyHintAnnotation(false),
		mcp.WithDestructiveHintAnnotation(destructive),
		mcp.WithIdempotentHintAnnotation(idempotent),
		mcp.WithSchemaAdditionalProperties(false),
	}
	all = append(all, options...)
	all = append(all, mcp.WithBoolean("dry_run", mcp.Description("Only check the call against the policy and the quotas and say what would happen; nothing is changed.")))
	return mcp.NewTool(name, all...)
}

func conflictf(format string, args ...any) error {
	return &devstack.Error{Code: devstack.CodeConflict, Message: fmt.Sprintf(format, args...)}
}

func notFoundf(format string, args ...any) error {
	return &devstack.Error{Code: devstack.CodeNotFound, Message: fmt.Sprintf(format, args...)}
}

// progressReporter returns the function that tells the client how a long call
// goes, or one that does nothing if the client did not ask.
func progressReporter(ctx context.Context, req mcp.CallToolRequest) func(message string) {
	if req.Params.Meta == nil || req.Params.Meta.ProgressToken == nil {
		return func(string) { /* the client did not ask for progress */ }
	}
	token := req.Params.Meta.ProgressToken
	srv := server.ServerFromContext(ctx)
	if srv == nil {
		return func(string) { /* no server to send the notification through */ }
	}
	step := 0
	return func(message string) {
		step++
		// a client that is gone is not a reason to fail the call
		_ = srv.SendNotificationToClient(ctx, "notifications/progress", map[string]any{
			"progressToken": token, "progress": step, "message": message,
		})
	}
}
