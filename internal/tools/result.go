package tools

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"runtime/debug"
	"strings"
	"time"

	"github.com/dihedron/devstack-mcp-server/internal/devstack"
	"github.com/dihedron/devstack-mcp-server/internal/policy"
	"github.com/mark3labs/mcp-go/mcp"
)

// callTimeout bounds one tool call that does not wait for the cloud.
const callTimeout = 30 * time.Second

// handler is a tool's implementation.
type handler = func(context.Context, mcp.CallToolRequest) (*mcp.CallToolResult, error)

type stateKey struct{}

// callState is what one tool call knows about itself, for the logs and for the
// error answer.
type callState struct {
	requestID string
	outcome   string
}

func stateFrom(ctx context.Context) *callState {
	state, _ := ctx.Value(stateKey{}).(*callState)
	return state
}

func newRequestID() string {
	raw := make([]byte, 6)
	if _, err := rand.Read(raw); err != nil {
		return "unknown"
	}
	return hex.EncodeToString(raw)
}

// instrument wraps a tool: a request id, a deadline, recovery from a panic
// (the agent gets a generic error, the log the details) and one log line that
// says what happened without saying what the call carried.
func instrument(tool, cloud string, next handler) handler {
	return instrumentFor(tool, cloud, callTimeout, next)
}

// instrumentFor is instrument with a deadline of its own, for the tools that
// wait for the cloud.
func instrumentFor(tool, cloud string, timeout time.Duration, next handler) handler {
	return func(ctx context.Context, req mcp.CallToolRequest) (result *mcp.CallToolResult, err error) {
		state := &callState{requestID: newRequestID(), outcome: "ok"}
		ctx = context.WithValue(ctx, stateKey{}, state)
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		start := time.Now()
		defer func() {
			if r := recover(); r != nil {
				slog.Error("a tool panicked", "request_id", state.requestID, "tool", tool, "cloud", cloud, "panic", fmt.Sprint(r), "stack", string(debug.Stack()))
				result, err = fail(ctx, errors.New("panic")), nil
			}
			slog.Info("tool call", "request_id", state.requestID, "tool", tool, "cloud", cloud, "outcome", state.outcome, "duration_ms", time.Since(start).Milliseconds())
		}()
		return next(ctx, req)
	}
}

// ok answers with a JSON document.
func ok(ctx context.Context, v any) (*mcp.CallToolResult, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return fail(ctx, fmt.Errorf("encoding the answer: %w", err)), nil
	}
	return mcp.NewToolResultText(string(data)), nil
}

// invalidArgument is an argument the agent got wrong.
type invalidArgument struct{ message string }

func (e *invalidArgument) Error() string { return e.message }

func invalidArgf(format string, args ...any) error {
	return &invalidArgument{message: fmt.Sprintf(format, args...)}
}

// fail answers with an error the agent can act on: a stable code, a message
// that carries no credential, and the request id to find the log line by.
func fail(ctx context.Context, err error) *mcp.CallToolResult {
	code, rule, message := describe(err)
	state := stateFrom(ctx)
	requestID := ""
	if state != nil {
		state.outcome = code
		requestID = state.requestID
	}
	if code == "internal" {
		slog.Error("a tool failed", "request_id", requestID, "error", err)
	} else {
		slog.Warn("a tool refused or failed", "request_id", requestID, "code", code, "rule", rule, "message", message)
	}
	body := struct {
		Error struct {
			Code      string `json:"code"`
			Rule      string `json:"rule,omitempty"`
			Message   string `json:"message"`
			RequestID string `json:"request_id,omitempty"`
		} `json:"error"`
	}{}
	body.Error.Code, body.Error.Rule, body.Error.Message, body.Error.RequestID = code, rule, message, requestID
	data, marshalErr := json.Marshal(body)
	if marshalErr != nil {
		data = []byte(`{"error":{"code":"internal","message":"an internal error occurred"}}`)
	}
	return mcp.NewToolResultError(string(data))
}

// describe maps an error to what the agent is told.
func describe(err error) (code, rule, message string) {
	var (
		invalid *invalidArgument
		denied  *policy.Error
		cloud   *devstack.Error
	)
	switch {
	case errors.As(err, &invalid):
		return "invalid_argument", "", invalid.message
	case errors.As(err, &denied):
		return string(denied.Code), denied.Rule, denied.Message
	case errors.As(err, &cloud):
		return string(cloud.Code), "", cloud.Message
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout", "", "the call took too long"
	case errors.Is(err, context.Canceled):
		return "timeout", "", "the call was cancelled"
	}
	return "internal", "", "an internal error occurred: the details are in the server log, under the request id"
}

// arguments is the argument map of a call, read strictly.
type arguments map[string]any

func argsOf(req mcp.CallToolRequest) arguments { return arguments(req.GetArguments()) }

// only refuses an argument the tool does not have: the schema forbids them, and
// the library does not enforce the schema.
func (a arguments) only(allowed ...string) error {
	for key := range a {
		known := false
		for _, name := range allowed {
			known = known || key == name
		}
		if !known {
			return invalidArgf("unknown argument %q: this tool takes %s", sanitizeLine(key, 40), listOrNone(allowed))
		}
	}
	return nil
}

func listOrNone(names []string) string {
	if len(names) == 0 {
		return "no arguments"
	}
	return strings.Join(names, ", ")
}

func (a arguments) text(key string, required bool) (string, error) {
	value, present := a[key]
	if !present || value == nil {
		if required {
			return "", invalidArgf("the argument %q is required", key)
		}
		return "", nil
	}
	text, isText := value.(string)
	if !isText {
		return "", invalidArgf("the argument %q must be a string", key)
	}
	if required && strings.TrimSpace(text) == "" {
		return "", invalidArgf("the argument %q must not be empty", key)
	}
	return text, nil
}

func (a arguments) flag(key string, def bool) (bool, error) {
	value, present := a[key]
	if !present || value == nil {
		return def, nil
	}
	flag, isFlag := value.(bool)
	if !isFlag {
		return false, invalidArgf("the argument %q must be true or false", key)
	}
	return flag, nil
}

func (a arguments) integer(key string, def int) (int, error) {
	value, present := a[key]
	if !present || value == nil {
		return def, nil
	}
	number, isNumber := value.(float64)
	if !isNumber || number != float64(int(number)) || number > 1e9 || number < -1e9 {
		return 0, invalidArgf("the argument %q must be a whole number", key)
	}
	return int(number), nil
}

// object reads an argument that is a JSON object.
func (a arguments) object(key string) (map[string]any, error) {
	value, present := a[key]
	if !present || value == nil {
		return nil, nil
	}
	object, isObject := value.(map[string]any)
	if !isObject {
		return nil, invalidArgf("the argument %q must be an object", key)
	}
	return object, nil
}

// strings reads an argument that is an object whose values are all strings.
func (a arguments) strings(key string) (map[string]string, error) {
	object, err := a.object(key)
	if err != nil || object == nil {
		return nil, err
	}
	out := make(map[string]string, len(object))
	for k, v := range object {
		text, isText := v.(string)
		if !isText {
			return nil, invalidArgf("the values of %q must be strings", key)
		}
		out[k] = text
	}
	return out, nil
}

// sub is a nested object checked like a tool's arguments.
func sub(object map[string]any) arguments { return arguments(object) }
