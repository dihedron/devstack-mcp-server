package devstack

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"unicode"

	"github.com/gophercloud/gophercloud/v2"
)

// Code is the stable code of an error, as the tools report it (specification,
// section 7).
type Code string

// The codes the client produces.
const (
	CodeInvalidArgument  Code = "invalid_argument"
	CodeNotFound         Code = "not_found"
	CodeConflict         Code = "conflict"
	CodeTimeout          Code = "timeout"
	CodeCloudUnavailable Code = "cloud_unavailable"
	CodeCloudAuthFailed  Code = "cloud_auth_failed"
	CodeCloudError       Code = "cloud_error"
	CodeCloudForbidden   Code = "cloud_forbidden"
	CodeInternal         Code = "internal"
)

// maxMessage is the longest text of the cloud that an error carries.
const maxMessage = 300

// Error is an error of the client, with the code the tools report. Its message
// has been scrubbed of credentials and truncated.
type Error struct {
	// Code classifies the error.
	Code Code
	// Message is what went wrong, safe to show to the agent.
	Message string
	err     error
}

// Error implements error.
func (e *Error) Error() string { return string(e.Code) + ": " + e.Message }

// Unwrap returns the underlying error, for errors.Is and errors.As; the
// underlying error's own text is never shown.
func (e *Error) Unwrap() error { return e.err }

// scrub replaces every occurrence of a secret, as it is and as JSON escapes it
// (a service may echo the request body), by asterisks.
func scrub(text string, secrets ...string) string {
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		text = strings.ReplaceAll(text, secret, "********")
		if quoted, err := json.Marshal(secret); err == nil {
			if escaped := string(quoted[1 : len(quoted)-1]); escaped != secret {
				text = strings.ReplaceAll(text, escaped, "********")
			}
		}
	}
	return text
}

// truncate makes text one line of at most maxMessage characters: the text of
// a cloud is untrusted and may reach the model.
func truncate(text string) string {
	text = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, text)
	text = strings.Join(strings.Fields(text), " ")
	if len(text) > maxMessage {
		text = text[:maxMessage] + "..."
	}
	return text
}

// statusCoder is implemented by the errors gophercloud returns for an HTTP
// status.
type statusCoder interface{ GetStatusCode() int }

// classify turns an error of gophercloud or of the network into an Error.
func (c *Client) classify(ctx context.Context, what string, err error) error {
	if err == nil {
		return nil
	}
	var existing *Error
	if errors.As(err, &existing) {
		return err
	}
	message := func(prefix string) string {
		return truncate(scrub(prefix+err.Error(), c.secrets()...))
	}

	var status statusCoder
	var reauthFailed *gophercloud.ErrUnableToReauthenticate
	var netErr net.Error
	switch {
	case errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded):
		return &Error{Code: CodeTimeout, Message: what + ": the call was cancelled", err: err}
	case errors.Is(err, context.DeadlineExceeded), ctx.Err() != nil && errors.Is(ctx.Err(), context.DeadlineExceeded):
		return &Error{Code: CodeTimeout, Message: what + ": the call timed out", err: err}
	case errors.As(err, &reauthFailed):
		// the token expired and a new one could not be had: the credentials
		// were revoked or changed
		return &Error{Code: CodeCloudAuthFailed, Message: what + ": the token expired and the cloud refused the credentials when asked for a new one", err: err}
	case errors.As(err, &status):
		switch code := status.GetStatusCode(); code {
		case http.StatusUnauthorized:
			return &Error{Code: CodeCloudAuthFailed, Message: what + ": the cloud refused the credentials (401)", err: err}
		case http.StatusForbidden:
			return &Error{Code: CodeCloudForbidden, Message: what + ": the cloud forbids it (403): " + message(""), err: err}
		case http.StatusNotFound:
			return &Error{Code: CodeNotFound, Message: what + ": not found: " + message(""), err: err}
		case http.StatusConflict:
			return &Error{Code: CodeConflict, Message: what + ": conflict: " + message(""), err: err}
		default:
			return &Error{Code: CodeCloudError, Message: fmt.Sprintf("%s: the cloud answered %d: %s", what, code, message("")), err: err}
		}
	case errors.As(err, &netErr) && netErr.Timeout():
		return &Error{Code: CodeTimeout, Message: what + ": the cloud did not answer in time", err: err}
	case isConnectionError(err):
		return &Error{Code: CodeCloudUnavailable, Message: what + ": cannot reach the cloud: " + message(""), err: err}
	}
	return &Error{Code: CodeCloudError, Message: what + ": " + message(""), err: err}
}

// isConnectionError reports whether err is a failure to connect, including a
// certificate that does not verify.
func isConnectionError(err error) bool {
	var urlErr *url.Error
	var opErr *net.OpError
	var certErr *tls.CertificateVerificationError
	return errors.As(err, &urlErr) || errors.As(err, &opErr) || errors.As(err, &certErr)
}
