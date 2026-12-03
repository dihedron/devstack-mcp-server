package config

// Secret is a credential. It prints as "********" through every format verb and
// through YAML, so that a log line, an error or "config show" cannot leak it;
// the client that authenticates with it calls Reveal.
type Secret string

// mask is what a secret prints as; an empty one prints as empty, so that a
// missing credential is visible.
const mask = "********"

// String implements fmt.Stringer.
func (s Secret) String() string {
	if s == "" {
		return ""
	}
	return mask
}

// GoString implements fmt.GoStringer, for %#v.
func (s Secret) GoString() string { return `"` + s.String() + `"` }

// MarshalYAML implements yaml.Marshaler.
func (s Secret) MarshalYAML() (any, error) { return s.String(), nil }

// Reveal returns the credential, for the call that authenticates with it.
func (s Secret) Reveal() string { return string(s) }
