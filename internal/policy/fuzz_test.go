package policy

import (
	"strings"
	"testing"
	"unicode"

	"github.com/dihedron/devstack-mcp-server/internal/config"
)

// Whatever Tags accepts can be neither a reserved key nor something that does
// not fit a Neutron tag.
func FuzzTags(f *testing.F) {
	p, err := New(config.Policy{}, nil)
	if err != nil {
		f.Fatal(err)
	}
	f.Add("role", "db")
	f.Add("mcp-owner", "x")
	f.Add("a=b", "c,d")
	f.Add("managed-by", "")
	f.Fuzz(func(t *testing.T, key, value string) {
		if p.Tags(map[string]string{key: value}) != nil {
			return
		}
		tag := key + "=" + value
		if ReservedTag(key) || len(tag) > maxTag || strings.ContainsAny(key, "=,/") || strings.ContainsAny(value, ",/") || strings.IndexFunc(tag, unicode.IsControl) >= 0 {
			t.Errorf("accepted %q", tag)
		}
	})
}
