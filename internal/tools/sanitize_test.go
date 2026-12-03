package tools

import (
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

func TestSanitizeLine(t *testing.T) {
	tests := map[string]string{
		"plain":              "plain",
		"with\nnewline":      "with newline",
		"tab\there":          "tab here",
		"\x1b[31mred\x1b[0m": "[31mred[0m",
		"nul\x00byte":        "nulbyte",
		"bidi\u202eover":     "bidiover",
		"zero\u200bwidth":    "zerowidth",
		"bad\xffutf8":        "bad\ufffdutf8",
		"  spaced   out  ":   "spaced out",
	}
	for in, want := range tests {
		if got := sanitizeLine(in, 100); got != want {
			t.Errorf("sanitizeLine(%q) = %q, want %q", in, got, want)
		}
	}
	long := strings.Repeat("é", 300)
	if got := sanitizeLine(long, 10); utf8.RuneCountInString(got) > 10+len([]rune(truncatedMarker)) || !strings.HasSuffix(got, truncatedMarker) || !utf8.ValidString(got) {
		t.Errorf("truncation must be by characters and marked: %q", got)
	}
}

func TestSanitizeText(t *testing.T) {
	got := sanitizeText("a\r\nb\tc\x1bd\n\n\ne", 100, 1000)
	if got != "a\nb\tcd\n\n\ne" {
		t.Errorf("got %q", got)
	}
	if got := sanitizeText("1\n2\n3\n4\n5", 2, 1000); got != "4\n5" {
		t.Errorf("the last lines are kept: %q", got)
	}
	if got := sanitizeText(strings.Repeat("x", 100), 10, 20); len(got) > 20+len(truncatedMarker)+1 || !strings.HasSuffix(got, "x") {
		t.Errorf("the end is kept when the text is too long: %q", got)
	}
}

func FuzzSanitizeUntrusted(f *testing.F) {
	for _, s := range []string{"", "plain", "\x1b[31m", "a\u202eb", "\xff\xfe", strings.Repeat("é", 1000), "line\nline\r\n", "\u2028\u2029"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		line := sanitizeLine(in, 50)
		text := sanitizeText(in, 20, 200)
		for name, out := range map[string]string{"line": line, "text": text} {
			if !utf8.ValidString(out) {
				t.Errorf("%s: invalid UTF-8 from %q", name, in)
			}
			for _, r := range out {
				if unicode.Is(unicode.Cf, r) || (unicode.IsControl(r) && (name != "text" || (r != '\n' && r != '\t'))) || r == '\u2028' || r == '\u2029' {
					t.Errorf("%s: %U survived from %q", name, r, in)
				}
			}
		}
		if strings.ContainsAny(line, "\n\r") {
			t.Errorf("a line has a line break: %q", line)
		}
		if utf8.RuneCountInString(line) > 50+utf8.RuneCountInString(truncatedMarker) || len(text) > 200+len(truncatedMarker)+1 {
			t.Errorf("not bounded: %d runes, %d bytes", utf8.RuneCountInString(line), len(text))
		}
	})
}
