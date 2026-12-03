package tools

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// truncatedMarker marks text that was cut.
const truncatedMarker = "…[truncated]"

// maxConsoleBytes bounds the console text a tool returns.
const maxConsoleBytes = 32 * 1024

// sanitizeLine makes text from the cloud fit for one line of an answer: valid
// UTF-8, no control or format characters (escape sequences, bidirectional
// overrides, zero-width characters), runs of white space collapsed, at most
// maxRunes characters. Names, ids and messages that other users of the cloud
// control go through it before they reach the model.
func sanitizeLine(text string, maxRunes int) string {
	text = strings.ToValidUTF8(text, "�")
	text = strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\r' || r == '\t' || r == ' ' || r == ' ' || r == '\u0085':
			return ' '
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			return -1
		}
		return r
	}, text)
	text = strings.Join(strings.Fields(text), " ")
	if utf8.RuneCountInString(text) > maxRunes {
		return string([]rune(text)[:maxRunes]) + truncatedMarker
	}
	return text
}

// sanitizeText does the same for text of several lines: it keeps line breaks
// and tabs, keeps the last maxLines lines and, if what is left is longer than
// maxBytes, its end, with a marker.
func sanitizeText(text string, maxLines, maxBytes int) string {
	text = strings.ToValidUTF8(text, "�")
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
			return r
		case r == ' ' || r == ' ' || r == '\u0085':
			return '\n'
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			return -1
		}
		return r
	}, text)
	text = strings.TrimRight(text, "\n")
	if lines := strings.Split(text, "\n"); len(lines) > maxLines {
		text = strings.Join(lines[len(lines)-maxLines:], "\n")
	}
	if len(text) > maxBytes {
		tail := text[len(text)-maxBytes:]
		for len(tail) > 0 && !utf8.RuneStart(tail[0]) {
			tail = tail[1:]
		}
		text = truncatedMarker + "\n" + tail
	}
	return text
}
