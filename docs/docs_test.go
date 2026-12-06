// Package docs holds the test that keeps the tables of the release documents
// readable: the documents themselves are Markdown, built to PDF by build.sh.
package docs

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

var separator = regexp.MustCompile(`^\|( *:?-+:? *\|)+$`)

// TestTablesSetColumnWidths: the dashes set a table's proportions, so equal
// ones give equal columns, which rarely fit.
func TestTablesSetColumnWidths(t *testing.T) {
	files, err := filepath.Glob("*/[0-9][0-9]-*.md")
	if err != nil || len(files) == 0 {
		t.Fatalf("no chapters (%v)", err)
	}
	for _, file := range files {
		data, err := os.ReadFile(filepath.Clean(file))
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(data), "\n") {
			if !separator.MatchString(strings.TrimSpace(line)) {
				continue
			}
			lengths := map[int]bool{}
			for _, cell := range strings.Split(strings.Trim(strings.TrimSpace(line), "|"), "|") {
				lengths[len(strings.Trim(strings.TrimSpace(cell), ":"))] = true
			}
			if len(lengths) == 1 {
				t.Errorf("%s:%d: the table's columns all have the same width: set their proportions with the dashes' lengths", file, i+1)
			}
		}
	}
}

// manual returns the text of every chapter of the Manual.
func manual(t *testing.T) string {
	t.Helper()
	files, err := filepath.Glob("manual/[0-9][0-9]-*.md")
	if err != nil || len(files) == 0 {
		t.Fatalf("no chapters (%v)", err)
	}
	var b strings.Builder
	for _, file := range files {
		data, err := os.ReadFile(filepath.Clean(file))
		if err != nil {
			t.Fatal(err)
		}
		b.Write(data)
	}
	return b.String()
}

// sources returns the text of the non-test Go files of the directories.
func sources(t *testing.T, dirs ...string) string {
	return sourcesOf(t, "*.go", dirs...)
}

// sourcesOf is sources for the files matching a pattern.
func sourcesOf(t *testing.T, pattern string, dirs ...string) string {
	t.Helper()
	var b strings.Builder
	for _, dir := range dirs {
		files, _ := filepath.Glob(filepath.Join("..", dir, pattern))
		for _, file := range files {
			if strings.HasSuffix(file, "_test.go") {
				continue
			}
			data, err := os.ReadFile(filepath.Clean(file))
			if err != nil {
				t.Fatal(err)
			}
			b.Write(data)
		}
	}
	return b.String()
}

func distinct(re *regexp.Regexp, text string) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range re.FindAllStringSubmatch(text, -1) {
		if !seen[m[1]] {
			seen[m[1]] = true
			out = append(out, m[1])
		}
	}
	return out
}

// mustMention fails for every name the Manual does not write down in code
// format.
func mustMention(t *testing.T, what string, names []string, doc string) {
	t.Helper()
	if len(names) == 0 {
		t.Fatalf("no %s found in the sources: the test is stale", what)
	}
	for _, n := range names {
		if !strings.Contains(doc, n+"`") {
			t.Errorf("the Manual does not document the %s %q", what, n)
		}
	}
}

func TestToolReference(t *testing.T) {
	src := sources(t, "internal/tools")
	names := distinct(regexp.MustCompile(`(?:readOnly|mutatingTool)\("([a-z_]+)"`), src)
	mustMention(t, "tool", names, manual(t))
}

func TestConfigurationReference(t *testing.T) {
	src := sourcesOf(t, "config.go", "internal/config")
	keys := distinct(regexp.MustCompile("`yaml:\"([a-z_]+)\"`"), src)
	mustMention(t, "configuration key", keys, manual(t))
}

func TestErrorAndPolicyCodes(t *testing.T) {
	src := sources(t, "internal/devstack", "internal/policy")
	codes := distinct(regexp.MustCompile(`= "((?:invalid_argument|policy_denied|quota_exceeded|not_found|not_managed|conflict|confirmation_mismatch|timeout|cloud_[a-z_]+|internal))"`), src)
	mustMention(t, "error code", codes, manual(t))
}

func TestThreatsAndCommands(t *testing.T) {
	doc := manual(t)
	for i := 1; i <= 54; i++ {
		if id := "T-" + strconv.Itoa(i) + " "; !strings.Contains(doc, "| "+id) {
			t.Errorf("the threat model lacks %s", id)
		}
	}
	for _, c := range []string{"serve", "config check", "config show", "cloud check", "version", "version --verbose"} {
		if !strings.Contains(doc, "`"+c+"`") {
			t.Errorf("the Manual does not document the command %q", c)
		}
	}
	for _, v := range []string{"DEVSTACK_MCP_CONFIG", "DEVSTACK_MCP_SERVER_LOG_LEVEL", "DEVSTACK_MCP_SERVER_LOG_STREAM", "DEVSTACK_MCP_SERVER_DOTENV"} {
		if !strings.Contains(doc, "`"+v+"`") {
			t.Errorf("the Manual does not document %s", v)
		}
	}
}

// TestManPage: the page of the program, docs/man/devstack-mcp-server.1.md,
// names every command and option of the command line, so that it cannot drift.
func TestManPage(t *testing.T) {
	data, err := os.ReadFile("man/devstack-mcp-server.1.md")
	if err != nil {
		t.Fatal(err)
	}
	page := string(data)
	for _, w := range []string{"**serve**", "**connect**", "**config check**", "**config show**", "**cloud check**", "**version**", `**\--config**`, `**\--cloud**`, `**\--service**`, `**\--socket**`, `**\--verbose**`, `**\--dotenv**`, "DEVSTACK_MCP_CONFIG", "audit.jsonl"} {
		if !strings.Contains(page, w) {
			t.Errorf("the man page lacks %s", w)
		}
	}
}
