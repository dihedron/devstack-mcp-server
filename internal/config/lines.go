package config

import (
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// lineMap maps the dotted path of a setting to its line in the file.
type lineMap map[string]int

// collectLines walks the document and records the line of every key; on a
// document that does not parse it returns nil, and issues carry no line.
func collectLines(data []byte) lineMap {
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil || len(root.Content) == 0 {
		return nil
	}
	lines := lineMap{}
	var walk func(prefix string, node *yaml.Node)
	walk = func(prefix string, node *yaml.Node) {
		switch node.Kind {
		case yaml.MappingNode:
			for i := 0; i+1 < len(node.Content); i += 2 {
				key, value := node.Content[i], node.Content[i+1]
				path := key.Value
				if prefix != "" {
					path = prefix + "." + key.Value
				}
				lines[path] = key.Line
				walk(path, value)
			}
		case yaml.SequenceNode:
			for i, item := range node.Content {
				path := prefix + "[" + strconv.Itoa(i) + "]"
				lines[path] = item.Line
				walk(path, item)
			}
		}
	}
	walk("", root.Content[0])
	return lines
}

// of returns the line of path, or of its closest ancestor that is in the file
// (a missing key is reported where its section starts); 0 if unknown.
func (l lineMap) of(path string) int {
	for path != "" {
		if line, ok := l[path]; ok {
			return line
		}
		if i := strings.LastIndexAny(path, ".["); i >= 0 {
			path = path[:i]
		} else {
			break
		}
	}
	return 0
}
