package sigma

import (
	"fmt"
	"os"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Rule is a compiled Sigma rule.
type Rule struct {
	Title, ID, Level, Path string
	Query                  Node // compiled condition
}

// LoadRule reads and compiles a Sigma rule file.
func LoadRule(path string) (*Rule, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	r, err := ParseRule(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	r.Path = path
	return r, nil
}

// ParseRule compiles a Sigma rule from YAML.
func ParseRule(data []byte) (*Rule, error) {
	var raw struct {
		Title     string         `yaml:"title"`
		ID        string         `yaml:"id"`
		Level     string         `yaml:"level"`
		Detection map[string]any `yaml:"detection"`
	}
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	cond, ok := raw.Detection["condition"]
	if !ok {
		return nil, fmt.Errorf("detection has no condition")
	}
	// shortcut: list-of-conditions (deprecated in Sigma) unsupported, upgrade if real rules need it
	condStr, ok := cond.(string)
	if !ok {
		return nil, fmt.Errorf("condition must be a string, got %T", cond)
	}
	sels := map[string]Node{}
	for name, v := range raw.Detection {
		if name == "condition" {
			continue
		}
		n, err := compileSelection(name, v)
		if err != nil {
			return nil, err
		}
		sels[name] = n
	}
	q, err := ParseCondition(condStr, sels)
	if err != nil {
		return nil, err
	}
	return &Rule{Title: raw.Title, ID: raw.ID, Level: raw.Level, Query: q}, nil
}

// compileSelection turns one named detection block into a Node:
// a map ANDs its fields, a list of maps ORs them.
func compileSelection(name string, v any) (Node, error) {
	if m, ok := v.(map[string]any); ok && len(m) == 0 {
		return nil, fmt.Errorf("selection %q is empty", name)
	}
	if l, ok := v.([]any); ok && len(l) == 0 {
		return nil, fmt.Errorf("selection %q is empty", name)
	}
	switch sel := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(sel))
		for k := range sel {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		nodes := make([]Node, 0, len(keys))
		for _, k := range keys {
			parts := strings.Split(k, "|")
			vals, ok := sel[k].([]any)
			if !ok {
				vals = []any{sel[k]}
			}
			fm, err := NewFieldMatch(parts[0], parts[1:], vals)
			if err != nil {
				return nil, fmt.Errorf("selection %q: %w", name, err)
			}
			nodes = append(nodes, fm)
		}
		return single(nodes, func(ns []Node) Node { return And(ns) }), nil
	case []any:
		nodes := make([]Node, 0, len(sel))
		for _, item := range sel {
			if _, ok := item.(map[string]any); !ok {
				return nil, fmt.Errorf("selection %q: keyword selections not supported", name)
			}
			n, err := compileSelection(name, item)
			if err != nil {
				return nil, err
			}
			nodes = append(nodes, n)
		}
		return single(nodes, func(ns []Node) Node { return Or(ns) }), nil
	}
	return nil, fmt.Errorf("selection %q: unexpected %T", name, v)
}
