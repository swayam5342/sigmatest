// Package sigma compiles Sigma detection rules into an AST that can both
// render itself as a query string and evaluate log events.
package sigma

import (
	"fmt"
	"regexp"
	"strings"
)

// Node is one piece of a compiled rule. String renders the query and Match
// evaluates it, so the printed query is exactly the logic that runs.
type Node interface {
	Match(ev map[string]any) bool
	String() string
}

type And []Node
type Or []Node
type Not struct{ N Node }

func (a And) Match(ev map[string]any) bool {
	for _, n := range a {
		if !n.Match(ev) {
			return false
		}
	}
	return true
}

func (o Or) Match(ev map[string]any) bool {
	for _, n := range o {
		if n.Match(ev) {
			return true
		}
	}
	return false
}

func (n Not) Match(ev map[string]any) bool { return !n.N.Match(ev) }

func (a And) String() string { return join(a, " AND ") }
func (o Or) String() string  { return join(o, " OR ") }
func (n Not) String() string { return "NOT " + n.N.String() }

func join(nodes []Node, sep string) string {
	if len(nodes) == 1 {
		return nodes[0].String()
	}
	parts := make([]string, len(nodes))
	for i, n := range nodes {
		parts[i] = n.String()
	}
	return "(" + strings.Join(parts, sep) + ")"
}

// FieldMatch tests one event field against one or more values.
type FieldMatch struct {
	Field  string
	Op     string   // "eq" | "contains" | "startswith" | "endswith" | "re" | "null"
	Values []string // original values, for String()
	All    bool     // true: every value must match (AND); false: any (OR)
	res    []*regexp.Regexp
}

// NewFieldMatch builds a matcher from a Sigma field key's modifiers and its values.
func NewFieldMatch(field string, mods []string, values []any) (*FieldMatch, error) {
	fm := &FieldMatch{Field: field, Op: "eq"}
	for _, m := range mods {
		switch m {
		case "all":
			fm.All = true
		case "contains", "startswith", "endswith", "re":
			if fm.Op != "eq" {
				return nil, fmt.Errorf("field %q: conflicting modifiers %q and %q", field, fm.Op, m)
			}
			fm.Op = m
		default:
			return nil, fmt.Errorf("field %q: unsupported modifier %q", field, m)
		}
	}
	if len(values) == 1 && values[0] == nil {
		fm.Op = "null"
		return fm, nil
	}
	for _, v := range values {
		if v == nil {
			return nil, fmt.Errorf("field %q: null mixed with other values is not supported", field)
		}
		s := fmt.Sprint(v)
		var pattern string
		switch fm.Op {
		case "re":
			pattern = s
		case "eq":
			pattern = "(?is)^" + wildcardToRegex(s) + "$"
		case "contains":
			pattern = "(?is)" + wildcardToRegex(s)
		case "startswith":
			pattern = "(?is)^" + wildcardToRegex(s)
		case "endswith":
			pattern = "(?is)" + wildcardToRegex(s) + "$"
		}
		re, err := regexp.Compile(pattern)
		if err != nil {
			return nil, fmt.Errorf("field %q: bad value %q: %w", field, s, err)
		}
		fm.Values = append(fm.Values, s)
		fm.res = append(fm.res, re)
	}
	return fm, nil
}

// wildcardToRegex follows Sigma escaping: \* \? \\ are literal *, ?, \;
// any other backslash is a literal backslash.
func wildcardToRegex(v string) string {
	var b, lit strings.Builder
	flush := func() { b.WriteString(regexp.QuoteMeta(lit.String())); lit.Reset() }
	for i := 0; i < len(v); i++ {
		switch c := v[i]; {
		case c == '\\' && i+1 < len(v) && (v[i+1] == '*' || v[i+1] == '?' || v[i+1] == '\\'):
			lit.WriteByte(v[i+1])
			i++
		case c == '*':
			flush()
			b.WriteString(".*")
		case c == '?':
			flush()
			b.WriteString(".")
		default:
			lit.WriteByte(c)
		}
	}
	flush()
	return b.String()
}

func (f *FieldMatch) Match(ev map[string]any) bool {
	raw, ok := ev[f.Field]
	if f.Op == "null" {
		return !ok || raw == nil
	}
	if !ok || raw == nil {
		return false
	}
	s := fmt.Sprint(raw)
	for _, re := range f.res {
		if re.MatchString(s) != f.All {
			return !f.All // OR: first hit wins; AND: first miss loses
		}
	}
	return f.All
}

func (f *FieldMatch) String() string {
	if f.Op == "null" {
		return f.Field + " IS NULL"
	}
	parts := make([]string, len(f.Values))
	for i, v := range f.Values {
		switch f.Op {
		case "re":
			parts[i] = f.Field + "=~/" + v + "/"
		case "contains":
			parts[i] = f.Field + `="*` + v + `*"`
		case "startswith":
			parts[i] = f.Field + `="` + v + `*"`
		case "endswith":
			parts[i] = f.Field + `="*` + v + `"`
		default:
			parts[i] = f.Field + `="` + v + `"`
		}
	}
	if len(parts) == 1 {
		return parts[0]
	}
	sep := " OR "
	if f.All {
		sep = " AND "
	}
	return "(" + strings.Join(parts, sep) + ")"
}
