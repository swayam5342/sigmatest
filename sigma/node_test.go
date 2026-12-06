package sigma

import (
	"encoding/json"
	"strings"
	"testing"
)

func ev(kv ...any) map[string]any {
	m := map[string]any{}
	for i := 0; i < len(kv); i += 2 {
		m[kv[i].(string)] = kv[i+1]
	}
	return m
}

func mustFM(t *testing.T, field string, mods []string, vals ...any) *FieldMatch {
	t.Helper()
	fm, err := NewFieldMatch(field, mods, vals)
	if err != nil {
		t.Fatalf("NewFieldMatch(%q, %v, %v): %v", field, mods, vals, err)
	}
	return fm
}

func TestFieldMatch(t *testing.T) {
	cases := []struct {
		name, field string
		mods        []string
		vals        []any
		event       map[string]any
		want        bool
	}{
		{"eq exact case-insensitive", "Image", nil, []any{`C:\Windows\cmd.exe`}, ev("Image", `c:\windows\CMD.EXE`), true},
		{"eq is not substring", "Image", nil, []any{"cmd.exe"}, ev("Image", `C:\cmd.exe`), false},
		{"endswith backslash path", "Image", []string{"endswith"}, []any{`\powershell.exe`}, ev("Image", `C:\x\POWERSHELL.EXE`), true},
		{"dot is literal", "Image", []string{"endswith"}, []any{".exe"}, ev("Image", "fooXexe"), false},
		{"parens literal", "Image", []string{"contains"}, []any{`(x86)`}, ev("Image", `C:\Program Files (x86)\a`), true},
		{"wildcard star", "CommandLine", nil, []any{"*-enc *"}, ev("CommandLine", "powershell -enc AAA"), true},
		{"wildcard question", "F", nil, []any{"a?c"}, ev("F", "abc"), true},
		{"escaped star literal", "F", nil, []any{`a\*b`}, ev("F", "a*b"), true},
		{"escaped star not wildcard", "F", nil, []any{`a\*b`}, ev("F", "axxb"), false},
		{"escaped backslash then wildcard", "Image", []string{"startswith"}, []any{`C:\Users\\*\AppData`}, ev("Image", `C:\Users\bob\AppData\x`), true},
		{"escaped backslash is one backslash", "F", nil, []any{`a\\b`}, ev("F", `a\b`), true},
		{"list is OR", "F", []string{"contains"}, []any{"x", "y"}, ev("F", "--y--"), true},
		{"all is AND", "F", []string{"contains", "all"}, []any{"x", "y"}, ev("F", "--y--"), false},
		{"all both present", "F", []string{"contains", "all"}, []any{"x", "y"}, ev("F", "-x-y-"), true},
		{"startswith", "F", []string{"startswith"}, []any{"ab"}, ev("F", "ABc"), true},
		{"re case-sensitive", "F", []string{"re"}, []any{"^abc$"}, ev("F", "ABC"), false},
		{"re matches", "F", []string{"re"}, []any{`^a.c$`}, ev("F", "abc"), true},
		{"int value vs json.Number", "EventID", nil, []any{1}, ev("EventID", json.Number("1")), true},
		{"int not prefix", "EventID", nil, []any{1}, ev("EventID", json.Number("11")), false},
		{"missing field", "F", nil, []any{"x"}, ev("G", "x"), false},
		{"null matches absent", "F", nil, []any{nil}, ev("G", "x"), true},
		{"null fails present", "F", nil, []any{nil}, ev("F", "x"), false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fm := mustFM(t, c.field, c.mods, c.vals...)
			if got := fm.Match(c.event); got != c.want {
				t.Errorf("Match(%v) = %v, want %v", c.event, got, c.want)
			}
		})
	}
}

func TestUnsupportedModifier(t *testing.T) {
	_, err := NewFieldMatch("F", []string{"base64offset"}, []any{"x"})
	if err == nil || !strings.Contains(err.Error(), `unsupported modifier "base64offset"`) {
		t.Fatalf("got err %v", err)
	}
}

func TestBadRegex(t *testing.T) {
	if _, err := NewFieldMatch("F", []string{"re"}, []any{"("}); err == nil {
		t.Fatal("expected error for bad regex")
	}
}

func TestString(t *testing.T) {
	cases := []struct {
		node Node
		want string
	}{
		{mustFM(t, "Image", nil, `C:\a.exe`), `Image="C:\a.exe"`},
		{mustFM(t, "F", []string{"contains"}, "x"), `F="*x*"`},
		{mustFM(t, "F", []string{"startswith"}, "x"), `F="x*"`},
		{mustFM(t, "F", []string{"endswith"}, "x"), `F="*x"`},
		{mustFM(t, "F", []string{"re"}, "^a$"), `F=~/^a$/`},
		{mustFM(t, "F", nil, nil), `F IS NULL`},
		{mustFM(t, "F", []string{"contains"}, "x", "y"), `(F="*x*" OR F="*y*")`},
		{mustFM(t, "F", []string{"contains", "all"}, "x", "y"), `(F="*x*" AND F="*y*")`},
		{And{mustFM(t, "A", nil, "1"), mustFM(t, "B", nil, "2")}, `(A="1" AND B="2")`},
		{Or{mustFM(t, "A", nil, "1")}, `A="1"`},
		{Not{mustFM(t, "A", nil, "1")}, `NOT A="1"`},
	}
	for _, c := range cases {
		if got := c.node.String(); got != c.want {
			t.Errorf("String() = %s, want %s", got, c.want)
		}
	}
}

func TestBoolNodes(t *testing.T) {
	a := mustFM(t, "A", nil, "1")
	b := mustFM(t, "B", nil, "1")
	for _, c := range []struct {
		e                   map[string]any
		and, or, notA, notB bool
	}{
		{ev("A", "1", "B", "1"), true, true, false, false},
		{ev("A", "1"), false, true, false, true},
		{ev("B", "1"), false, true, true, false},
		{ev(), false, false, true, true},
	} {
		if got := (And{a, b}).Match(c.e); got != c.and {
			t.Errorf("And %v = %v", c.e, got)
		}
		if got := (Or{a, b}).Match(c.e); got != c.or {
			t.Errorf("Or %v = %v", c.e, got)
		}
		if got := (Not{a}).Match(c.e); got != c.notA {
			t.Errorf("Not A %v = %v", c.e, got)
		}
		if got := (Not{b}).Match(c.e); got != c.notB {
			t.Errorf("Not B %v = %v", c.e, got)
		}
	}
	if !(And{}).Match(ev()) || (Or{}).Match(ev()) {
		t.Error("empty And should match, empty Or should not")
	}
}
