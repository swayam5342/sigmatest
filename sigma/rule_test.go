package sigma

import (
	"encoding/json"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func compileYAML(t *testing.T, src string) (Node, error) {
	t.Helper()
	var v any
	if err := yaml.Unmarshal([]byte(src), &v); err != nil {
		t.Fatal(err)
	}
	return compileSelection("sel", v)
}

func TestCompileSelectionMap(t *testing.T) {
	n, err := compileYAML(t, "Image|endswith: '\\powershell.exe'\nCommandLine|contains: ['-enc', '-e ']\n")
	if err != nil {
		t.Fatal(err)
	}
	want := `((CommandLine="*-enc*" OR CommandLine="*-e *") AND Image="*\powershell.exe")`
	if got := n.String(); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

func TestCompileSelectionListOfMaps(t *testing.T) {
	n, err := compileYAML(t, "- Image: a\n- Image: b\n")
	if err != nil {
		t.Fatal(err)
	}
	if got := n.String(); got != `(Image="a" OR Image="b")` {
		t.Errorf("got %s", got)
	}
	if !n.Match(ev("Image", "B")) || n.Match(ev("Image", "c")) {
		t.Error("list of maps should OR its maps")
	}
}

func TestCompileSelectionKeywordsUnsupported(t *testing.T) {
	_, err := compileYAML(t, "- mimikatz\n- sekurlsa\n")
	if err == nil || !strings.Contains(err.Error(), "keyword selections not supported") {
		t.Fatalf("got %v", err)
	}
}

func TestCompileSelectionEmpty(t *testing.T) {
	for _, src := range []string{"{}\n", "[]\n"} {
		if _, err := compileYAML(t, src); err == nil || !strings.Contains(err.Error(), "empty") {
			t.Errorf("%q: got %v, want empty-selection error", src, err)
		}
	}
}

func TestCompileSelectionScalarValueTypes(t *testing.T) {
	n, err := compileYAML(t, "EventID: 1\n")
	if err != nil {
		t.Fatal(err)
	}
	if !n.Match(ev("EventID", json.Number("1"))) || n.Match(ev("EventID", json.Number("10"))) {
		t.Error("yaml int should match json.Number exactly")
	}
}

const encodedPS = `title: Encoded PowerShell
id: 1111
level: high
detection:
  sel:
    Image|endswith: '\powershell.exe'
    CommandLine|contains: '-enc'
  filter:
    User: 'NT AUTHORITY\SYSTEM'
  condition: sel and not filter
`

func TestParseRule(t *testing.T) {
	r, err := ParseRule([]byte(encodedPS))
	if err != nil {
		t.Fatal(err)
	}
	if r.Title != "Encoded PowerShell" || r.ID != "1111" || r.Level != "high" {
		t.Errorf("metadata: %+v", r)
	}
	hit := ev("Image", `C:\x\powershell.exe`, "CommandLine", "powershell -enc AA", "User", "bob")
	filtered := ev("Image", `C:\x\powershell.exe`, "CommandLine", "powershell -enc AA", "User", `nt authority\system`)
	if !r.Query.Match(hit) {
		t.Error("expected hit")
	}
	if r.Query.Match(filtered) {
		t.Error("expected filter to suppress")
	}
}

func TestParseRuleMissingCondition(t *testing.T) {
	_, err := ParseRule([]byte("title: x\ndetection:\n  sel:\n    A: 1\n"))
	if err == nil || !strings.Contains(err.Error(), "condition") {
		t.Fatalf("got %v", err)
	}
}

func TestParseRuleConditionNotString(t *testing.T) {
	_, err := ParseRule([]byte("title: x\ndetection:\n  sel:\n    A: 1\n  condition:\n    - sel\n"))
	if err == nil {
		t.Fatal("expected error for list condition")
	}
}

func TestParseRuleBadSelectionNamed(t *testing.T) {
	_, err := ParseRule([]byte("title: x\ndetection:\n  sel:\n    A|base64: 1\n  condition: sel\n"))
	if err == nil || !strings.Contains(err.Error(), `selection "sel"`) || !strings.Contains(err.Error(), `unsupported modifier "base64"`) {
		t.Fatalf("got %v", err)
	}
}
