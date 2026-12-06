package main

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

var hitLine = regexp.MustCompile(`(?m)^    line (\d+): `)

// hitsFor returns the hit line numbers printed in the block whose header contains title.
func hitsFor(t *testing.T, out, title string) []int {
	t.Helper()
	for _, block := range strings.Split(out, "\n\n") {
		if !strings.Contains(block, title) {
			continue
		}
		if !strings.Contains(block, "  query: ") {
			t.Errorf("%s: no query line in block:\n%s", title, block)
		}
		lines := []int{}
		for _, m := range hitLine.FindAllStringSubmatch(block, -1) {
			n, _ := strconv.Atoi(m[1])
			lines = append(lines, n)
		}
		return lines
	}
	t.Fatalf("no block for %q in output:\n%s", title, out)
	return nil
}

func TestRunSample(t *testing.T) {
	var out, errb bytes.Buffer
	if err := run("rules", "logs/sample.jsonl", &out, &errb); err != nil {
		t.Fatal(err)
	}
	if errb.Len() != 0 {
		t.Errorf("unexpected stderr: %s", errb.String())
	}
	o := out.String()
	for title, want := range map[string][]int{
		"[high] Encoded PowerShell Command Line":     {2},
		"[critical] LSASS Process Memory Access":     {7},
		"[medium] Office Application Spawning Shell": {4, 10},
		"[low] Whoami Privilege Discovery":           {4, 11},
	} {
		if got := hitsFor(t, o, title); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: hits %v, want %v", title, got, want)
		}
	}
	if !strings.Contains(o, "4 rules, 12 events, 6 hits") {
		t.Errorf("missing summary in:\n%s", o)
	}
}

func TestRunBadInputsContinue(t *testing.T) {
	dir := t.TempDir()
	for _, src := range []string{"rules/lsass_access.yml", "testdata/bad_rule.yml"} {
		data, err := os.ReadFile(src)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, filepath.Base(src)), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var out, errb bytes.Buffer
	if err := run(dir, "testdata/mixed.jsonl", &out, &errb); err != nil {
		t.Fatal(err)
	}
	e := errb.String()
	if !strings.Contains(e, `unsupported modifier "base64offset"`) || !strings.Contains(e, "line 2") {
		t.Errorf("stderr missing expected errors:\n%s", e)
	}
	if got := hitsFor(t, out.String(), "LSASS Process Memory Access"); !reflect.DeepEqual(got, []int{1, 3}) {
		t.Errorf("hits %v, want [1 3]", got)
	}
	if !strings.Contains(out.String(), "1 rules, 2 events, 2 hits") {
		t.Errorf("summary wrong:\n%s", out.String())
	}
}

func writeLog(t *testing.T, lines ...string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "log.jsonl")
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

const lsassHit = `{"EventID":10,"TargetImage":"C:\\Windows\\System32\\lsass.exe"}`

func TestRunLongLineContinues(t *testing.T) {
	long := `{"x":"` + strings.Repeat("a", 2<<20) + `"}`
	var out, errb bytes.Buffer
	if err := run("rules", writeLog(t, lsassHit, long, lsassHit), &out, &errb); err != nil {
		t.Fatal(err)
	}
	if got := hitsFor(t, out.String(), "LSASS Process Memory Access"); !reflect.DeepEqual(got, []int{1, 3}) {
		t.Errorf("hits %v, want [1 3]", got)
	}
	if !strings.Contains(out.String(), "3 events") {
		t.Errorf("long line should still be an event:\n%s", out.String())
	}
}

func TestRunRejectsMalformedLines(t *testing.T) {
	var out, errb bytes.Buffer
	log := writeLog(t, lsassHit+` trailing junk`, `null`, lsassHit)
	if err := run("rules", log, &out, &errb); err != nil {
		t.Fatal(err)
	}
	e := errb.String()
	if !strings.Contains(e, "line 1:") || !strings.Contains(e, "line 2:") {
		t.Errorf("stderr should report lines 1 and 2:\n%s", e)
	}
	if got := hitsFor(t, out.String(), "LSASS Process Memory Access"); !reflect.DeepEqual(got, []int{3}) {
		t.Errorf("hits %v, want [3]", got)
	}
	if !strings.Contains(out.String(), "1 events") {
		t.Errorf("only line 3 should be an event:\n%s", out.String())
	}
}

func TestRunMissingLogFile(t *testing.T) {
	var out, errb bytes.Buffer
	if err := run("rules", "nope.jsonl", &out, &errb); err == nil {
		t.Fatal("expected error for missing log file")
	}
}

func TestRunNoRules(t *testing.T) {
	var out, errb bytes.Buffer
	if err := run(t.TempDir(), "logs/sample.jsonl", &out, &errb); err == nil {
		t.Fatal("expected error when no rules load")
	}
}
