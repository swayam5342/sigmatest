// Command sigmatest converts Sigma rules to a readable query and shows which
// events in a JSON Lines log trigger each rule.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"

	"sigmatest/sigma"
)

func main() {
	rules := flag.String("rules", "rules", "directory of Sigma rule .yml files")
	logs := flag.String("logs", "logs/sample.jsonl", "JSON Lines log file")
	flag.Parse()
	if err := run(*rules, *logs, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

type event struct {
	line   int
	raw    string
	fields map[string]any
}

func run(rulesDir, logPath string, stdout, stderr io.Writer) error {
	paths, err := filepath.Glob(filepath.Join(rulesDir, "*.yml"))
	if err != nil {
		return err
	}
	sort.Strings(paths)
	var rules []*sigma.Rule
	for _, p := range paths {
		r, err := sigma.LoadRule(p)
		if err != nil {
			fmt.Fprintln(stderr, "skipping rule:", err)
			continue
		}
		rules = append(rules, r)
	}
	if len(rules) == 0 {
		return fmt.Errorf("no rules loaded from %s", rulesDir)
	}

	events, err := readEvents(logPath, stderr)
	if err != nil {
		return err
	}

	total := 0
	for _, r := range rules {
		var hits []event
		for _, e := range events {
			if r.Query.Match(e.fields) {
				hits = append(hits, e)
			}
		}
		total += len(hits)
		fmt.Fprintf(stdout, "[%s] %s  (%s)\n", r.Level, r.Title, filepath.ToSlash(r.Path))
		fmt.Fprintf(stdout, "  query: %s\n", r.Query)
		fmt.Fprintf(stdout, "  hits:  %d\n", len(hits))
		for _, h := range hits {
			fmt.Fprintf(stdout, "    line %d: %s\n", h.line, h.raw)
		}
		fmt.Fprintln(stdout)
	}
	fmt.Fprintf(stdout, "%d rules, %d events, %d hits\n", len(rules), len(events), total)
	return nil
}

// readEvents parses one JSON object per line; bad lines are reported and skipped.
func readEvents(path string, stderr io.Writer) ([]event, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var events []event
	r := bufio.NewReader(f) // ReadBytes, not Scanner: no line-length cap to abort the run
	for n := 1; ; n++ {
		raw, readErr := r.ReadBytes('\n')
		if readErr != nil && readErr != io.EOF {
			return nil, readErr
		}
		raw = bytes.TrimRight(raw, "\r\n")
		if len(bytes.TrimSpace(raw)) > 0 {
			if fields, err := parseEvent(raw); err != nil {
				fmt.Fprintf(stderr, "%s: line %d: %v\n", path, n, err)
			} else {
				events = append(events, event{line: n, raw: string(raw), fields: fields})
			}
		}
		if readErr == io.EOF {
			return events, nil
		}
	}
}

// parseEvent accepts exactly one JSON object per line.
func parseEvent(raw []byte) (map[string]any, error) {
	var fields map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber() // keep numbers as exact text so EventID 1 never looks like 1.0 or 1e+00
	if err := dec.Decode(&fields); err != nil {
		return nil, err
	}
	if fields == nil {
		return nil, fmt.Errorf("not a JSON object")
	}
	if dec.More() {
		return nil, fmt.Errorf("trailing data after JSON object")
	}
	return fields, nil
}
