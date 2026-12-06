package sigma

import (
	"strings"
	"testing"
)

func testSels(t *testing.T) map[string]Node {
	return map[string]Node{
		"sel":    mustFM(t, "S", nil, "0"),
		"sel_a":  mustFM(t, "A", nil, "1"),
		"sel_b":  mustFM(t, "B", nil, "2"),
		"filter": mustFM(t, "F", nil, "3"),
	}
}

func TestParseCondition(t *testing.T) {
	sels := testSels(t)
	S := func(n string) string { return sels[n].String() }
	cases := map[string]string{
		"sel":                       S("sel"),
		"sel and not filter":        "(" + S("sel") + " AND NOT " + S("filter") + ")",
		"sel or filter and sel_a":   "(" + S("sel") + " OR (" + S("filter") + " AND " + S("sel_a") + "))",
		"not sel or filter":         "(NOT " + S("sel") + " OR " + S("filter") + ")",
		"(sel or filter) and sel_a": "((" + S("sel") + " OR " + S("filter") + ") AND " + S("sel_a") + ")",
		"1 of sel_*":                "(" + S("sel_a") + " OR " + S("sel_b") + ")",
		"all of sel_*":              "(" + S("sel_a") + " AND " + S("sel_b") + ")",
		"1 of them":                 "(" + S("filter") + " OR " + S("sel") + " OR " + S("sel_a") + " OR " + S("sel_b") + ")",
	}
	for cond, want := range cases {
		n, err := ParseCondition(cond, sels)
		if err != nil {
			t.Errorf("%q: %v", cond, err)
			continue
		}
		if got := n.String(); got != want {
			t.Errorf("%q:\n got  %s\n want %s", cond, got, want)
		}
	}
}

func TestParseConditionErrors(t *testing.T) {
	sels := testSels(t)
	cases := map[string]string{ // condition -> substring of error ("" = any error)
		"sel and":           "",
		"sel and nope":      `unknown selection "nope"`,
		"1 of nomatch_*":    `no selection matches "nomatch_*"`,
		"(sel":              "",
		"sel filter":        "",
		"2 of sel_*":        "",
		"sel | count() > 5": "aggregation not supported",
		"":                  "",
	}
	for cond, want := range cases {
		_, err := ParseCondition(cond, sels)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got err %v, want containing %q", cond, err, want)
		}
	}
}

func TestParseConditionKeywordCase(t *testing.T) {
	sels := testSels(t)
	a, err1 := ParseCondition("sel AND NOT filter", sels)
	b, err2 := ParseCondition("sel and not filter", sels)
	if err1 != nil || err2 != nil || a.String() != b.String() {
		t.Fatalf("%v %v / %v %v", a, err1, b, err2)
	}
}
