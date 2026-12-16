package sift

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFixture(t *testing.T, root, rel, body string) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func runSigma(t *testing.T, args string) string {
	t.Helper()
	out, err := newSigmaCheckTool(sigmaWorkspace(t)).Execute(context.Background(), json.RawMessage(args))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func wantSigma(t *testing.T, out string, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(out, w) {
			t.Fatalf("missing %q:\n%s", w, out)
		}
	}
}

// The failure at line 1 has a sudo 30s later & no MFA; line 4's sudo is followed
// by an MFA success inside the window, & line 3 has no sudo near it at all.
func TestSigmaNearKeepsEventsWithTheRightNeighbours(t *testing.T) {
	out := runSigma(t, `{"rules":"near/rules","events":"near/events.jsonl"}`)
	wantSigma(t, out, "1 rules, 1 valid", "matched 2 of 8 events (near sudo and not mfa within 2m0s); lines 1, 7\n")
}

func TestSigmaNearGrammarAndTimeframe(t *testing.T) {
	names := []string{"a", "b", "c"}
	for _, ok := range []string{"near b", "near b and c", "NEAR b and not c"} {
		if _, err := parseSigmaNear(ok, names); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"near", "near not", "near z", "near b c", "near b and", "near b or c"} {
		if _, err := parseSigmaNear(bad, names); err == nil {
			t.Errorf("%q must be refused", bad)
		}
	}
	r := parseSigma([]byte("title: t\nlogsource:\n  product: x\ndetection:\n  a:\n    m: 1\n  b:\n    m: 2\n  condition: a | near b\n"))
	if !strings.Contains(strings.Join(r.problems, "\n"), "near needs a timeframe") {
		t.Errorf("problems = %v", r.problems)
	}
}

func TestSigmaNearNeedsTimestamps(t *testing.T) {
	root := sigmaWorkspace(t)
	untimed := "{\"message\":\"Failed password\"}\n{\"message\":\"sudo\"}\n"
	writeFixture(t, root, "near/untimed.jsonl", untimed)
	out, err := newSigmaCheckTool(root).Execute(context.Background(), json.RawMessage(`{"rules":"near/rules","events":"near/untimed.jsonl"}`))
	if err != nil {
		t.Fatal(err)
	}
	wantSigma(t, out, "not tested: near needs a parseable timestamp")
}

func TestSigmaCorrelationTypes(t *testing.T) {
	out := runSigma(t, `{"rules":"corr/rules","events":"corr/events.jsonl"}`)
	wantSigma(t, out,
		"6 rules, 6 valid, tested against 8 events",
		"(event_count >= 3 by src_ip within 5m0s: 1 groups triggered); lines 1, 2, 3\n",
		"(value_count >= 3 of user by src_ip within 5m0s: 1 groups triggered); lines 1, 2, 3\n",
		"(temporal_ordered by src_ip within 10m0s: 1 groups triggered); lines 1, 2, 3, 4\n",
		"(temporal by src_ip within 1m0s: 1 groups triggered); lines 3, 4\n",
	)
}

func TestSigmaCorrelationNeedsTimestampsAndResolvableRules(t *testing.T) {
	out := runSigma(t, `{"rules":"corr/rules","events":"corr/untimed.jsonl"}`)
	wantSigma(t, out, "not tested: a correlation needs a parseable timestamp")

	r := parseSigma([]byte("title: t\ncorrelation:\n  type: event_count\n  rules: [ghost]\n  timespan: 5m\n  condition:\n    gte: 2\n"))
	resolveCorrelations([]*sigmaRule{&r})
	wantSigma(t, strings.Join(r.problems, "\n"), `"ghost" matches no detection rule`)
}

func TestSigmaCorrelationRefusesWhatItCannotTest(t *testing.T) {
	cases := map[string]string{
		"type: sum": "correlation type sum: want one of",
		"type: value_count\n  condition: {gte: 2}":     "value_count needs condition.field",
		"type: event_count":                            "needs one of gt, gte, lt, lte, eq",
		"type: event_count\n  condition: {gte: x}":     "must be a number",
		"type: event_count\n  condition: {between: 2}": "unknown key",
	}
	for body, want := range cases {
		doc := "title: t\ncorrelation:\n  " + body + "\n  rules: [a]\n  timespan: 5m\n"
		r := parseSigma([]byte(doc))
		if !strings.Contains(strings.Join(r.problems, "\n"), want) {
			t.Errorf("%q: problems = %v, want %q", body, r.problems, want)
		}
	}
	r := parseSigma([]byte("title: t\naction: repeat\n"))
	if !strings.Contains(strings.Join(r.problems, "\n"), "only the global & reset") {
		t.Errorf("action: %v", r.problems)
	}
}

func TestSigmaCorrelationAliasesRenameGroupFields(t *testing.T) {
	c := &sigmaCorrelation{rules: []string{"a", "b"}, groupBy: []string{"user"},
		aliases: map[string]map[string]string{"user": {"a": "TargetUser", "b": "Account"}}}
	if got, _ := c.groupKey(sigmaEvent{"TargetUser": "bob"}, 0); got != "bob" {
		t.Errorf("rule a key = %q", got)
	}
	if got, _ := c.groupKey(sigmaEvent{"Account": "bob"}, 1); got != "bob" {
		t.Errorf("rule b key = %q", got)
	}
	if _, ok := c.groupKey(sigmaEvent{"user": "bob"}, 0); ok {
		t.Error("an event without the aliased field must not group")
	}
}

func TestSigmaCorrelationRefusesNestedRules(t *testing.T) {
	root := sigmaWorkspace(t)
	writeFixture(t, root, "nest/rules.yml", "title: base\nname: base\nlogsource:\n  product: x\ndetection:\n  selection:\n    message: a\n  timeframe: 1m\n  condition: selection | count() > 1\n---\ntitle: wrap\ncorrelation:\n  type: event_count\n  rules: [base]\n  timespan: 5m\n  condition:\n    gte: 1\n")
	writeFixture(t, root, "nest/events.jsonl", "{\"@timestamp\":\"2026-12-15T10:00:00Z\",\"message\":\"a\"}\n")
	out, err := newSigmaCheckTool(root).Execute(context.Background(), json.RawMessage(`{"rules":"nest/rules.yml","events":"nest/events.jsonl"}`))
	if err != nil {
		t.Fatal(err)
	}
	wantSigma(t, out, "not tested: "+errCorrNested.Error())
}

func TestSigmaValueSumAndAvgCorrelations(t *testing.T) {
	root := sigmaWorkspace(t)
	writeFixture(t, root, "sum/rules.yml", "title: up\nname: upload\nlogsource:\n  product: x\ndetection:\n  selection:\n    message: upload\n  condition: selection\n---\ntitle: big total\ncorrelation:\n  type: value_sum\n  rules: [upload]\n  group-by: [src]\n  timespan: 5m\n  condition:\n    gte: 500\n    field: bytes\n---\ntitle: big average\ncorrelation:\n  type: value_avg\n  rules: [upload]\n  group-by: [src]\n  timespan: 5m\n  condition:\n    gt: 150\n    field: bytes\n")
	var ev strings.Builder
	for _, r := range []string{
		`{"@timestamp":"2026-12-15T10:00:00Z","message":"upload","src":"a","bytes":100}`,
		`{"@timestamp":"2026-12-15T10:01:00Z","message":"upload","src":"a","bytes":"200"}`,
		`{"@timestamp":"2026-12-15T10:02:00Z","message":"upload","src":"a","bytes":300}`,
		`{"@timestamp":"2026-12-15T10:02:30Z","message":"upload","src":"b","bytes":10}`,
		`{"@timestamp":"2026-12-15T11:00:00Z","message":"upload","src":"a","bytes":"n/a"}`,
	} {
		ev.WriteString(r + "\n")
	}
	writeFixture(t, root, "sum/events.jsonl", ev.String())
	out, err := newSigmaCheckTool(root).Execute(context.Background(), json.RawMessage(`{"rules":"sum/rules.yml","events":"sum/events.jsonl"}`))
	if err != nil {
		t.Fatal(err)
	}
	wantSigma(t, out,
		"(value_sum >= 500 of bytes by src within 5m0s: 1 groups triggered); lines 1, 2, 3\n",
		"(value_avg > 150 of bytes by src within 5m0s: 1 groups triggered); lines 1, 2, 3\n")
}

func TestSigmaCollectionsShareGlobalFieldsUntilReset(t *testing.T) {
	docs := parseSigmaDocs([]byte("action: global\ntitle: shared\nlevel: high\nlogsource:\n  product: x\n---\ndetection:\n  s:\n    a: 1\n  condition: s\n---\naction: reset\n---\ntitle: alone\ndetection:\n  s:\n    a: 1\n  condition: s\n"))
	if len(docs) != 2 {
		t.Fatalf("got %d documents, want 2", len(docs))
	}
	if len(docs[0].problems) != 0 || docs[0].title != "shared" || docs[0].level != "high" {
		t.Errorf("global fields not merged: %+v", docs[0])
	}
	if !strings.Contains(strings.Join(docs[1].problems, "\n"), "logsource is required") {
		t.Errorf("reset must drop the global logsource: %v", docs[1].problems)
	}
	a := map[string]any{"detection": map[string]any{"keep": 1, "over": 1}}
	got := mergeSigmaMaps(a, map[string]any{"detection": map[string]any{"over": 2, "new": 3}})
	d := got["detection"].(map[string]any)
	if d["keep"] != 1 || d["over"] != 2 || d["new"] != 3 {
		t.Errorf("merge = %v", d)
	}
}
