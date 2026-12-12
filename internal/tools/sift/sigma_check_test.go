package sift

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reasonix/internal/base/testenv"
)

func sigmaWorkspace(t *testing.T) string {
	t.Helper()
	root := testenv.TempDir(t)
	src := filepath.Join("testdata", "sigma")
	err := filepath.Walk(src, func(p string, fi os.FileInfo, err error) error {
		if err != nil || fi.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		dst := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		return os.WriteFile(dst, b, 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func TestSigmaRulesMatchTheEventsTheyDescribe(t *testing.T) {
	root := sigmaWorkspace(t)
	out, err := newSigmaCheckTool(root).Execute(context.Background(), json.RawMessage(`{"rules":"rules","events":"events.jsonl"}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"2 rules, 2 valid, tested against 5 events",
		"rules/ssh_brute.yml: valid (SSH login failures from one source, level medium)",
		"matched 1 of 5 events; lines 1\n",
		"rules/encoded_ps.yml: valid",
		"matched 1 of 5 events; lines 4\n",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q:\n%s", want, out)
		}
	}
}

func TestSigmaReportsEveryProblemInABrokenRule(t *testing.T) {
	root := sigmaWorkspace(t)
	out, err := newSigmaCheckTool(root).Execute(context.Background(), json.RawMessage(`{"rules":"bad/broken.yml"}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"INVALID", "status final", "level severe", "logsource needs at least one of", `unknown modifier "containz"`, "aggregations after | are not supported", "no id", `tag "attack.t11"`} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q:\n%s", want, out)
		}
	}
}

func TestSigmaConditionGrammar(t *testing.T) {
	names := []string{"sel_a", "sel_b", "filter"}
	for _, ok := range []string{"sel_a", "1 of sel_*", "all of them", "(sel_a or sel_b) and not filter", "not not sel_a"} {
		if _, err := parseCondition(ok, names); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "sel_c", "sel_a and", "1 of nope*", "any of sel_*", "(sel_a", "sel_a sel_b", "sel_*"} {
		if _, err := parseCondition(bad, names); err == nil {
			t.Errorf("%q must be refused", bad)
		}
	}
}

func TestSigmaValueModifiers(t *testing.T) {
	e := sigmaEvent{"cmd": "Invoke-Thing -NoProfile", "port": 4444.0, "ip": "192.168.1.9", "tags": []any{"a", "b"}}
	cases := []struct {
		key  string
		val  any
		want bool
	}{
		{"cmd|startswith", "invoke-", true},
		{"cmd|cased|startswith", "invoke-", false},
		{"cmd|re", "^Invoke-[A-Z]", true},
		{"port|gte", 4444, true},
		{"port|lt", 1024, false},
		{"ip|cidr", "192.168.0.0/16", true},
		{"missing|exists", false, true},
		{"tags|all", []any{"a", "b"}, true},
		{"tags|all", []any{"a", "c"}, false},
		{"cmd", "Invoke-?hing*", true},
	}
	for _, c := range cases {
		var s sigmaSearch
		set, problems := s.parseFieldSet(map[string]any{c.key: c.val})
		if len(problems) > 0 {
			t.Fatalf("%s: %v", c.key, problems)
		}
		if got := fieldSetMatches(set, e); got != c.want {
			t.Errorf("%s=%v: got %v, want %v", c.key, c.val, got, c.want)
		}
	}
}
