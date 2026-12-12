package sift

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

const kubeBenchFixture = `{"Controls":[{"id":"1","text":"Control Plane","tests":[{"section":"1.2","desc":"API Server","results":[
 {"test_number":"1.2.1","test_desc":"Ensure anonymous-auth is false","status":"FAIL","scored":true,"remediation":"Set --anonymous-auth=false"},
 {"test_number":"1.2.2","test_desc":"Ensure token auth file unset","status":"PASS","scored":true},
 {"test_number":"1.2.3","test_desc":"Ensure audit log","status":"WARN","scored":false,"reason":"permission denied"}]}]}],
 "Totals":{"total_pass":1,"total_fail":1,"total_warn":1,"total_info":0}}`

func TestKubeBenchListsFailuresAndWarningsWithFixes(t *testing.T) {
	root := workspace(t, "x")
	argsFile, _ := fakeScanner(t, "kube-bench", kubeBenchFixture, 0)
	out, err := newKubeBenchTool(scannerHost{root: root}).Execute(context.Background(), json.RawMessage(`{"targets":["master"],"benchmark":"cis-1.9"}`))
	if err != nil {
		t.Fatal(err)
	}
	if args := strings.Join(readLines(t, argsFile), " "); args != "run --json --targets master --benchmark cis-1.9" {
		t.Fatalf("argv = %q", args)
	}
	for _, want := range []string{"PASS=1 FAIL=1 WARN=1", "[FAIL] 1.2.1 Ensure anonymous-auth is false (scored); fix: Set --anonymous-auth=false", "[WARN] 1.2.3 Ensure audit log (not scored); reason: permission denied"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "1.2.2") {
		t.Fatalf("PASS checks are not listed by default:\n%s", out)
	}
}

func TestKubeBenchRejectsArgumentsThatCouldBecomeFlags(t *testing.T) {
	for _, raw := range []string{`{"targets":["--config=/x"]}`, `{"benchmark":"--outputfile=/tmp/x"}`} {
		if _, err := kubeBenchArgv(mustTargets(raw)); err == nil {
			t.Fatalf("%s must be refused", raw)
		}
	}
}

func mustTargets(raw string) ([]string, string) {
	var a struct {
		Targets   []string `json:"targets"`
		Benchmark string   `json:"benchmark"`
	}
	_ = json.Unmarshal([]byte(raw), &a)
	return a.Targets, a.Benchmark
}
