package sift

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

func TestAutomatedLedgerRedactsArgsBoundsOutputAndChains(t *testing.T) {
	root := workspace(t)
	long := strings.Repeat("output-", 500)
	if err := AppendAutomatedRecord(root, AutomatedRecord{
		Kind: LedgerAutomated, RunID: "run-1", AckName: "Ada", Tool: "start", Subject: "get in",
		Detail: "limits steps=2 tokens=100", Model: "m", Effort: "high",
	}); err != nil {
		t.Fatal(err)
	}
	if err := AppendAutomatedRecord(root, AutomatedRecord{
		Kind: LedgerStep, RunID: "run-1", AckName: "Ada", Step: 1, Tool: "nuclei_scan",
		Subject: "10.0.0.5", Args: `{"password":"supersecret123","target":"10.0.0.5"}`,
		Result: "ok", OutputText: long, ScopeDecision: "in-scope", Model: "m", Effort: "high",
	}); err != nil {
		t.Fatal(err)
	}
	if err := AppendAutomatedRecord(root, AutomatedRecord{
		Kind: LedgerAutomated, RunID: "run-1", AckName: "Ada", Tool: "stop", Result: "goal complete",
	}); err != nil {
		t.Fatal(err)
	}
	entries, check, err := ReadLedger(root)
	if err != nil || len(entries) != 3 || !check.Intact() {
		t.Fatalf("entries=%d check=%+v err=%v", len(entries), check, err)
	}
	step := entries[1]
	if strings.Contains(step.Args, "supersecret123") {
		t.Fatalf("args kept a secret: %q", step.Args)
	}
	if len(step.Output) > automatedFieldMax+16 {
		t.Fatalf("output was not bounded: %d chars", len(step.Output))
	}
	want := sha256.Sum256([]byte(long))
	if step.OutputSHA256 != hex.EncodeToString(want[:]) {
		t.Fatalf("output hash = %q, want hash of the full output", step.OutputSHA256)
	}
	if step.RunID != "run-1" || step.AckName != "Ada" || step.Step != 1 || step.ScopeDecision != "in-scope" || step.Model != "m" || step.Effort != "high" {
		t.Fatalf("step lost run fields: %+v", step)
	}
	text := renderLedgerForRun(entries, check, "", "", "run-1", 10)
	for _, want := range []string{"run=run-1", "acknowledged_by=Ada", "step=1", "scope=in-scope", "output_sha256=", "model=m", "effort=high"} {
		if !strings.Contains(text, want) {
			t.Errorf("rendered automated log lacks %q:\n%s", want, text)
		}
	}
	if other := renderLedgerForRun(entries, check, "", "", "run-other", 10); strings.Contains(other, "run=run-1") {
		t.Errorf("run filter leaked another run:\n%s", other)
	}
}

func TestAutomatedLedgerTamperingIsDetected(t *testing.T) {
	root := workspace(t)
	useKeyDir(t, root)
	if err := AppendAutomatedRecord(root, AutomatedRecord{Kind: LedgerStep, RunID: "run-1", AckName: "Ada", Step: 1, Tool: "nmap_scan", Result: "ok"}); err != nil {
		t.Fatal(err)
	}
	l := newLedger(root)
	rewriteLedger(t, l, func(es []LedgerEntry) []LedgerEntry {
		es[0].Result = "error"
		return es
	})
	if _, check, err := ReadLedger(root); err != nil || check.Intact() || check.BrokenAt != 1 || !strings.Contains(check.Problem, "without this machine's ledger key") {
		t.Fatalf("tampered automated entry passed: check=%+v err=%v", check, err)
	}
}

func TestScopeCoversMatchesScannerRules(t *testing.T) {
	for _, tc := range []struct {
		scope []string
		host  string
		addrs []string
		want  bool
	}{
		{[]string{"10.20.0.0/24"}, "10.20.0.5", []string{"10.20.0.5"}, true},
		{[]string{"*.example.com"}, "app.example.com", nil, true},
		{[]string{"10.20.0.0/24"}, "10.99.0.5", []string{"10.99.0.5"}, false},
	} {
		if got := ScopeCovers(tc.scope, tc.host, tc.addrs); got != tc.want {
			t.Errorf("ScopeCovers(%v,%s,%v) = %v, want %v", tc.scope, tc.host, tc.addrs, got, tc.want)
		}
	}
}
