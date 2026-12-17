package sift

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"reasonix/internal/contract/tool"
)

func appendGuardStep(t *testing.T, root, runID, tool, target, args, output, result, detail string) {
	t.Helper()
	if err := AppendAutomatedRecord(root, AutomatedRecord{
		Kind: LedgerStep, RunID: runID, AckName: "Ada", Step: 1, Tool: tool, Subject: target,
		Args: args, Result: result, OutputText: output, Detail: detail,
	}); err != nil {
		t.Fatal(err)
	}
}

func TestAutomatedGateConstantBlocksSweepAndNewEvidenceResets(t *testing.T) {
	root := workspace(t)
	runID := "run-gate"
	appendGuardStep(t, root, runID, "nuclei_scan", "app.example.com", `{"target":"app.example.com","path":"/a"}`, "HTTP 403 len 31", "ok", "")
	appendGuardStep(t, root, runID, "nuclei_scan", "app.example.com", `{"target":"app.example.com","path":"/b"}`, "HTTP 403 len 31", "ok", "")

	report, err := AutomatedGuardReportFor(root, runID)
	if err != nil || len(report.GateConstants) != 1 || report.GateConstants[0].Inputs != 2 {
		t.Fatalf("report = %+v err=%v, want one gate_constant with 2 inputs", report, err)
	}
	block := automatedToolBlock(root, runID, "nuclei_scan", json.RawMessage(`{"target":"app.example.com","path":"/c"}`))
	if !strings.Contains(block, "gate_constant") || !strings.Contains(block, "automated_record") {
		t.Fatalf("block = %q, want gate_constant block mentioning automated_record", block)
	}
	if other := automatedToolBlock(root, runID, "nmap_scan", json.RawMessage(`{"target":"app.example.com"}`)); other != "" {
		t.Fatalf("unrelated tool blocked: %q", other)
	}

	// Trusted new evidence resets the derived warning and unblocks the route.
	if _, _, err := RecordAutomatedStructured(root, structuredCall(runID), LedgerFact, AutomatedWriteArgs{
		Summary: "WAF returns identical 403 for all paths on app.example.com",
	}); err != nil {
		t.Fatal(err)
	}
	report, _ = AutomatedGuardReportFor(root, runID)
	if len(report.GateConstants) != 0 {
		t.Fatalf("new evidence did not reset gate_constant: %+v", report.GateConstants)
	}
	if block := automatedToolBlock(root, runID, "nuclei_scan", json.RawMessage(`{"target":"app.example.com","path":"/d"}`)); block != "" {
		t.Fatalf("route stayed blocked after new evidence: %q", block)
	}
}

func TestAutomatedStagnationBlocksRepeatedRouteAndNewEvidenceResets(t *testing.T) {
	root := workspace(t)
	runID := "run-stag"
	for i, out := range []string{"first response", "second response", "third response"} {
		appendGuardStep(t, root, runID, "web_crawl", "app.example.com", `{"target":"app.example.com","path":"/p`+string(rune('0'+i))+`"}`, out, "ok", "")
	}
	report, err := AutomatedGuardReportFor(root, runID)
	if err != nil || len(report.Stagnation) != 1 || report.Stagnation[0].Attempts != 3 {
		t.Fatalf("report = %+v err=%v, want stagnation after 3 attempts", report, err)
	}
	if block := automatedToolBlock(root, runID, "web_crawl", json.RawMessage(`{"target":"app.example.com","path":"/next"}`)); !strings.Contains(block, "stagnation") {
		t.Fatalf("block = %q, want stagnation block", block)
	}
	if _, _, err := RecordAutomatedStructured(root, structuredCall(runID), LedgerFact, AutomatedWriteArgs{
		Summary: "crawl mapped /p0, /p1, /p2 with no new links",
	}); err != nil {
		t.Fatal(err)
	}
	report, _ = AutomatedGuardReportFor(root, runID)
	if len(report.Stagnation) != 0 {
		t.Fatalf("new fact did not reset stagnation: %+v", report.Stagnation)
	}
}

func TestAutomatedEnvironmentalFailureStopsRetryAndNamesOneOperatorCommand(t *testing.T) {
	root := workspace(t)
	runID := "run-env"
	appendGuardStep(t, root, runID, "nuclei_scan", "app.example.com", `{"target":"app.example.com"}`, "", "error", `exec: "nuclei": executable file not found in $PATH`)
	report, err := AutomatedGuardReportFor(root, runID)
	if err != nil || len(report.Environmental) != 1 {
		t.Fatalf("report = %+v err=%v, want environmental failure", report, err)
	}
	env := report.Environmental[0]
	if env.Category != "missing_binary" || env.Command != "sift-code doctor sift" {
		t.Fatalf("environmental finding = %+v", env)
	}
	block := automatedToolBlock(root, runID, "nuclei_scan", json.RawMessage(`{"target":"app.example.com"}`))
	if !strings.Contains(block, "environmental failure") || !strings.Contains(block, "sift-code doctor sift") {
		t.Fatalf("block = %q, want environmental block with one operator command", block)
	}
	if other := automatedToolBlock(root, runID, "nmap_scan", json.RawMessage(`{"target":"app.example.com"}`)); other != "" {
		t.Fatalf("a different tool was blocked by nuclei's failure: %q", other)
	}
	// New evidence for another route does not erase an environment failure.
	if _, _, err := RecordAutomatedStructured(root, structuredCall(runID), LedgerFact, AutomatedWriteArgs{Summary: "nuclei binary missing"}); err != nil {
		t.Fatal(err)
	}
	if block := automatedToolBlock(root, runID, "nuclei_scan", json.RawMessage(`{"target":"app.example.com"}`)); block == "" {
		t.Fatal("environmental failure was cleared by a fact")
	}
	for _, tc := range []struct{ text, category string }{
		{"tls: failed to verify certificate: x509: certificate signed by unknown authority", "tls_or_proxy"},
		{"operation not permitted", "sandbox_or_permission"},
		{"dial tcp 10.0.0.5:443: connect: connection refused", "network_path"},
	} {
		if got, _ := environmentalFailureCategory(tc.text); got != tc.category {
			t.Errorf("category(%q) = %q, want %q", tc.text, got, tc.category)
		}
	}
}

func TestAutomatedNegativeObservationClosesOnlyItsExactTuple(t *testing.T) {
	root := workspace(t)
	runID := "run-obs"
	if _, _, err := RecordAutomatedStructured(root, structuredCall(runID), LedgerObservationNegative, AutomatedWriteArgs{
		Host: "app.example.com", Path: "/admin", Method: "POST", StatusCode: 403,
		Outcome: "negative", UntestedDimensions: []string{"GET", "other-role"}, Summary: "POST /admin forbidden",
	}); err != nil {
		t.Fatal(err)
	}
	entries, _, err := ReadLedger(root)
	if err != nil {
		t.Fatal(err)
	}
	if covered, id := automatedNegativeCovers(entries, runID, "app.example.com", "/admin", "POST", ""); !covered || id == 0 {
		t.Fatalf("exact tuple not covered: covered=%v id=%d", covered, id)
	}
	if covered, _ := automatedNegativeCovers(entries, runID, "app.example.com", "/admin", "GET", ""); covered {
		t.Fatal("GET /admin was over-closed by a POST observation")
	}
	if covered, _ := automatedNegativeCovers(entries, runID, "app.example.com", "/admin", "POST", "other-role"); covered {
		t.Fatal("another actor was over-closed by an unscoped actor observation")
	}
	if _, _, err := RecordAutomatedStructured(root, structuredCall(runID), LedgerObservationNegative, AutomatedWriteArgs{
		Host: "app.example.com", Path: "/login", Method: "POST", Outcome: "negative",
		UntestedDimensions: []string{"POST"}, Summary: "listed method stays open",
	}); err != nil {
		t.Fatal(err)
	}
	entries, _, _ = ReadLedger(root)
	if covered, _ := automatedNegativeCovers(entries, runID, "app.example.com", "/login", "POST", ""); covered {
		t.Fatal("a dimension listed as untested was treated as closed")
	}
}

func TestAutomatedGuardTextRendersWarningsAndBlindspots(t *testing.T) {
	root := workspace(t)
	runID := "run-text"
	appendGuardStep(t, root, runID, "web_crawl", "app.example.com", `{"path":"/a"}`, "same body", "ok", "")
	appendGuardStep(t, root, runID, "web_crawl", "app.example.com", `{"path":"/b"}`, "same body", "ok", "")
	appendGuardStep(t, root, runID, "web_crawl", "app.example.com", `{"path":"/c"}`, "same body", "ok", "")
	if _, _, err := RecordAutomatedStructured(root, structuredCall(runID), LedgerObservationNegative, AutomatedWriteArgs{
		Host: "app.example.com", Path: "/admin", Method: "POST", Outcome: "negative",
		UntestedDimensions: []string{"GET"}, Summary: "forbidden",
	}); err != nil {
		t.Fatal(err)
	}
	text := AutomatedGuardText(root, runID)
	for _, want := range []string{"gate_constant warnings", "stagnation warnings", "open observation blind spots", "untested: GET"} {
		if !strings.Contains(text, want) {
			t.Errorf("guard text missing %q:\n%s", want, text)
		}
	}
	// A clean run has no guard block.
	clean := workspace(t)
	if text := AutomatedGuardText(clean, "run-clean"); text != "" {
		t.Fatalf("clean run guard text = %q, want empty", text)
	}
}

type guardProbeTool struct {
	name string
	ran  *bool
}

func (g guardProbeTool) Name() string        { return g.name }
func (g guardProbeTool) Description() string { return "probe" }
func (g guardProbeTool) Schema() json.RawMessage {
	return json.RawMessage(`{"type":"object"}`)
}
func (g guardProbeTool) ReadOnly() bool { return true }
func (g guardProbeTool) Execute(context.Context, json.RawMessage) (string, error) {
	if g.ran != nil {
		*g.ran = true
	}
	return "ran", nil
}

func TestLedgeredToolApplyAutomatedGuardBeforeExecute(t *testing.T) {
	root := workspace(t)
	runID := "run-ledgered"
	appendGuardStep(t, root, runID, "nuclei_scan", "app.example.com", `{"target":"app.example.com","path":"/a"}`, "same", "ok", "")
	appendGuardStep(t, root, runID, "nuclei_scan", "app.example.com", `{"target":"app.example.com","path":"/b"}`, "same", "ok", "")
	ran := false
	tl := ledgered{Tool: guardProbeTool{name: "nuclei_scan", ran: &ran}, root: root}
	ctx := tool.WithAutomatedCall(context.Background(), structuredCall(runID))
	if _, err := tl.Execute(ctx, json.RawMessage(`{"target":"app.example.com","path":"/c"}`)); err == nil || !strings.Contains(err.Error(), "gate_constant") {
		t.Fatalf("guarded call err = %v, want gate_constant block", err)
	}
	if ran {
		t.Fatal("the guarded tool executed despite the block")
	}
}
