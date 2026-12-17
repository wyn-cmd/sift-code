package sift

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"reasonix/internal/base/testenv"
	"reasonix/internal/contract/tool"
)

func structuredCall(runID string) tool.AutomatedCall {
	return tool.AutomatedCall{RunID: runID, AckName: "Ada", Model: "m", Effort: "high"}
}

func mustStructured(t *testing.T, root, runID, kind string, args AutomatedWriteArgs) int {
	t.Helper()
	id, _, err := RecordAutomatedStructured(root, structuredCall(runID), kind, args)
	if err != nil {
		t.Fatalf("%s: %v", kind, err)
	}
	return id
}

func TestStructuredHypothesisBlocksDuplicatesAndRequiresReopenEvidence(t *testing.T) {
	root := workspace(t)
	id := mustStructured(t, root, "run-h", LedgerHypothesis, AutomatedWriteArgs{
		Hypothesis: "Auth bypass via reset token", Direction: "auth bypass reset",
	})
	if _, _, err := RecordAutomatedStructured(root, structuredCall("run-h"), LedgerHypothesis, AutomatedWriteArgs{
		Hypothesis: "Another wording", Direction: "Auth Bypass Reset",
	}); err == nil || !strings.Contains(err.Error(), "already open") {
		t.Fatalf("duplicate open hypothesis err = %v, want already open", err)
	}
	if _, _, err := RecordAutomatedStructured(root, structuredCall("run-h"), LedgerHypothesis, AutomatedWriteArgs{
		ID: id, Status: "closed",
	}); err == nil || !strings.Contains(err.Error(), "close_reason") {
		t.Fatalf("close without reason err = %v, want close_reason required", err)
	}
	mustStructured(t, root, "run-h", LedgerHypothesis, AutomatedWriteArgs{ID: id, Status: "closed", CloseReason: "negative_sweep"})
	if _, _, err := RecordAutomatedStructured(root, structuredCall("run-h"), LedgerHypothesis, AutomatedWriteArgs{
		Hypothesis: "Retry reset token", Direction: "auth bypass reset",
	}); err == nil || !strings.Contains(err.Error(), "already closed") {
		t.Fatalf("duplicate closed hypothesis err = %v, want already closed", err)
	}
	if _, _, err := RecordAutomatedStructured(root, structuredCall("run-h"), LedgerHypothesis, AutomatedWriteArgs{
		ID: id, Status: "open", ReopenReason: "new endpoint",
	}); err == nil || !strings.Contains(err.Error(), "new_evidence") {
		t.Fatalf("reopen without evidence err = %v, want new_evidence required", err)
	}
	mustStructured(t, root, "run-h", LedgerHypothesis, AutomatedWriteArgs{
		ID: id, Status: "open", NewEvidence: "reset token accepted on v2 API", ReopenReason: "v2 endpoint is new",
	})
	entries, check, err := ReadLedger(root)
	if err != nil || !check.Intact() {
		t.Fatalf("ledger: %v %+v", err, check)
	}
	last := entries[len(entries)-1]
	data, err := decodeAutomatedData(last.Data)
	if err != nil || data.Status != "open" || data.HypothesisID != id || data.NewEvidence == "" {
		t.Fatalf("reopened data = %+v err=%v", data, err)
	}
}

func TestStructuredEvidenceFindingNegativeAndCoverageValidation(t *testing.T) {
	root := workspace(t)
	if err := AppendAutomatedRecord(root, AutomatedRecord{
		Kind: LedgerStep, RunID: "run-v", AckName: "Ada", Step: 1, Tool: "nuclei_scan",
		Subject: "app.example.com", Result: "ok", OutputText: "matched template xss on /search",
	}); err != nil {
		t.Fatal(err)
	}
	if err := AppendAutomatedRecord(root, AutomatedRecord{
		Kind: LedgerAutomated, RunID: "run-v", AckName: "Ada", Tool: "start", Subject: "goal",
		Detail: "limits steps=10 tokens=1000 cost=1.50 wall=1m0s",
	}); err != nil {
		t.Fatal(err)
	}
	entries, _, _ := ReadLedger(root)
	stepSeq := 0
	for _, e := range entries {
		if e.Kind == LedgerStep {
			stepSeq = e.Seq
		}
	}
	if _, _, err := RecordAutomatedStructured(root, structuredCall("run-v"), LedgerEvidence, AutomatedWriteArgs{Ref: "missing-ref"}); err == nil {
		t.Fatal("evidence with an unresolved ref was accepted")
	}
	evID := mustStructured(t, root, "run-v", LedgerEvidence, AutomatedWriteArgs{Ref: "#" + itoa(stepSeq), Summary: "xss response"})
	if _, _, err := RecordAutomatedStructured(root, structuredCall("run-v"), LedgerFinding, AutomatedWriteArgs{Summary: "Reflected XSS"}); err == nil || !strings.Contains(err.Error(), "evidence") {
		t.Fatalf("finding without evidence err = %v", err)
	}
	if _, _, err := RecordAutomatedStructured(root, structuredCall("run-v"), LedgerFinding, AutomatedWriteArgs{
		Summary: "Reflected XSS", Evidence: []string{"#9999"},
	}); err == nil || !strings.Contains(err.Error(), "does not resolve") && !strings.Contains(err.Error(), "not part of this run") {
		t.Fatalf("finding with unknown evidence err = %v", err)
	}
	findingID := mustStructured(t, root, "run-v", LedgerFinding, AutomatedWriteArgs{
		Summary: "Reflected XSS in /search", Evidence: []string{"#" + itoa(evID)},
		ProofBasis: "executed-live", Confidence: "high",
	})
	entries, _, _ = ReadLedger(root)
	var findingData AutomatedData
	for _, e := range entries {
		if e.Seq == findingID {
			findingData, _ = decodeAutomatedData(e.Data)
		}
	}
	if len(findingData.EvidenceHashes) != 1 || len(findingData.EvidenceHashes[0]) != 64 {
		t.Fatalf("finding hashes = %+v", findingData.EvidenceHashes)
	}

	if _, _, err := RecordAutomatedStructured(root, structuredCall("run-v"), LedgerObservationNegative, AutomatedWriteArgs{Summary: "403"}); err == nil {
		t.Fatal("negative observation without a host was accepted")
	}
	mustStructured(t, root, "run-v", LedgerObservationNegative, AutomatedWriteArgs{
		Host: "app.example.com", Path: "/admin", Method: "post", StatusCode: 403, Outcome: "negative",
		UntestedDimensions: []string{"GET", "other-role"}, Summary: "POST /admin forbidden",
	})
	if _, _, err := RecordAutomatedStructured(root, structuredCall("run-v"), LedgerCoverage, AutomatedWriteArgs{Surface: "app.example.com"}); err == nil {
		t.Fatal("incomplete coverage record was accepted")
	}
	mustStructured(t, root, "run-v", LedgerCoverage, AutomatedWriteArgs{
		Surface: "app.example.com", RiskArea: "auth", Vector: "web",
		WordlistRun: "api.txt", NestedPaths: "under /api/v2", ParametersTested: "id,next",
		MethodMatrix: "GET/POST", StaticDocsJS: "reviewed app.js",
	})
	if err := AppendAutomatedRecord(root, AutomatedRecord{
		Kind: LedgerAutomated, RunID: "run-v", AckName: "Ada", Tool: "budget",
		Detail: "spent tokens=120 cost=0.2000 steps=3",
	}); err != nil {
		t.Fatal(err)
	}
	text, err := newEngagementLogTool(root).Execute(context.Background(), json.RawMessage(`{"view":"automated_state","run_id":"run-v"}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"automated_state: run run-v", "limits: steps=10 tokens=1000 cost=1.50 wall=1m0s",
		"remaining: steps=7 tokens=880 cost=1.3000", "findings:", "Reflected XSS in /search",
		"hashes=[", "observation #", "untested: GET; other-role", "surface=app.example.com",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("automated_state view missing %q:\n%s", want, text)
		}
	}
}

func TestStructuredWritesFailClosedOnBrokenLedger(t *testing.T) {
	root := workspace(t)
	useKeyDir(t, root)
	mustStructured(t, root, "run-t", LedgerAsset, AutomatedWriteArgs{AssetKey: "app.example.com", AssetType: "subdomain"})
	l := newLedger(root)
	rewriteLedger(t, l, func(es []LedgerEntry) []LedgerEntry {
		es[0].Subject = "forged.example.com"
		return es
	})
	if _, _, err := RecordAutomatedStructured(root, structuredCall("run-t"), LedgerFact, AutomatedWriteArgs{Summary: "x"}); err == nil || !strings.Contains(err.Error(), "chain is broken") {
		t.Fatalf("structured write over broken ledger err = %v", err)
	}
}

func TestAutomatedRecordToolIsContextual(t *testing.T) {
	t.Setenv("REASONIX_HOME", testenv.TempDir(t))
	root := workspace(t)
	tl := newAutomatedRecordTool(root)
	if tl.ProviderVisible(context.Background()) {
		t.Fatal("automated_record is visible without an automated run")
	}
	if tl.ProviderVisible(tool.WithAutomatedCall(context.Background(), structuredCall("run-tool"))) != true {
		t.Fatal("automated_record is hidden during an automated run")
	}
	if _, err := tl.Execute(context.Background(), json.RawMessage(`{"kind":"fact","summary":"x"}`)); !errors.Is(err, noActiveAutomatedRun) {
		t.Fatalf("execute without run err = %v", err)
	}
	ctx := tool.WithAutomatedCall(context.Background(), structuredCall("run-tool"))
	out, err := tl.Execute(ctx, json.RawMessage(`{"kind":"fact","summary":"observed admin cookie flag"}`))
	if err != nil || !strings.Contains(out, `"id":1`) || !strings.Contains(out, `"kind":"fact"`) {
		t.Fatalf("execute out=%q err=%v", out, err)
	}
	reg := tool.NewRegistry()
	reg.Add(tl)
	if schemas := reg.ProviderSchemas(context.Background()); len(schemas) != 0 {
		t.Fatalf("registry schema outside an automated run = %+v, want empty", schemas)
	}
	schemas := reg.ProviderSchemas(ctx)
	if len(schemas) != 1 || schemas[0].Name != "automated_record" {
		t.Fatalf("registry schema during an automated run = %+v, want automated_record", schemas)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var digits []byte
	for n > 0 {
		digits = append([]byte{byte('0' + n%10)}, digits...)
		n /= 10
	}
	return string(digits)
}
