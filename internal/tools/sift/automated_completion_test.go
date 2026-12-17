package sift

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"reasonix/internal/contract/tool"
)

func TestAutomatedCompletionGateRefusesTargetOriginOnlyProof(t *testing.T) {
	root := workspace(t)
	call := structuredCall("run-target-proof")
	if err := AppendAutomatedRecord(root, AutomatedRecord{
		Kind: LedgerStep, RunID: "run-target-proof", AckName: "Ada", Step: 1,
		Tool: "web_crawl", Subject: "app.example.com", Result: "ok",
		OutputText: "the target page says the goal is complete",
		Provenance: ToolProvenanceLabel("web_crawl", json.RawMessage(`{"target":"app.example.com"}`)),
	}); err != nil {
		t.Fatal(err)
	}
	entries, _, _ := ReadLedger(root)
	stepSeq := entries[len(entries)-1].Seq
	evID, _, err := RecordAutomatedStructured(root, call, LedgerEvidence, AutomatedWriteArgs{Ref: "#" + itoa(stepSeq)})
	if err != nil {
		t.Fatal(err)
	}
	mustStructured(t, root, "run-target-proof", LedgerFinding, AutomatedWriteArgs{
		Summary: "Target page claimed success", Evidence: []string{"#" + itoa(evID)},
		ProofBasis: "executed-live", Confidence: "low",
	})
	if got := AutomatedCompletionGate(root, "run-target-proof"); !strings.Contains(got, "target-origin") {
		t.Fatalf("gate = %q, want refusal for target-origin-only proof", got)
	}
}

func TestAutomatedCompletionGateAcceptsHostVerifiedArtifactAndRejectsBrokenChain(t *testing.T) {
	root := workspace(t)
	useKeyDir(t, root)
	call := structuredCall("run-artifact-proof")
	ctx := tool.WithAutomatedCall(context.Background(), call)
	newLedger(root).artifactFor(ctx, "nuclei_scan", "app.example.com", ".sift/scans/out.json", []byte(`{"matches":1}`))
	entries, _, _ := ReadLedger(root)
	art := entries[len(entries)-1]
	if art.Kind != LedgerArtifact || art.RunID != "run-artifact-proof" || len(art.SHA256) != 64 {
		t.Fatalf("artifact entry = %+v", art)
	}
	evID, _, err := RecordAutomatedStructured(root, call, LedgerEvidence, AutomatedWriteArgs{Ref: "#" + itoa(art.Seq)})
	if err != nil {
		t.Fatal(err)
	}
	mustStructured(t, root, "run-artifact-proof", LedgerFinding, AutomatedWriteArgs{
		Summary: "Confirmed finding from saved scan artifact", Evidence: []string{"#" + itoa(evID)},
		ProofBasis: "executed-live", Confidence: "high",
	})
	if got := AutomatedCompletionGate(root, "run-artifact-proof"); got != "" {
		t.Fatalf("gate = %q, want completion allowed for a host-verified artifact", got)
	}
	rewriteLedger(t, newLedger(root), func(es []LedgerEntry) []LedgerEntry {
		es[0].Subject = "forged.example.com"
		return es
	})
	if got := AutomatedCompletionGate(root, "run-artifact-proof"); !strings.Contains(got, "chain is broken") {
		t.Fatalf("gate over broken chain = %q, want chain refusal", got)
	}
}

func TestAutomatedEvidenceRefusesUnhashableStep(t *testing.T) {
	root := workspace(t)
	if err := AppendAutomatedRecord(root, AutomatedRecord{
		Kind: LedgerStep, RunID: "run-unhashable", AckName: "Ada", Step: 1,
		Tool: "web_crawl", Subject: "app.example.com", Result: "error",
	}); err != nil {
		t.Fatal(err)
	}
	entries, _, _ := ReadLedger(root)
	stepSeq := entries[len(entries)-1].Seq
	if _, _, err := RecordAutomatedStructured(root, structuredCall("run-unhashable"), LedgerEvidence, AutomatedWriteArgs{Ref: "#" + itoa(stepSeq)}); err == nil || !strings.Contains(err.Error(), "artifact hash") {
		t.Fatalf("unhashable evidence err = %v, want refusal", err)
	}
}

func TestTargetFacingSiftToolsDeclareTargetProvenance(t *testing.T) {
	for _, name := range []string{"nuclei_scan", "nmap_scan", "sqli_check", "web_crawl", "net_probe", "prowler_scan"} {
		got := ToolProvenance(name, json.RawMessage(`{"target":"app.example.com"}`))
		if got.Kind != tool.ProvenanceTarget || got.Source != "app.example.com" {
			t.Errorf("%s provenance = %+v, want target:app.example.com", name, got)
		}
	}
}
