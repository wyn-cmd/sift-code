package sift

import (
	"context"
	"encoding/json"
	"testing"

	"reasonix/internal/contract/tool"
)

func appendReviewEntry(t *testing.T, root, runID, kind string, data AutomatedData) int {
	t.Helper()
	raw, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	seq, err := newLedger(root).appendSeq(LedgerEntry{
		Kind: kind, RunID: runID, AckName: "Ada", Tool: "automated_record",
		Result: "recorded", Data: string(raw),
	})
	if err != nil {
		t.Fatal(err)
	}
	return seq
}

func reviewCodes(r AutomatedReviewResult) map[string]bool {
	out := map[string]bool{}
	for _, i := range r.Issues {
		out[i.Code] = true
	}
	return out
}

func artifactEvidenceCall(runID string) context.Context {
	return tool.WithAutomatedCall(context.Background(), structuredCall(runID))
}

func TestAutomatedAdversarialReview(t *testing.T) {
	t.Run("version only finding", func(t *testing.T) {
		root := workspace(t)
		newLedger(root).artifactFor(artifactEvidenceCall("run-version"), "nuclei_scan", "app.example.com", ".sift/scans/out.json", []byte(`{"matches":1}`))
		evID := mustStructured(t, root, "run-version", LedgerEvidence, AutomatedWriteArgs{Ref: "#1"})
		mustStructured(t, root, "run-version", LedgerFinding, AutomatedWriteArgs{
			Summary: "Version 1.2.3 is vulnerable", Evidence: []string{"#" + itoa(evID)}, ProofBasis: "static-analysis-unexecuted",
		})
		got := AutomatedAdversarialReview(root, "run-version")
		if got.OK() || !reviewCodes(got)["version_only"] {
			t.Fatalf("review = %+v, want version_only rejection", got)
		}
	})

	t.Run("missing evidence", func(t *testing.T) {
		root := workspace(t)
		appendReviewEntry(t, root, "run-missing", LedgerFinding, AutomatedData{
			Summary: "Unsupported finding", ProofBasis: "executed-live",
		})
		got := AutomatedAdversarialReview(root, "run-missing")
		if got.OK() || !reviewCodes(got)["missing_evidence"] {
			t.Fatalf("review = %+v, want missing_evidence rejection", got)
		}
	})

	t.Run("unclosed coverage observation", func(t *testing.T) {
		root := workspace(t)
		mustStructured(t, root, "run-coverage", LedgerObservationNegative, AutomatedWriteArgs{
			Host: "app.example.com", Path: "/admin", Method: "POST", Outcome: "negative",
			UntestedDimensions: []string{"GET", "other-role"}, Summary: "POST denied",
		})
		got := AutomatedAdversarialReview(root, "run-coverage")
		if got.OK() || !reviewCodes(got)["unclosed_coverage"] {
			t.Fatalf("review = %+v, want unclosed_coverage rejection", got)
		}
	})

	t.Run("unclosed coverage record", func(t *testing.T) {
		root := workspace(t)
		appendReviewEntry(t, root, "run-coverage-record", LedgerCoverage, AutomatedData{
			Surface: "app.example.com", WordlistRun: "api.txt",
		})
		got := AutomatedAdversarialReview(root, "run-coverage-record")
		if got.OK() || !reviewCodes(got)["unclosed_coverage"] {
			t.Fatalf("review = %+v, want unclosed_coverage rejection", got)
		}
	})

	t.Run("duplicate closed hypothesis retry", func(t *testing.T) {
		root := workspace(t)
		id := mustStructured(t, root, "run-retry", LedgerHypothesis, AutomatedWriteArgs{
			Hypothesis: "Auth bypass via reset token", Direction: "auth bypass reset",
		})
		mustStructured(t, root, "run-retry", LedgerHypothesis, AutomatedWriteArgs{
			ID: id, Status: "closed", CloseReason: "negative_sweep",
		})
		mustStructured(t, root, "run-retry", LedgerAttempt, AutomatedWriteArgs{
			ID: id, Direction: "auth bypass reset", Summary: "try reset token again", Outcome: "continue",
		})
		got := AutomatedAdversarialReview(root, "run-retry")
		if got.OK() || !reviewCodes(got)["duplicate_closed_hypothesis"] {
			t.Fatalf("review = %+v, want duplicate_closed_hypothesis rejection", got)
		}
	})

	t.Run("valid evidence passes", func(t *testing.T) {
		root := workspace(t)
		newLedger(root).artifactFor(artifactEvidenceCall("run-valid"), "nuclei_scan", "app.example.com", ".sift/scans/out.json", []byte(`{"matches":1}`))
		evID := mustStructured(t, root, "run-valid", LedgerEvidence, AutomatedWriteArgs{Ref: "#1"})
		mustStructured(t, root, "run-valid", LedgerFinding, AutomatedWriteArgs{
			Summary: "Confirmed finding from saved scan artifact", Evidence: []string{"#" + itoa(evID)},
			ProofBasis: "executed-live", Confidence: "high",
		})
		got := AutomatedAdversarialReview(root, "run-valid")
		if !got.OK() {
			t.Fatalf("review = %+v, want valid evidence to pass", got)
		}
		if got := AutomatedCompletionGate(root, "run-valid"); got != "" {
			t.Fatalf("completion gate = %q, want adversarial review to support completion", got)
		}
	})
}
