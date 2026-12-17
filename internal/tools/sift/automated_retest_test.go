package sift

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestAutomatedRetestRequiresNegativeControl(t *testing.T) {
	root := workspace(t)
	call := structuredCall("run-retest")
	for _, verdict := range []string{"reproduced", "fixed", "inconclusive"} {
		if _, _, err := RecordAutomatedStructured(root, call, LedgerRetest, AutomatedWriteArgs{
			Verdict:   verdict,
			Requests:  []string{"GET /search?q=canary"},
			Responses: []string{"200 reflected canary"},
		}); err == nil || !strings.Contains(err.Error(), "negative control") {
			t.Fatalf("retest %s without control err = %v, want negative-control refusal", verdict, err)
		}
	}
}

func TestAutomatedRetestRecordsVerdictWithCitations(t *testing.T) {
	root := workspace(t)
	call := structuredCall("run-retest-ok")
	id, _, err := RecordAutomatedStructured(root, call, LedgerRetest, AutomatedWriteArgs{
		Verdict: "reproduced", Summary: "XSS still reproduces",
		Ref: "#7", Requests: []string{"GET /search?q=canary"}, Responses: []string{"200 reflected canary"},
		Controls: []string{"same request with encoded canary returned 200 without execution"},
	})
	if err != nil {
		t.Fatal(err)
	}
	entries, check, err := ReadLedger(root)
	if err != nil || !check.Intact() {
		t.Fatalf("ledger: %v %+v", err, check)
	}
	last := entries[len(entries)-1]
	if last.Seq != id || last.Kind != LedgerRetest {
		t.Fatalf("retest entry = %+v", last)
	}
	d, err := decodeAutomatedData(last.Data)
	if err != nil {
		t.Fatal(err)
	}
	if d.Verdict != "reproduced" || len(d.Requests) != 1 || len(d.Responses) != 1 || len(d.Controls) != 1 {
		t.Fatalf("retest data = %+v", d)
	}
	text, err := newEngagementLogTool(root).Execute(context.Background(), json.RawMessage(`{"view":"automated_state","run_id":"run-retest-ok"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text, "retests: 1") || !strings.Contains(text, "verdict=reproduced") {
		t.Fatalf("automated_state missing retest: %s", text)
	}
}
