package sift

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestStructuredThreatModelAndAmendments(t *testing.T) {
	root := workspace(t)
	if _, _, err := RecordAutomatedStructured(root, structuredCall("run-tm"), LedgerThreatModel, AutomatedWriteArgs{Overview: "only"}); err == nil || !strings.Contains(err.Error(), "missing:") {
		t.Fatalf("incomplete threat model err = %v, want missing sections", err)
	}
	if _, _, err := RecordAutomatedStructured(root, structuredCall("run-tm"), LedgerThreatModelAmend, AutomatedWriteArgs{Detail: "early"}); err == nil || !strings.Contains(err.Error(), "requires a threat_model") {
		t.Fatalf("amendment before model err = %v", err)
	}
	modelID := mustStructured(t, root, "run-tm", LedgerThreatModel, AutomatedWriteArgs{
		Overview: "attacker is an unauthenticated customer", TrustBoundaries: "public -> tenant",
		AttackSurface: "app.example.com /api", SeverityCalibration: "tenant data read is high",
	})
	mustStructured(t, root, "run-tm", LedgerThreatModelAmend, AutomatedWriteArgs{
		Subject: "auth model", Detail: "admin panel is reachable from the public host",
	})
	if modelID == 0 {
		t.Fatal("model id missing")
	}
	out, err := newEngagementLogTool(root).Execute(context.Background(), json.RawMessage(`{"view":"automated_state","run_id":"run-tm"}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"threat model:", "attacker is an unauthenticated customer", "trust_boundaries: public -> tenant", "amendment #"} {
		if !strings.Contains(out, want) {
			t.Errorf("automated_state missing %q:\n%s", want, out)
		}
	}
}

func TestStructuredTestObjectsRequireIssuedIdentifiersAndSupportCleanup(t *testing.T) {
	root := workspace(t)
	if _, _, err := RecordAutomatedStructured(root, structuredCall("run-to"), LedgerTestObject, AutomatedWriteArgs{Identifiers: []string{"admin"}}); err == nil || !strings.Contains(err.Error(), "target-issued") {
		t.Fatalf("bare role word err = %v", err)
	}
	if _, _, err := RecordAutomatedStructured(root, structuredCall("run-to"), LedgerTestObject, AutomatedWriteArgs{Identifiers: []string{"qa7f3@example.com"}, Status: "deleted"}); err == nil || !strings.Contains(err.Error(), "created or cleaned") {
		t.Fatalf("bad status err = %v", err)
	}
	mustStructured(t, root, "run-to", LedgerTestObject, AutomatedWriteArgs{
		Identifiers: []string{"qa7f3@example.com", "user-1234"}, ObjectType: "account",
		Summary: "created QA tenant user", Detail: "POST /api/users",
	})
	mustStructured(t, root, "run-to", LedgerTestObject, AutomatedWriteArgs{
		Identifiers: []string{"qa7f3@example.com"}, ObjectType: "account", Status: "cleaned",
		Summary: "deleted QA tenant user",
	})
	out, err := newEngagementLogTool(root).Execute(context.Background(), json.RawMessage(`{"view":"automated_state","run_id":"run-to"}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"test objects created on target: 2", "[created] qa7f3@example.com, user-1234", "[cleaned] qa7f3@example.com"} {
		if !strings.Contains(out, want) {
			t.Errorf("automated_state missing %q:\n%s", want, out)
		}
	}
}
