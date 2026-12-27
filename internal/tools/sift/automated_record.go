package sift

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"reasonix/internal/contract/tool"
)

type automatedRecordTool struct{ root string }

func newAutomatedRecordTool(root string) *automatedRecordTool {
	return &automatedRecordTool{root: root}
}

func (*automatedRecordTool) Name() string { return "automated_record" }

func (*automatedRecordTool) Description() string {
	return "Record one structured fact in the active automated run's ledger graph. Use it to keep the run's working memory: hypotheses (open/closed; reopening a closed one needs new_evidence and reopen_reason), assets, facts, observation_negative (scope the host/path/method/actor tuple and list untested_dimensions), coverage (all five discovery_artifact fields are required), evidence (reference a ledger #seq, hash, or artifact path from this run), findings (must cite at least one resolvable evidence reference; give proof_basis and confidence), retest verdicts (reproduced/fixed/inconclusive require requests, responses, and a negative control), threat_model (shared overview, trust_boundaries, attack_surface, severity_calibration), threat_model_amendment (after a threat_model), and test_object (identifiers the test created on the target, status created or cleaned; never secrets). Each call returns the new ledger id; read the graph with engagement_log(view=\"automated_state\"). Only available during an acknowledged automated run."
}

func (*automatedRecordTool) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "required": ["kind"],
  "properties": {
    "kind": { "type": "string", "enum": ["hypothesis", "asset", "fact", "observation_negative", "coverage", "evidence", "finding", "attempt", "retest", "threat_model", "threat_model_amendment", "test_object"] },
    "id": { "type": "integer", "description": "Existing hypothesis id to update, close, or reopen." },
    "hypothesis": { "type": "string" },
    "direction": { "type": "string", "description": "Normalized attack direction used to detect duplicate hypotheses." },
    "status": { "type": "string", "enum": ["open", "closed", "created", "cleaned"] },
    "close_reason": { "type": "string", "description": "Required when closing a hypothesis." },
    "new_evidence": { "type": "string", "description": "Required to reopen a closed hypothesis." },
    "reopen_reason": { "type": "string", "description": "Required to reopen a closed hypothesis." },
    "subject": { "type": "string", "description": "Short subject for the record." },
    "summary": { "type": "string" },
    "detail": { "type": "string" },
    "asset_type": { "type": "string" },
    "asset_key": { "type": "string" },
    "evidence": { "type": "array", "items": { "type": "string" }, "description": "Finding evidence references: ledger #seq, hash, or artifact path from this run." },
    "ref": { "type": "string", "description": "For kind=evidence: ledger #seq, hash, or artifact path from this run." },
    "host": { "type": "string" },
    "path": { "type": "string" },
    "method": { "type": "string" },
    "actor": { "type": "string" },
    "status_code": { "type": "integer" },
    "outcome": { "type": "string", "enum": ["negative", "blocked", "incomplete", "verified"] },
    "untested_dimensions": { "type": "array", "items": { "type": "string" } },
    "surface": { "type": "string" },
    "risk_area": { "type": "string" },
    "vector": { "type": "string" },
    "wordlist_run": { "type": "string" },
    "nested_paths": { "type": "string" },
    "parameters_tested": { "type": "string" },
    "method_matrix": { "type": "string" },
    "static_docs_js_reviewed": { "type": "string" },
    "proof_basis": { "type": "string", "enum": ["executed-live", "executed-lab", "static-analysis-unexecuted"] },
    "confidence": { "type": "string", "enum": ["high", "medium", "low"] },
    "verdict": { "type": "string", "enum": ["reproduced", "fixed", "inconclusive"] },
    "requests": { "type": "array", "items": { "type": "string" }, "description": "Retest request citations." },
    "responses": { "type": "array", "items": { "type": "string" }, "description": "Retest response citations." },
    "controls": { "type": "array", "items": { "type": "string" }, "description": "Required negative-control citations for a retest." },
    "overview": { "type": "string", "description": "threat_model: who the attacker is and what they are attacking." },
    "trust_boundaries": { "type": "string", "description": "threat_model: trust boundaries crossed (network, auth, tenant, admin, data)." },
    "attack_surface": { "type": "string", "description": "threat_model: hosts, endpoints, roles, and flows in scope." },
    "severity_calibration": { "type": "string", "description": "threat_model: what counts as critical/high/medium/low for this target." },
    "object_type": { "type": "string", "description": "test_object: account, record, file, role, key, or tenant." },
    "identifiers": { "type": "array", "items": { "type": "string" }, "description": "test_object: target-issued identifiers only (ids, emails, numbered names); never secrets." }
  }
}`)
}

// ReadOnly is true because this only writes host-owned ledger bookkeeping, not
// workspace or target state; it still runs sequentially so ids land in order.
func (*automatedRecordTool) ReadOnly() bool { return true }

func (*automatedRecordTool) Sequential(context.Context, json.RawMessage) bool { return true }

func (*automatedRecordTool) PlanModeSafe() bool { return true }

func (*automatedRecordTool) ProviderVisible(ctx context.Context) bool {
	_, ok := tool.AutomatedCallFrom(ctx)
	return ok
}

var noActiveAutomatedRun = tool.Refusal{
	Code:    "automated.no_active_run",
	Message: "automated_record is only available during an active acknowledged automated run — no run state was changed",
}

func (*automatedRecordTool) Unavailable(context.Context) tool.Refusal { return noActiveAutomatedRun }

func (t *automatedRecordTool) Execute(ctx context.Context, raw json.RawMessage) (string, error) {
	call, ok := tool.AutomatedCallFrom(ctx)
	if !ok {
		return "", noActiveAutomatedRun
	}
	var args struct {
		AutomatedWriteArgs
		Kind string `json:"kind"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return "", fmt.Errorf("automated_record: invalid args: %w", err)
	}
	id, summary, err := RecordAutomatedStructured(t.root, call, args.Kind, args.AutomatedWriteArgs)
	if err != nil {
		return "", fmt.Errorf("automated_record: %w", err)
	}
	out, _ := json.Marshal(map[string]any{
		"id": id, "kind": strings.ToLower(strings.TrimSpace(args.Kind)), "summary": summary,
	})
	return string(out), nil
}
