package agent

import (
	"context"

	"reasonix/internal/contract/tool"
)

// applyAutomatedWriteBackGate keeps the final automated write-back turn to
// read-only tools and ledger writers: no new probes or target actions.
func applyAutomatedWriteBackGate(ctx context.Context, plan *toolCallPlan) (toolOutcome, bool) {
	if !tool.AutomatedWriteBackFrom(ctx) || plan == nil || plan.readOnly {
		return toolOutcome{}, false
	}
	msg := "blocked: this is the automated run's final write-back turn; only read-only tools and ledger write tools are available. Record findings, dead ends, and a summary now."
	return toolOutcome{output: msg, blocked: true, errMsg: firstLine(msg)}, true
}

// applyAutomatedPlannerGate keeps an automated planner pass to read-only tools
// and ledger writes; target execution belongs to the worker pass.
func applyAutomatedPlannerGate(ctx context.Context, plan *toolCallPlan) (toolOutcome, bool) {
	if !tool.AutomatedPlannerFrom(ctx) || plan == nil || plan.readOnly {
		return toolOutcome{}, false
	}
	msg := "blocked: this is the automated planner pass; only read-only tools and ledger writes are available. Write 1-3 diverse hypotheses and todos, then hand the first route to the worker with update_goal continue."
	return toolOutcome{output: msg, blocked: true, errMsg: firstLine(msg)}, true
}
