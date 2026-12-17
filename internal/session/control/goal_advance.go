package control

import "reasonix/internal/runtime/goaleval"

// continueGoalDisposition picks the next continuation prompt when the goal FSM
// stays running: incomplete todos, the automated evidence gate, the report's
// next_action, or the evaluator's continue reason.
func (g *goalMachine) continueGoalDisposition(in goalAdvanceInput, reportComplete, evaluatorComplete bool, gate string) (intercept, interceptNotice string) {
	switch {
	case reportComplete || (evaluatorComplete && gate != ""):
		intercept = formatIncompleteTodos(in.todos, "")
		if gate != "" {
			intercept = gate
		}
		interceptNotice = "Goal is not ready to complete yet; continuing the remaining work."
	case in.report != nil && in.report.status == GoalStatusRunning:
		g.lastContinuationReason = clipGoalReason(in.report.reason)
		if in.report.nextAction != "" {
			intercept = in.report.nextAction
		}
	case in.evaluator != nil && in.evaluator.outcome == goaleval.OutcomeContinue:
		g.lastEvaluatorReason = clipGoalReason(in.evaluator.reason)
	}
	return intercept, interceptNotice
}
