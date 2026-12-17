package tool

import "context"

// AutomatedCall identifies the acknowledged automated run a tool call belongs
// to, so every ledger entry written under it carries the same identity.
type AutomatedCall struct {
	RunID, AckName, Model, Effort string
}

type automatedCallContextKey struct{}

// WithAutomatedCall stamps an automated run identity onto a turn context.
func WithAutomatedCall(ctx context.Context, a AutomatedCall) context.Context {
	return context.WithValue(ctx, automatedCallContextKey{}, a)
}

// AutomatedCallFrom returns the automated run identity carried by ctx.
func AutomatedCallFrom(ctx context.Context) (AutomatedCall, bool) {
	if ctx == nil {
		return AutomatedCall{}, false
	}
	a, ok := ctx.Value(automatedCallContextKey{}).(AutomatedCall)
	return a, ok && a.RunID != ""
}

type automatedWriteBackContextKey struct{}

// WithAutomatedWriteBack marks a turn as the automated run's final write-back
// turn: only read-only tools and ledger write tools run under it.
func WithAutomatedWriteBack(ctx context.Context) context.Context {
	return context.WithValue(ctx, automatedWriteBackContextKey{}, true)
}

// AutomatedWriteBackFrom reports whether ctx is a final write-back turn.
func AutomatedWriteBackFrom(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(automatedWriteBackContextKey{}).(bool)
	return v
}

type automatedPlannerContextKey struct{}

// WithAutomatedPlanner marks an automated planner pass: the model may only use
// read-only tools and ledger writes, never execute target-facing actions.
func WithAutomatedPlanner(ctx context.Context) context.Context {
	return context.WithValue(ctx, automatedPlannerContextKey{}, true)
}

// AutomatedPlannerFrom reports whether ctx is an automated planner pass.
func AutomatedPlannerFrom(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(automatedPlannerContextKey{}).(bool)
	return v
}
