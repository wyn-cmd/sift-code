package agent

import (
	"fmt"
	"slices"

	"reasonix/internal/contract/event"
	"reasonix/internal/safety/evidence"
)

const (
	// escalateAfterFailures is how many changes in a row must each be followed by
	// a failing check, with no passing check between them.
	escalateAfterFailures = 2
	// escalateAfterIdleRounds is half the default no-progress limit, so the extra
	// depth arrives while the run can still use it.
	escalateAfterIdleRounds = 10
)

// effortEscalation raises one Run's reasoning depth when the host sees it in
// trouble. DeepSeek caches each depth separately, so the first request at a new
// depth misses the whole prompt: a Run moves at most once and never steps back.
type effortEscalation struct {
	changes int
	failing map[string]failingCheck
	level   string
}

// failingCheck counts the changes a check went on failing after; seen is the
// change count at its last failure.
type failingCheck struct{ failures, seen int }

// observe folds one round's receipts in and returns the longest streak. A failure
// counts only when something changed since the last one. Recognized checks share
// a streak; any other command answers for itself, which reads a project's own
// test runner without knowing its name.
func (e *effortEscalation) observe(receipts []evidence.Receipt) int {
	for _, r := range receipts {
		var failed bool
		key := ""
		switch {
		case evidence.ReceiptRunsVerification(r):
			verdict := evidence.VerificationOutcome(r)
			if verdict == "" {
				continue
			}
			failed = verdict == evidence.VerificationFailed
		case r.Success && (r.Write || r.Mutation && r.MutationEvidence != evidence.MutationUnknown):
			e.changes++
			if r.Command != "" {
				delete(e.failing, r.Command)
			}
			continue
		case r.ToolName == "bash" && r.ExitCode != nil:
			key, failed = r.Command, *r.ExitCode != 0
		default:
			continue
		}
		if !failed {
			delete(e.failing, key)
			continue
		}
		check := e.failing[key]
		if e.changes > check.seen {
			check.failures++
		}
		check.seen = e.changes
		if e.failing == nil {
			e.failing = map[string]failingCheck{}
		}
		e.failing[key] = check
	}
	worst := 0
	for _, check := range e.failing {
		worst = max(worst, check.failures)
	}
	return worst
}

// settleEffortEscalation scores the round that just ran and raises the depth of
// the Run's remaining requests when it is owed. A depth the user picked wins.
func (a *Agent) settleEffortEscalation(state *turnRuntime, mark progressMark) {
	e := &state.escalation
	if a.sess.effort.escalated == "" || e.level != "" || a.task.ledger == nil {
		return
	}
	failures := e.observe(a.task.ledger.ReceiptsSince(mark.receipts))
	var why string
	switch {
	case failures >= escalateAfterFailures:
		why = fmt.Sprintf("%d changes in a row failed their check", failures)
	case state.watch.idle >= escalateAfterIdleRounds:
		why = fmt.Sprintf("%d rounds in a row made no visible progress", state.watch.idle)
	default:
		return
	}
	if a.sess.effort.get() != "" || !slices.Contains(a.RequestEffortLevels(), a.sess.effort.escalated) {
		return
	}
	e.level = a.sess.effort.escalated
	a.svc.sink.Emit(event.Event{Kind: event.Notice, Level: event.LevelInfo, Text: fmt.Sprintf(
		"Reasoning effort raised to %s for the rest of this turn: %s. [agent].adaptive_effort = true asked for this.", e.level, why)})
}

func (a *Agent) configureEffort(level, escalated string) {
	a.SetRequestEffort(level)
	a.sess.effort.escalated = escalated
}

// requestEffortNow is the depth the next main request carries over the built one:
// the user's own choice, then what this Run was raised to, else "".
func (a *Agent) requestEffortNow() string {
	if level := a.sess.effort.get(); level != "" {
		return level
	}
	return a.turn.escalation.level
}
