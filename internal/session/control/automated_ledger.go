package control

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"reasonix/internal/contract/event"
	"reasonix/internal/tools/sift"
)

func (c *Controller) automatedComposeContext(input string) string {
	run, active := c.automation.snapshot()
	if !active {
		return input
	}
	var b strings.Builder
	b.WriteString(input)
	fmt.Fprintf(&b, "\n\n<automated-run id=%q acknowledged_by=%q>\n", run.ID, run.AckName)
	fmt.Fprintf(&b, "Goal: %s\n", run.Goal)
	fmt.Fprintf(&b, "Remaining limits: steps %d/%d, tokens %d/%d, cost %.4f/%.2f, wall %s/%s.\n",
		run.Steps, run.Limits.Steps, run.Tokens, run.Limits.Tokens, run.Cost, run.Limits.Cost,
		time.Since(run.Started).Round(time.Second), run.Limits.Wall)
	fmt.Fprintf(&b, "Scope (hard limit): %s. A path that needs a target outside scope stops this run; never widen scope or edit the user's config.\n", automatedScopeText(run.Scope))
	b.WriteString(automatedPlaybookBlock())
	b.WriteString(automatedRelevantPlaybooksBlock(c.WorkspaceRoot(), run.ID, run.Scope))
	if run.WrappingUp {
		b.WriteString("\n<automated-wrap-up>\nThe run hit a limit. This is the final write-back turn: do not start new probes or target actions; only read-only tools and ledger write tools (automated_record, engagement_log) are available. Record remaining facts, closed directions, dead ends and negative observations, findings with evidence references, and end with a concise summary. The host stops the run after this turn.\n</automated-wrap-up>\n")
	} else if run.Planner {
		b.WriteString("\n<automated-role role=\"planner\">\nPlanner pass: do not execute target-facing tools. Inspect the ledger and state, select 1-3 diverse next routes, record each as an open hypothesis with a distinct direction via automated_record, and keep the todo list current with todo_write. Then call update_goal continue with next_action naming the single route the worker should execute first. The planner pass cannot complete the goal.\n</automated-role>\n")
	} else {
		b.WriteString("\n<automated-role role=\"worker\">\nWorker pass: execute one route from the open hypotheses, record facts and verified evidence, close dead ends with a reason, and write findings only with resolvable evidence. Report update_goal continue with the next concrete step, or complete only when the adversarial reviewer supports it.\n</automated-role>\n")
	}
	if guard := sift.AutomatedGuardText(c.WorkspaceRoot(), run.ID); guard != "" {
		b.WriteString("\n<automated-guard>\n")
		b.WriteString(guard)
		b.WriteString("\n</automated-guard>\n")
	}
	b.WriteString("Work autonomously: try other paths and pipelines within the active composition and configured scope. Use update_goal to report continue (with the next concrete step), complete (only with evidence), or blocked. Do not repeat dead ends.\n")
	if attempts := c.automation.attemptList(); len(attempts) > 0 {
		b.WriteString("Attempt tree (most recent last):\n")
		start := 0
		if len(attempts) > 12 {
			start = len(attempts) - 12
		}
		for i, a := range attempts[start:] {
			fmt.Fprintf(&b, "%d. hypothesis: %s | attempt: %s | outcome: %s\n", start+i+1, a.Hypothesis, a.Attempt, a.Outcome)
		}
	}
	fmt.Fprintf(&b, "Record structured working memory with automated_record (hypothesis, asset, fact, observation_negative, coverage, evidence, finding, attempt, retest, threat_model, threat_model_amendment, test_object) and read the projected board with engagement_log(view=\"automated_state\", run_id=%q). Use taxonomy_lookup during the run for stable WSTG/ATT&CK/CWE ids and checklists; retest verdicts (reproduced, fixed, inconclusive) require request, response, and negative-control citations. The host records every step on the engagement ledger under run %q. To write a runbook when asked, read it with engagement_log(run_id=%q) and write ordered commands, prerequisites, tool versions, scope, expected outputs, and dead ends; it gives instructions and does not replay anything.\n", run.ID, run.ID, run.ID)
	b.WriteString("</automated-run>")
	return b.String()
}

func (c *Controller) automatedRecordAttempt(report *goalTurnReport, res goalAdvanceResult) {
	run, active := c.automation.snapshot()
	if !active {
		return
	}
	hypothesis := run.Goal
	attempt := "goal turn"
	outcome := "continue"
	if report != nil {
		if report.nextAction != "" {
			attempt = report.nextAction
		}
		if report.reason != "" {
			outcome = report.status + ": " + report.reason
		} else {
			outcome = report.status
		}
	}
	if res.notice != "" {
		outcome = res.notice
	}
	entry := automatedAttempt{Hypothesis: hypothesis, Attempt: attempt, Outcome: outcome}
	c.automation.attempt(entry)
	_ = sift.AppendAutomatedRecord(c.WorkspaceRoot(), sift.AutomatedRecord{
		Kind: sift.LedgerAttempt, RunID: run.ID, AckName: run.AckName, Tool: "goal",
		Subject: hypothesis, Detail: "attempt: " + attempt + "; outcome: " + outcome,
		Model: run.Model, Effort: run.Effort,
	})
}

// observeAutomatedEvent extends the ledger for one acknowledged run.
func (c *Controller) observeAutomatedEvent(e event.Event) {
	if c == nil || c.automation == nil || c.automation.activeID() == "" {
		return
	}
	run, active := c.automation.snapshot()
	if !active {
		return
	}
	switch e.Kind {
	case event.ToolDispatch:
		if e.Tool.ID != "" && !e.Tool.Partial {
			c.automation.mu.Lock()
			if c.automation.active {
				c.automation.pendingTools[e.Tool.ID] = e.Tool
			}
			c.automation.mu.Unlock()
		}
	case event.ToolResult:
		dispatch, ok := c.funcToolDispatch(e.Tool.ID)
		if !ok {
			dispatch = e.Tool
		}
		target := automatedToolTarget(e.Tool.Name, dispatch.Args)
		decision := ""
		if target != "" {
			decision = c.automation.scopeDecision(e.Tool.Name, target)
		}
		c.automation.mu.Lock()
		if !c.automation.active {
			c.automation.mu.Unlock()
			return
		}
		c.automation.run.Steps++
		step := c.automation.run.Steps
		stopped := ""
		if !c.automation.run.WrappingUp && step >= c.automation.run.Limits.Steps {
			stopped = fmt.Sprintf("step limit reached (%d)", c.automation.run.Limits.Steps)
			if c.automation.run.StopReason == "" {
				c.automation.run.StopReason = stopped
			}
		}
		c.automation.mu.Unlock()
		result := "ok"
		if e.Tool.Err != "" {
			result = "error"
		}
		_ = sift.AppendAutomatedRecord(c.WorkspaceRoot(), sift.AutomatedRecord{
			Kind: sift.LedgerStep, RunID: run.ID, AckName: run.AckName, Step: step,
			Tool: e.Tool.Name, Subject: target, Args: dispatch.Args, Result: result,
			OutputText: e.Tool.Output, ScopeDecision: decision,
			Detail: e.Tool.Err, Model: run.Model, Effort: run.Effort,
			Provenance: sift.ToolProvenanceLabel(e.Tool.Name, json.RawMessage(dispatch.Args)),
		})
		if stopped != "" {
			c.cancelTurn(causeAutomatedLimit)
		}
	case event.Usage:
		if e.Usage == nil || e.UsageSource == event.UsageSourceTitle {
			return
		}
		tokens := e.Usage.TotalTokens
		if tokens <= 0 {
			tokens = e.Usage.PromptTokens + e.Usage.CompletionTokens
		}
		cost := automatedEventCost(e)
		c.automation.mu.Lock()
		if !c.automation.active {
			c.automation.mu.Unlock()
			return
		}
		c.automation.run.Tokens += tokens
		c.automation.run.Cost += cost
		budgetDetail := fmt.Sprintf("spent tokens=%d cost=%.4f steps=%d", c.automation.run.Tokens, c.automation.run.Cost, c.automation.run.Steps)
		stopped := ""
		if !c.automation.run.WrappingUp {
			if c.automation.run.Tokens >= c.automation.run.Limits.Tokens {
				stopped = fmt.Sprintf("token budget reached (%d/%d)", c.automation.run.Tokens, c.automation.run.Limits.Tokens)
			} else if c.automation.run.Limits.Cost > 0 && c.automation.run.Cost >= c.automation.run.Limits.Cost {
				stopped = fmt.Sprintf("cost budget reached (%.4f/%.2f)", c.automation.run.Cost, c.automation.run.Limits.Cost)
			}
		}
		if stopped != "" && c.automation.run.StopReason == "" {
			c.automation.run.StopReason = stopped
		}
		c.automation.mu.Unlock()
		_ = sift.AppendAutomatedRecord(c.WorkspaceRoot(), sift.AutomatedRecord{
			Kind: sift.LedgerAutomated, RunID: run.ID, AckName: run.AckName, Tool: "budget",
			Detail: budgetDetail, Model: run.Model, Effort: run.Effort,
		})
		if stopped != "" {
			c.cancelTurn(causeAutomatedLimit)
		}
	}
}

func (c *Controller) funcToolDispatch(id string) (event.Tool, bool) {
	if id == "" {
		return event.Tool{}, false
	}
	c.automation.mu.Lock()
	defer c.automation.mu.Unlock()
	tool, ok := c.automation.pendingTools[id]
	if ok {
		delete(c.automation.pendingTools, id)
	}
	return tool, ok
}

func automatedEventCost(e event.Event) float64 {
	if e.CostQuote == nil {
		return 0
	}
	raw := e.CostQuote.Original.Amount
	if raw == "" && e.CostQuote.Selected != nil {
		raw = e.CostQuote.Selected.Amount
	}
	v, _ := strconv.ParseFloat(strings.TrimSpace(raw), 64)
	return v
}

func automatedToolTarget(toolName, args string) string {
	var m map[string]any
	if json.Unmarshal([]byte(args), &m) != nil {
		return ""
	}
	for _, k := range []string{"target", "host", "account_id", "device", "url", "name"} {
		if s, ok := m[k].(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

// automatedEventSink forwards every event unchanged while observing one
// acknowledged run into the existing engagement ledger.
type automatedEventSink struct {
	event.AuditForwarder
	c *Controller
}

func (s *automatedEventSink) Emit(e event.Event) {
	if s != nil && s.c != nil {
		s.c.observeAutomatedEvent(e)
	}
	if s != nil && s.Inner != nil {
		s.Inner.Emit(e)
	}
}
