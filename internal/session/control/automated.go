package control

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"reasonix/internal/contract/config"
	"reasonix/internal/contract/event"
	"reasonix/internal/contract/tool"
	"reasonix/internal/runtime/agent"
	"reasonix/internal/tools/sift"
)

// Automated-mode limits are mandatory: a run always has every cap, and these are
// the defaults when the user names none.
const (
	DefaultAutomatedSteps  = 40
	DefaultAutomatedTokens = 200_000
	DefaultAutomatedCost   = 5.0
	DefaultAutomatedWall   = 30 * time.Minute

	automatedMaxSteps  = 1000
	automatedMaxTokens = 20_000_000
	automatedMaxCost   = 10_000.0
	automatedMaxWall   = 24 * time.Hour
)

// ErrAutomatedOutOfScope means an automated run reached for a target outside
// the user's configured scope; the run stops and scope is never widened.
var ErrAutomatedOutOfScope = errors.New("automated mode stopped: target outside configured scope")

type automatedAttempt struct {
	Hypothesis string `json:"hypothesis"`
	Attempt    string `json:"attempt"`
	Outcome    string `json:"outcome"`
}

type automatedRun struct {
	ID, AckName, Goal string
	Started           time.Time
	Limits            AutomatedLimits
	Steps, Tokens     int
	Cost              float64
	StopReason        string
	Scope             []string
	Model, Effort     string
	// WrappingUp marks the final write-back turn after a run limit.
	WrappingUp bool
	// Planner marks the initial route-selection pass, which cannot execute
	// target-facing tools or complete the goal.
	Planner bool
}

type automationState struct {
	mu             sync.Mutex
	active         bool
	run            automatedRun
	attempts       []automatedAttempt
	scopeDecisions map[string]string
	pendingTools   map[string]event.Tool
	timer          *time.Timer
}

func newAutomationState() *automationState {
	return &automationState{scopeDecisions: map[string]string{}, pendingTools: map[string]event.Tool{}}
}

func (a *automationState) snapshot() (run automatedRun, active bool) {
	if a == nil {
		return automatedRun{}, false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.run, a.active
}

func (a *automationState) activeID() string {
	if a == nil {
		return ""
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.active {
		return ""
	}
	return a.run.ID
}

func (a *automationState) start(run automatedRun) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.active {
		return false
	}
	a.active, a.run = true, run
	a.attempts = nil
	a.scopeDecisions = map[string]string{}
	a.pendingTools = map[string]event.Tool{}
	return true
}

func (a *automationState) finish(id string) (automatedRun, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.active || a.run.ID != id {
		return automatedRun{}, false
	}
	run := a.run
	if a.timer != nil {
		a.timer.Stop()
		a.timer = nil
	}
	a.active = false
	a.run = automatedRun{}
	a.attempts = nil
	a.scopeDecisions = map[string]string{}
	a.pendingTools = map[string]event.Tool{}
	return run, true
}

func (a *automationState) beginWrapUp(id string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.active || a.run.ID != id || a.run.WrappingUp {
		return false
	}
	a.run.WrappingUp = true
	a.run.Planner = false
	return true
}

func (a *automationState) endWrapUp(id string) {
	a.mu.Lock()
	if a.active && a.run.ID == id {
		a.run.WrappingUp = false
	}
	a.mu.Unlock()
}

func (a *automationState) endPlanner(id string) {
	a.mu.Lock()
	if a.active && a.run.ID == id {
		a.run.Planner = false
	}
	a.mu.Unlock()
}

func (a *automationState) setTimer(t *time.Timer) {
	a.mu.Lock()
	a.timer = t
	a.mu.Unlock()
}

func (a *automationState) setStop(reason string) (id string, first bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.active || a.run.StopReason != "" {
		return "", false
	}
	a.run.StopReason = reason
	return a.run.ID, true
}

func (a *automationState) attempt(entry automatedAttempt) {
	a.mu.Lock()
	if a.active {
		a.attempts = append(a.attempts, entry)
		if len(a.attempts) > 32 {
			a.attempts = a.attempts[len(a.attempts)-32:]
		}
	}
	a.mu.Unlock()
}

func (a *automationState) attemptList() []automatedAttempt {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]automatedAttempt(nil), a.attempts...)
}

func (a *automationState) setScopeDecision(scanner, target, decision string) {
	a.mu.Lock()
	if a.active {
		a.scopeDecisions[scopeDecisionKey(scanner, target)] = decision
	}
	a.mu.Unlock()
}

func (a *automationState) scopeDecision(scanner, target string) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.scopeDecisions[scopeDecisionKey(scanner, target)]
}

func scopeDecisionKey(scanner, target string) string {
	return strings.ToLower(strings.TrimSpace(scanner)) + "\x00" + strings.ToLower(strings.TrimSpace(target))
}

func (c *Controller) automatedState() *automationState { return c.automation }

func (c *Controller) automatedActive() bool {
	return c != nil && c.automation != nil && c.automation.activeID() != ""
}

// applyAutomatedCommand handles /automated on both Submit paths.
func (c *Controller) applyAutomatedCommand(input, display string) bool {
	cmd, ok := ParseAutomatedCommand(input)
	if !ok {
		trimmed := strings.TrimSpace(input)
		if trimmed == "/automated" || strings.HasPrefix(trimmed, "/automated ") || strings.HasPrefix(trimmed, "/automated\t") {
			c.notice(automatedUsage())
			return true
		}
		return false
	}
	switch cmd.Action {
	case AutomatedStatus:
		c.notice(c.automatedStatusText())
	case AutomatedStop:
		if !c.automatedActive() {
			c.notice("automated mode: no run is active")
			break
		}
		c.notice("automated mode: stopping at the user's request")
		c.cancelTurn(causeStop)
	case AutomatedStart:
		if strings.TrimSpace(cmd.Goal) == "" {
			c.notice(automatedUsage())
			return true
		}
		if c.observe != nil {
			c.notice("automated mode refused: it needs an interactive user to acknowledge the run; an unobserved run cannot answer the gate")
			return true
		}
		if c.automatedActive() {
			c.notice("automated mode: a run is already active; use /automated status or stop it first")
			return true
		}
		if c.runner == nil {
			c.notice("automated mode refused: this session has no model runner")
			return true
		}
		c.runGuarded(func(ctx context.Context) error { return c.runAutomated(ctx, cmd, display) })
	}
	return true
}

func (c *Controller) automatedStatusText() string {
	run, active := c.automation.snapshot()
	if !active {
		return "automated mode: no active run"
	}
	return fmt.Sprintf("automated mode: run %s active\nacknowledged by: %s\ngoal: %s\nelapsed: %s\nsteps: %d/%d\ntokens: %d/%d\ncost: %.4f/%.2f\nwall: %s/%s\nscope: %s",
		run.ID, run.AckName, run.Goal, time.Since(run.Started).Round(time.Second),
		run.Steps, run.Limits.Steps, run.Tokens, run.Limits.Tokens, run.Cost, run.Limits.Cost,
		time.Since(run.Started).Round(time.Second), run.Limits.Wall, automatedScopeText(run.Scope))
}

func automatedScopeText(scope []string) string {
	if len(scope) == 0 {
		return "(no scope configured; out-of-scope targets stop the run)"
	}
	return strings.Join(scope, ", ")
}

func (c *Controller) runAutomated(ctx context.Context, cmd AutomatedCommand, display string) error {
	ack, err := c.elicitAutomatedAck(ctx, cmd)
	if err != nil {
		c.notice("automated mode refused: " + err.Error())
		return nil
	}
	run := automatedRun{
		ID: newAutomatedRunID(), AckName: ack, Goal: cmd.Goal, Started: time.Now(),
		Limits: cmd.Limits, Scope: c.automatedScopeSnapshot(),
		Model: c.ModelRef(), Effort: c.effort,
		Planner: true,
	}
	if !c.automation.start(run) {
		c.notice("automated mode: a run is already active")
		return nil
	}
	restoreWatch := c.automatedProgressWatch()
	if err := sift.AppendAutomatedRecord(c.WorkspaceRoot(), sift.AutomatedRecord{
		Kind: sift.LedgerAutomated, RunID: run.ID, AckName: run.AckName, Tool: "start",
		Subject: run.Goal, Result: "started", Detail: automatedLimitSummary(run.Limits),
		Scope: run.Scope, Model: run.Model, Effort: run.Effort,
	}); err != nil {
		c.automation.finish(run.ID)
		restoreWatch()
		c.notice("automated mode refused: the engagement ledger cannot be written: " + err.Error())
		return nil
	}
	run, _ = c.automation.snapshot()
	timer := time.AfterFunc(run.Limits.Wall, func() {
		c.automatedStop(fmt.Sprintf("wall-clock limit reached (%s)", run.Limits.Wall), causeAutomatedLimit)
	})
	c.automation.setTimer(timer)
	defer restoreWatch()

	c.notice(fmt.Sprintf("automated mode started: run %s, acknowledged by %s; limits steps=%d tokens=%d cost=%.2f wall=%s",
		run.ID, run.AckName, run.Limits.Steps, run.Limits.Tokens, run.Limits.Cost, run.Limits.Wall))
	c.SetPlanMode(false)
	c.SetGoalWithResearchMode(cmd.Goal, GoalResearchAuto)
	err = c.runTurnLoop(ctx, orchestratedTurn{input: cmd.Goal, raw: cmd.Goal, display: display})
	c.automatedWrapUpIfNeeded(ctx, run.ID, err)
	finished, stopReason := c.finishAutomatedRun(ctx, run.ID, err)
	if !finished {
		return err
	}
	if stopReason == automatedStopUser {
		return context.Canceled
	}
	return nil
}

const automatedStopUser = "user stop"

func (c *Controller) automatedStop(reason string, cause cancelCause) {
	if _, first := c.automation.setStop(reason); !first {
		return
	}
	c.cancelTurn(cause)
}

// automatedStopOutOfScope stops the active run when a path needs a target the
// user did not authorise. It never widens scope or edits config.
func (c *Controller) automatedStopOutOfScope(scanner, target string) error {
	reason := fmt.Sprintf("out-of-scope target %s (%s)", target, scanner)
	c.automation.setScopeDecision(scanner, target, "out-of-scope-stop")
	c.automatedStop(reason, causeAutomatedOutOfScope)
	return fmt.Errorf("%w: %s is outside the configured scope; automated mode stops here and will not widen scope", ErrAutomatedOutOfScope, target)
}

func (c *Controller) finishAutomatedRun(ctx context.Context, id string, runErr error) (bool, string) {
	run, ok := c.automation.finish(id)
	if !ok {
		return false, ""
	}
	reason := c.automatedRunStopReason(ctx, run, runErr)
	if reason != "goal complete" && c.goals.active() {
		c.stopGoal(GoalStatusStopped)
	}
	if reason == automatedStopUser {
		c.notice(fmt.Sprintf("automated mode stopped by the user: run %s — steps %d, tokens %d, cost %.4f, elapsed %s",
			run.ID, run.Steps, run.Tokens, run.Cost, time.Since(run.Started).Round(time.Second)))
	} else {
		n := event.LevelInfo
		if strings.Contains(reason, "out-of-scope") || strings.Contains(reason, "limit") || strings.Contains(reason, "budget") {
			n = event.LevelWarn
		}
		c.sink.Emit(event.Event{Kind: event.Notice, Level: n, Text: fmt.Sprintf("automated mode finished: run %s — %s (steps %d, tokens %d, cost %.4f, elapsed %s)",
			run.ID, reason, run.Steps, run.Tokens, run.Cost, time.Since(run.Started).Round(time.Second))})
	}
	_ = sift.AppendAutomatedRecord(c.WorkspaceRoot(), sift.AutomatedRecord{
		Kind: sift.LedgerAutomated, RunID: run.ID, AckName: run.AckName, Tool: "stop",
		Subject: run.Goal, Result: reason, Detail: automatedLimitSummary(run.Limits),
		Scope: run.Scope, Model: run.Model, Effort: run.Effort,
	})
	return true, reason
}

func (c *Controller) automatedRunStopReason(ctx context.Context, run automatedRun, runErr error) string {
	reason := strings.TrimSpace(run.StopReason)
	if reason == "" && time.Since(run.Started) >= run.Limits.Wall {
		reason = fmt.Sprintf("wall-clock limit reached (%s)", run.Limits.Wall)
	}
	if reason == "" {
		reason = c.automatedRunEndReason(ctx, runErr)
	}
	return reason
}

func automatedLimitBoundary(reason string) bool {
	if reason == "" || reason == automatedStopUser || strings.Contains(reason, "out-of-scope") {
		return false
	}
	return strings.Contains(reason, "limit reached") || strings.Contains(reason, "budget reached") || strings.Contains(reason, "budget limit reached")
}

// automatedWrapUpIfNeeded runs one final write-back turn before a limit-boundary
// stop, so state that exists only in model context lands on the ledger.
func (c *Controller) automatedWrapUpIfNeeded(ctx context.Context, id string, runErr error) {
	run, active := c.automation.snapshot()
	if !active || run.ID != id {
		return
	}
	reason := c.automatedRunStopReason(ctx, run, runErr)
	if !automatedLimitBoundary(reason) {
		return
	}
	if !c.automation.beginWrapUp(id) {
		return
	}
	defer c.automation.endWrapUp(id)
	c.notice("automated mode reached a run limit; requesting the final write-back turn before stopping")
	prompt := fmt.Sprintf("Automated run limit reached (%s). This is the final write-back turn: do not start new probes or target actions. Only read-only tools and ledger write tools (automated_record, engagement_log) are available. Record remaining facts, closed directions, dead ends and negative observations, findings with evidence references, and finish with a concise summary of what was tested, confirmed, blocked, and left untested.", reason)
	wrapCtx := context.WithoutCancel(ctx)
	wrapCtx, cancel := context.WithTimeout(wrapCtx, 2*time.Minute)
	defer cancel()
	_ = newTurnOrchestrator(c).runOrchestratedTurn(wrapCtx, orchestratedTurn{input: prompt, raw: prompt, display: prompt, synthetic: true})
	summary := strings.Join(strings.Fields(lastAssistantText(c.History())), " ")
	digest := sift.AutomatedDeadEndsDigest(c.WorkspaceRoot(), id)
	_ = sift.AppendAutomatedRecord(c.WorkspaceRoot(), sift.AutomatedRecord{
		Kind: sift.LedgerAutomated, RunID: run.ID, AckName: run.AckName, Tool: "wrap-up",
		Subject: run.Goal, Result: "settled",
		Detail: "summary: " + summary + "; dead ends: " + digest,
		Model:  run.Model, Effort: run.Effort,
	})
}

func (c *Controller) automatedRunEndReason(ctx context.Context, runErr error) string {
	if c.CancelRequested() {
		return automatedStopUser
	}
	if info, ok := agent.InspectRunPause(runErr); ok {
		if info.Kind == "max_steps" && info.Key == "automated.steps" {
			return fmt.Sprintf("step limit reached (%d)", info.Limit)
		}
		if info.Kind == "task_budget" {
			return fmt.Sprintf("budget limit reached (%s: %s)", info.Key, info.Reason)
		}
		if info.Kind == agent.PauseKindNoProgress {
			return "no progress after repeated attempts: " + info.Reason
		}
	}
	if errors.Is(context.Cause(ctx), errAutomatedWallClock) {
		return "wall-clock limit reached"
	}
	switch {
	case c.GoalStatus() == GoalStatusComplete:
		return "goal complete"
	case c.GoalStatus() == GoalStatusBlocked:
		rt := c.GoalRuntime()
		if rt.StopCause != "" {
			return "goal paused: " + rt.StopCause
		}
		return "goal blocked"
	case errors.Is(runErr, context.Canceled):
		return automatedStopUser
	case runErr != nil:
		return "stopped on error: " + runErr.Error()
	}
	return "goal stopped"
}

func automatedLimitSummary(l AutomatedLimits) string {
	return fmt.Sprintf("limits steps=%d tokens=%d cost=%.2f wall=%s", l.Steps, l.Tokens, l.Cost, l.Wall)
}

func (c *Controller) elicitAutomatedAck(ctx context.Context, cmd AutomatedCommand) (string, error) {
	scope := c.automatedScopeSnapshot()
	msg := fmt.Sprintf(
		"Automated mode keeps trying paths toward the goal on its own until the goal is reached or a hard limit stops it. It adds no authority: scope lists, the testing window, engagement authorisation, rate limits and per-target approval still apply, and a path that needs an out-of-scope target stops the run without widening scope. Limits for this run: %s. Configured scope: %s.",
		automatedLimitSummary(cmd.Limits), automatedScopeText(scope))
	reply, err := c.Elicit(ctx, tool.ElicitRequest{
		Source:  "sift-code automated mode acknowledgement",
		Message: msg,
		Fields: []tool.ElicitField{{
			Name:        "acknowledge",
			Title:       "Acknowledge automated mode",
			Description: "Type your full name to acknowledge this automated run. It is recorded on the engagement ledger with every step.",
		}},
	})
	if err != nil {
		return "", err
	}
	if reply.Declined {
		return "", errors.New("the user declined the acknowledgement")
	}
	name := strings.TrimSpace(firstValue(reply.Values["acknowledge"]))
	if name == "" {
		return "", errors.New("no name was typed, so the run was not acknowledged")
	}
	if utf8.RuneCountInString(name) > 200 || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return "", errors.New("the acknowledgement name is too long or contains control characters")
	}
	return name, nil
}

func firstValue(vs []string) string {
	if len(vs) == 0 {
		return ""
	}
	return vs[0]
}

func newAutomatedRunID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err == nil {
		return "run-" + hex.EncodeToString(b[:])
	}
	return fmt.Sprintf("run-%d", time.Now().UnixNano())
}

func (c *Controller) automatedScopeSnapshot() []string {
	cfg := config.LoadForEdit(config.UserConfigPath())
	var out []string
	add := func(xs []string) {
		for _, x := range xs {
			x = strings.TrimSpace(x)
			if x == "" {
				continue
			}
			seen := false
			for _, y := range out {
				if y == x {
					seen = true
					break
				}
			}
			if !seen {
				out = append(out, x)
			}
		}
	}
	add(cfg.Sift.Engagement.Scope)
	for _, scanner := range []string{"nuclei_scan", "nmap_scan", "sqli_check", "web_crawl", "net_probe", "prowler_scan"} {
		if p := cfg.Sift.ScanScope(scanner); p != nil {
			add(*p)
		}
	}
	add(cfg.Sift.Nornir.Scope)
	return out
}

func (c *Controller) automatedTargetInScope(scanner, target string, addresses []string) bool {
	cfg := config.LoadForEdit(config.UserConfigPath())
	var scope []string
	if p := cfg.Sift.ScanScope(scanner); p != nil {
		scope = append(scope, *p...)
	}
	scope = append(scope, cfg.Sift.Engagement.Scope...)
	return sift.ScopeCovers(scope, target, addresses)
}

func (c *Controller) automatedProgressWatch() func() {
	if c == nil || c.executor == nil {
		return func() {}
	}
	cfg := config.LoadForEdit(config.UserConfigPath())
	normal := ProgressWatchFromConfig(cfg)
	// An automated run must stop itself on a stall; pause is the user's switch
	// for ordinary sessions, but the run owns its own life here.
	c.executor.SetProgressWatch(agent.ProgressWatch{
		Rounds: cfg.ProgressWatchRounds(), TokenMultiple: cfg.ProgressWatchTokenMultiple(), Pause: true,
	})
	return func() { c.executor.SetProgressWatch(normal) }
}

const errAutomatedWallClock = automatedPauseError("wall-clock limit reached")

type automatedPauseError string

func (e automatedPauseError) Error() string { return string(e) }

// automatedTurnContext applies the remaining run caps to one turn's context.
// It returns a stop reason when a cap was already spent before the turn began.
func (c *Controller) automatedTurnContext(ctx context.Context) (context.Context, func(), string) {
	run, active := c.automation.snapshot()
	if !active {
		return ctx, func() {}, ""
	}
	if run.WrappingUp {
		ctx = tool.WithAutomatedCall(ctx, tool.AutomatedCall{RunID: run.ID, AckName: run.AckName, Model: run.Model, Effort: run.Effort})
		ctx = tool.WithAutomatedWriteBack(ctx)
		return ctx, func() {}, ""
	}
	elapsed := time.Since(run.Started)
	switch {
	case elapsed >= run.Limits.Wall:
		return ctx, func() {}, fmt.Sprintf("wall-clock limit reached (%s)", run.Limits.Wall)
	case run.Steps >= run.Limits.Steps:
		return ctx, func() {}, fmt.Sprintf("step limit reached (%d)", run.Limits.Steps)
	case run.Tokens >= run.Limits.Tokens:
		return ctx, func() {}, fmt.Sprintf("token budget reached (%d/%d)", run.Tokens, run.Limits.Tokens)
	case run.Limits.Cost > 0 && run.Cost >= run.Limits.Cost:
		return ctx, func() {}, fmt.Sprintf("cost budget reached (%.4f/%.2f)", run.Cost, run.Limits.Cost)
	}
	remaining := agent.TaskBudget{
		Tokens: max(run.Limits.Tokens-run.Tokens, 1),
		Wall:   max(run.Limits.Wall-elapsed, time.Millisecond),
	}
	if run.Limits.Cost > 0 {
		remaining.Cost = max(run.Limits.Cost-run.Cost, 0.000001)
	}
	ctx = tool.WithAutomatedCall(ctx, tool.AutomatedCall{RunID: run.ID, AckName: run.AckName, Model: run.Model, Effort: run.Effort})
	if run.Planner {
		ctx = tool.WithAutomatedPlanner(ctx)
	}
	ctx = agent.WithTaskBudget(ctx, remaining)
	steps := run.Limits.Steps - run.Steps
	if steps > 0 {
		ctx = agent.WithRunStepLimit(ctx, steps, "automated.steps")
	}
	deadline := run.Started.Add(run.Limits.Wall)
	ctx, cancel := context.WithDeadlineCause(ctx, deadline, errAutomatedWallClock)
	return ctx, cancel, ""
}
