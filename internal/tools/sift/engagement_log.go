package sift

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"reasonix/internal/contract/tool"
)

// ledgered records every call of the tool it wraps on the engagement ledger:
// which tool, against what, how it ended, & the hash of its arguments. The
// arguments themselves are not kept, since they can carry secrets.
type ledgered struct {
	tool.Tool
	root string
	eng  EngagementEndpoint
}

var ledgerSubjectKeys = []string{"target", "path", "rules", "query", "config_dir", "image", "device", "name", "program"}

// Provenance declares target-facing sift tool results as external target data.
func (l ledgered) Provenance(args json.RawMessage) tool.Provenance {
	if p, ok := l.Tool.(tool.ProvenanceDeclarer); ok {
		if declared := p.Provenance(args); declared.Kind != "" {
			return declared
		}
	}
	return ToolProvenance(l.Name(), args)
}

// ApprovalPreview forwards the underlying tool's structured approval preview when it has one.
func (l ledgered) ApprovalPreview(args json.RawMessage) *tool.ApprovalPreview {
	if p, ok := l.Tool.(tool.ApprovalPreviewer); ok {
		return p.ApprovalPreview(args)
	}
	return nil
}

func (l ledgered) Execute(ctx context.Context, args json.RawMessage) (string, error) {
	if call, ok := tool.AutomatedCallFrom(ctx); ok {
		if block := automatedToolBlock(l.root, call.RunID, l.Name(), args); block != "" {
			return "", fmt.Errorf("%s", block)
		}
	}
	if tool.AutomatedPlannerFrom(ctx) && IsTargetFacingTool(l.Name()) {
		return "", fmt.Errorf("blocked: the automated planner pass cannot execute target-facing tool %s; record routes as hypotheses/todos and let the worker execute one route", l.Name())
	}
	start := time.Now()
	out, err := l.Tool.Execute(ctx, args)
	sum := sha256.Sum256(args)
	e := LedgerEntry{Kind: LedgerTool, Tool: l.Name(), Subject: ledgerSubject(args), ArgsSHA256: hex.EncodeToString(sum[:]),
		Outcome: "ok", DurationMS: time.Since(start).Milliseconds(), Agent: callerLabel(ctx),
		Provenance: ToolProvenanceLabel(l.Name(), args)}
	applyAutomatedIdentity(ctx, &e)
	if err != nil {
		e.Outcome, e.Detail = "error", oneLine(err.Error(), 300)
	}
	led := newLedger(l.root)
	led.eng = l.eng.get
	_ = led.append(e)
	return out, err
}

func ledgerSubject(args json.RawMessage) string {
	var m map[string]any
	if json.Unmarshal(args, &m) != nil {
		return ""
	}
	for _, k := range ledgerSubjectKeys {
		if s, ok := m[k].(string); ok && strings.TrimSpace(s) != "" {
			return oneLine(s, 120)
		}
	}
	return ""
}

type engagementLogTool struct{ root string }

func newEngagementLogTool(root string) *engagementLogTool { return &engagementLogTool{root: root} }

func (t *engagementLogTool) Name() string   { return "engagement_log" }
func (t *engagementLogTool) ReadOnly() bool { return true }
func (t *engagementLogTool) Description() string {
	return "Read the host's engagement ledger for this workspace: every sift tool call (tool, target, outcome, duration), every active-scan authorisation decision (in scope, approved, denied, refused, outside the testing window), every automated-mode step (run id, acknowledging name, redacted arguments, result, bounded output & its hash, scope decision, model & effort), every structured automated record (hypothesis, asset, fact, observation_negative, coverage, evidence, finding, attempt), & every file the host saved with its SHA-256. Reports whether the hash chain is intact. Set view=\"automated_state\" to read the hypothesis board, dead ends, coverage gaps, findings with evidence hashes, and remaining budgets for a run. The host writes it, not you, so use it as the source of truth for what was done when writing up findings, a report, or a runbook, instead of recalling it. Filter by run_id to read one automated run's log."
}
func (t *engagementLogTool) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "kind": { "type": "string", "enum": ["tool", "auth", "artifact", "note", "automated", "step", "attempt", "hypothesis", "asset", "fact", "observation_negative", "coverage", "evidence", "finding", "retest", "threat_model", "threat_model_amendment", "test_object"], "description": "Only entries of this kind." },
    "tool": { "type": "string", "description": "Only entries for this tool." },
    "run_id": { "type": "string", "description": "Only entries for this automated run." },
    "view": { "type": "string", "enum": ["automated_state"], "description": "automated_state: projected hypothesis board, dead ends, coverage gaps, findings/evidence hashes, and remaining budgets (defaults to the latest run when run_id is omitted)." },
    "limit": { "type": "integer", "description": "Most recent entries to list (default 100, max 500)." }
  }
}`)
}

func (t *engagementLogTool) Execute(_ context.Context, raw json.RawMessage) (string, error) {
	var a struct {
		Kind  string `json:"kind"`
		Tool  string `json:"tool"`
		RunID string `json:"run_id"`
		View  string `json:"view"`
		Limit int    `json:"limit"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", fmt.Errorf("engagement_log: invalid args: %w", err)
	}
	entries, check, err := ReadLedger(t.root)
	if err != nil {
		return "", fmt.Errorf("engagement_log: %w", err)
	}
	if strings.EqualFold(strings.TrimSpace(a.View), "automated_state") {
		return capRender(renderAutomatedState(entries, check, a.RunID)), nil
	}
	return capRender(renderLedgerForRun(entries, check, a.Kind, a.Tool, a.RunID, clampCount(a.Limit, 100, 500))), nil
}

// RenderLedger reads the workspace ledger & renders it the way engagement_log does; intact is false when the chain is broken.
func RenderLedger(root string, limit int) (text string, intact bool, err error) {
	entries, check, err := ReadLedger(root)
	if err != nil {
		return "", false, err
	}
	return renderLedgerForRun(entries, check, "", "", "", limit), check.Intact(), nil
}

func renderLedger(entries []LedgerEntry, check LedgerCheck, kind, toolName string, limit int) string {
	return renderLedgerForRun(entries, check, kind, toolName, "", limit)
}

func renderLedgerForRun(entries []LedgerEntry, check LedgerCheck, kind, toolName, runID string, limit int) string {
	var b strings.Builder
	if len(entries) == 0 {
		return "engagement_log: the ledger is empty; no sift tool has run in this workspace yet.\n"
	}
	fmt.Fprintf(&b, "engagement_log: %d entries, %s .. %s, chain head %s\n", len(entries), entries[0].Time, entries[len(entries)-1].Time, check.Head)
	if check.Intact() {
		fmt.Fprintf(&b, "integrity: intact (every entry chains to the one before it); %s\n", check.KeyState())
	} else {
		fmt.Fprintf(&b, "integrity: BROKEN at entry %d: %s. Do not rely on entries from there on.\n", check.BrokenAt, check.Problem)
	}
	b.WriteString(renderToolCallSummary(entries))
	shown := filterLedgerEntries(entries, kind, toolName, runID)
	if len(shown) > limit {
		fmt.Fprintf(&b, "(%d earlier matching entries not shown)\n", len(shown)-limit)
		shown = shown[len(shown)-limit:]
	}
	for _, e := range shown {
		b.WriteString(renderLedgerEntry(e))
		b.WriteString("\n")
	}
	return b.String()
}

func renderToolCallSummary(entries []LedgerEntry) string {
	calls := map[string][2]int{}
	for _, e := range entries {
		if e.Kind != LedgerTool {
			continue
		}
		c := calls[e.Tool]
		if e.Outcome == "ok" {
			c[0]++
		} else {
			c[1]++
		}
		calls[e.Tool] = c
	}
	names := make([]string, 0, len(calls))
	for n := range calls {
		names = append(names, n)
	}
	sort.Strings(names)
	if len(names) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("tool calls (ok/error):")
	for _, n := range names {
		fmt.Fprintf(&b, " %s %d/%d;", n, calls[n][0], calls[n][1])
	}
	b.WriteString("\n")
	return b.String()
}

func filterLedgerEntries(entries []LedgerEntry, kind, toolName, runID string) []LedgerEntry {
	var shown []LedgerEntry
	for _, e := range entries {
		if (kind == "" || e.Kind == kind) && (toolName == "" || e.Tool == toolName) && (runID == "" || e.RunID == runID) {
			shown = append(shown, e)
		}
	}
	return shown
}

func renderLedgerEntry(e LedgerEntry) string {
	var b strings.Builder
	fmt.Fprintf(&b, "#%d %s %s %s", e.Seq, e.Time, e.Kind, e.Tool)
	writeFields(&b, [][2]string{
		{"subject", e.Subject}, {"run", e.RunID}, {"acknowledged_by", e.AckName},
		{"agent", e.Agent}, {"model", e.Model}, {"effort", e.Effort}, {"package", e.Package},
		{"authorisation", e.Auth}, {"scope", e.ScopeDecision},
	})
	if e.Step > 0 {
		fmt.Fprintf(&b, " step=%d", e.Step)
	}
	if e.Outcome != "" {
		b.WriteString(" " + e.Outcome)
	}
	if e.Args != "" {
		b.WriteString(" args=" + e.Args)
	}
	if e.Artifact != "" {
		fmt.Fprintf(&b, " %s sha256=%s", e.Artifact, e.SHA256)
	}
	if e.Output != "" {
		b.WriteString(" output=" + e.Output)
	}
	if e.OutputSHA256 != "" {
		b.WriteString(" output_sha256=" + e.OutputSHA256)
	}
	if e.Data != "" {
		b.WriteString(" data=" + e.Data)
	}
	if e.Detail != "" {
		b.WriteString(" (" + e.Detail + ")")
	}
	return b.String()
}

func writeFields(b *strings.Builder, fields [][2]string) {
	for _, f := range fields {
		if f[1] == "" {
			continue
		}
		if f[0] == "subject" || f[0] == "outcome" {
			b.WriteString(" " + f[1])
			continue
		}
		if f[0] == "authorisation" {
			b.WriteString(" authorisation=" + f[1])
			continue
		}
		b.WriteString(" " + f[0] + "=" + f[1])
	}
}
