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

// ApprovalPreview forwards the underlying tool's structured approval preview when it has one.
func (l ledgered) ApprovalPreview(args json.RawMessage) *tool.ApprovalPreview {
	if p, ok := l.Tool.(tool.ApprovalPreviewer); ok {
		return p.ApprovalPreview(args)
	}
	return nil
}

func (l ledgered) Execute(ctx context.Context, args json.RawMessage) (string, error) {
	start := time.Now()
	out, err := l.Tool.Execute(ctx, args)
	sum := sha256.Sum256(args)
	e := LedgerEntry{Kind: LedgerTool, Tool: l.Name(), Subject: ledgerSubject(args), ArgsSHA256: hex.EncodeToString(sum[:]),
		Outcome: "ok", DurationMS: time.Since(start).Milliseconds(), Agent: callerLabel(ctx)}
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
	return "Read the host's engagement ledger for this workspace: every sift tool call (tool, target, outcome, duration), every active-scan authorisation decision (in scope, approved, denied, refused, outside the testing window), & every file the host saved with its SHA-256. Reports whether the hash chain is intact. The host writes it, not you, so use it as the source of truth for what was done when writing up findings or a report, instead of recalling it."
}
func (t *engagementLogTool) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "kind": { "type": "string", "enum": ["tool", "auth", "artifact", "note"], "description": "Only entries of this kind." },
    "tool": { "type": "string", "description": "Only entries for this tool." },
    "limit": { "type": "integer", "description": "Most recent entries to list (default 100, max 500)." }
  }
}`)
}

func (t *engagementLogTool) Execute(_ context.Context, raw json.RawMessage) (string, error) {
	var a struct {
		Kind  string `json:"kind"`
		Tool  string `json:"tool"`
		Limit int    `json:"limit"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", fmt.Errorf("engagement_log: invalid args: %w", err)
	}
	entries, check, err := ReadLedger(t.root)
	if err != nil {
		return "", fmt.Errorf("engagement_log: %w", err)
	}
	return capRender(renderLedger(entries, check, a.Kind, a.Tool, clampCount(a.Limit, 100, 500))), nil
}

// RenderLedger reads the workspace ledger & renders it the way engagement_log does; intact is false when the chain is broken.
func RenderLedger(root string, limit int) (text string, intact bool, err error) {
	entries, check, err := ReadLedger(root)
	if err != nil {
		return "", false, err
	}
	return renderLedger(entries, check, "", "", limit), check.Intact(), nil
}

func renderLedger(entries []LedgerEntry, check LedgerCheck, kind, toolName string, limit int) string {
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
	calls := map[string][2]int{}
	for _, e := range entries {
		if e.Kind == LedgerTool {
			c := calls[e.Tool]
			if e.Outcome == "ok" {
				c[0]++
			} else {
				c[1]++
			}
			calls[e.Tool] = c
		}
	}
	names := make([]string, 0, len(calls))
	for n := range calls {
		names = append(names, n)
	}
	sort.Strings(names)
	if len(names) > 0 {
		b.WriteString("tool calls (ok/error):")
		for _, n := range names {
			fmt.Fprintf(&b, " %s %d/%d;", n, calls[n][0], calls[n][1])
		}
		b.WriteString("\n")
	}
	var shown []LedgerEntry
	for _, e := range entries {
		if (kind == "" || e.Kind == kind) && (toolName == "" || e.Tool == toolName) {
			shown = append(shown, e)
		}
	}
	if len(shown) > limit {
		fmt.Fprintf(&b, "(%d earlier matching entries not shown)\n", len(shown)-limit)
		shown = shown[len(shown)-limit:]
	}
	for _, e := range shown {
		fmt.Fprintf(&b, "#%d %s %s %s", e.Seq, e.Time, e.Kind, e.Tool)
		if e.Subject != "" {
			b.WriteString(" " + e.Subject)
		}
		if e.Agent != "" {
			b.WriteString(" agent=" + e.Agent)
		}
		if e.Package != "" {
			b.WriteString(" package=" + e.Package)
		}
		if e.Auth != "" {
			b.WriteString(" authorisation=" + e.Auth)
		}
		if e.Outcome != "" {
			b.WriteString(" " + e.Outcome)
		}
		if e.Artifact != "" {
			fmt.Fprintf(&b, " %s sha256=%s", e.Artifact, e.SHA256)
		}
		if e.Detail != "" {
			b.WriteString(" (" + e.Detail + ")")
		}
		b.WriteString("\n")
	}
	return b.String()
}
