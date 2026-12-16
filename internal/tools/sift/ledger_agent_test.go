package sift

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"reasonix/internal/contract/tool"
)

func asAgent(depth int) context.Context {
	return tool.WithCaller(context.Background(), tool.Caller{Depth: depth})
}

func TestCallerLabelNamesRootAndSubagentDepth(t *testing.T) {
	for name, tc := range map[string]struct {
		ctx  context.Context
		want string
	}{
		"no agent loop": {context.Background(), ""},
		"root":          {asAgent(0), "root"},
		"sub-agent":     {asAgent(1), "subagent:1"},
		"nested":        {asAgent(3), "subagent:3"},
		"negative":      {asAgent(-2), "root"},
	} {
		if got := callerLabel(tc.ctx); got != tc.want {
			t.Errorf("%s: label %q, want %q", name, got, tc.want)
		}
	}
}

func ledgerAgents(t *testing.T, root string) []string {
	t.Helper()
	entries, check, err := ReadLedger(root)
	if err != nil || !check.Intact() {
		t.Fatalf("ledger: %v, %+v", err, check)
	}
	out := make([]string, len(entries))
	for i, e := range entries {
		out[i] = e.Agent
	}
	return out
}

func TestLedgeredToolRecordsWhichAgentMadeTheCall(t *testing.T) {
	root := workspace(t)
	wrapped := ledgered{Tool: stubTool{name: "log_triage"}, root: root}
	for _, ctx := range []context.Context{asAgent(0), asAgent(2), context.Background()} {
		if _, err := wrapped.Execute(ctx, json.RawMessage(`{}`)); err != nil {
			t.Fatal(err)
		}
	}
	if got := strings.Join(ledgerAgents(t, root), ","); got != "root,subagent:2," {
		t.Fatalf("agents = %q, want root, subagent:2 & one with no label", got)
	}
}

// With no approver in the context an out-of-scope request is refused; the entry still says who asked.
func TestAuthorisationEntryNamesTheAgentThatAskedForTheScan(t *testing.T) {
	ip := []net.IP{net.ParseIP("10.20.0.5")}
	now := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	eng := EngagementSettings{Name: "Acme", Reference: "SOW-1", AuthorisedBy: "A. Client"}
	root := workspace(t)
	_ = authoriseOnce(asAgent(1), authFor(root, eng, now), nil, 20, "app.example.com", ip, "web")
	if e := lastAuth(t, root); e.Agent != "subagent:1" || e.Auth != authNoApprover {
		t.Fatalf("sub-agent request recorded as %+v", e)
	}
	if err := authoriseOnce(asAgent(0), authFor(root, eng, now), []string{"10.20.0.0/24"}, 20, "app.example.com", ip, "web"); err != nil {
		t.Fatal(err)
	}
	if e := lastAuth(t, root); e.Agent != "root" || e.Auth != authInScope {
		t.Fatalf("root request recorded as %+v", e)
	}
}

func TestArtifactEntryNamesTheAgentUnlessTheCallerCannotSay(t *testing.T) {
	l, root := testLedger(t)
	l.artifactFor(asAgent(1), "nmap_scan", "10.0.0.9", ".sift/scans/a.xml", []byte("a"))
	l.artifactFor(asAgent(0), "nmap_scan", "10.0.0.9", ".sift/scans/b.xml", []byte("b"))
	l.artifactFor(context.Background(), "sqli_check", "10.0.0.9", ".sift/scans/c.json", []byte("c"))
	if got := strings.Join(ledgerAgents(t, root), ","); got != "subagent:1,root," {
		t.Fatalf("agents = %q", got)
	}
}

func TestReportExportArtifactNamesTheAgentThatWroteIt(t *testing.T) {
	root := workspace(t)
	w := &reportExportTool{root: root, now: time.Now}
	if err := w.write(asAgent(1), ".sift/reports/r.md", []byte("# report")); err != nil {
		t.Fatal(err)
	}
	if got := ledgerAgents(t, root); len(got) != 1 || got[0] != "subagent:1" {
		t.Fatalf("agents = %v", got)
	}
}

// The label is covered by the hash, so editing "subagent:1" to "root" breaks the chain.
func TestLedgerAgentLabelCannotBeEditedWithoutBreakingTheChain(t *testing.T) {
	l, root := testLedger(t)
	for _, a := range []string{"root", "subagent:1", "root"} {
		if err := l.append(LedgerEntry{Kind: LedgerTool, Tool: "log_triage", Outcome: "ok", Agent: a}); err != nil {
			t.Fatal(err)
		}
	}
	raw, _ := os.ReadFile(l.path())
	if err := os.WriteFile(l.path(), []byte(strings.Replace(string(raw), `"agent":"subagent:1"`, `"agent":"root"`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	_, check, _ := ReadLedger(root)
	if check.Intact() || check.BrokenAt != 2 {
		t.Fatalf("a rewritten agent label read as intact: %+v", check)
	}
}

// Entries written before the label existed carry no "agent" key & keep verifying.
func TestLedgerWithoutAgentLabelsStillVerifies(t *testing.T) {
	l, root := testLedger(t)
	_ = l.append(LedgerEntry{Kind: LedgerTool, Tool: "log_triage", Outcome: "ok"})
	raw, _ := os.ReadFile(l.path())
	if strings.Contains(string(raw), "agent") {
		t.Fatalf("an unlabelled entry wrote an agent key: %s", raw)
	}
	if _, check, _ := ReadLedger(root); !check.Intact() {
		t.Fatalf("unlabelled ledger not intact: %+v", check)
	}
}

func TestEngagementLogShowsWhichAgentMadeEachCall(t *testing.T) {
	root := workspace(t)
	for _, ctx := range []context.Context{asAgent(0), asAgent(1)} {
		if _, err := (ledgered{Tool: stubTool{name: "log_triage"}, root: root}).Execute(ctx, json.RawMessage(`{"path":"auth.log"}`)); err != nil {
			t.Fatal(err)
		}
	}
	out, err := newEngagementLogTool(root).Execute(context.Background(), json.RawMessage(`{}`))
	if err != nil || !strings.Contains(out, "auth.log agent=root ok") || !strings.Contains(out, "auth.log agent=subagent:1 ok") {
		t.Fatalf("out = %q, err = %v", out, err)
	}
}
