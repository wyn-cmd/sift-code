package boot

import (
	"fmt"
	"strings"
	"testing"

	"reasonix/internal/tools/sift"
)

// The engagement ledger says which agent made each call. Through the real assembly, a tool call the
// root agent makes in sec-active is written to the workspace ledger with agent "root", the chain
// holds, & engagement_log shows the label. (The sub-agent depth that makes "subagent:<n>" is
// stamped by the agent loop & covered in internal/runtime/agent.)
func TestLedgerNamesTheRootAgentForACallMadeThroughSecActive(t *testing.T) {
	home, root := compositionTestWorkspace(t, "openai")
	provider, _ := callProvider(t, "net_calc", `{"action":"info","cidr":"10.24.0.0/22"}`)
	writeFile(t, root, "reasonix.toml", fmt.Sprintf("default_model = \"test-model\"\n[[providers]]\nname=\"test-model\"\nkind=\"openai\"\nbase_url=%q\nmodel=\"x\"\n", provider.URL+"/v1"))
	approveWorkspaceAt(t, home, root)
	ctrl, err := Build(t.Context(), Options{Home: home, WorkspaceRoot: root, AgentComposition: "builtin:sec-active", resolvedShell: pinnedEffectShell()})
	if err != nil {
		t.Fatal(err)
	}
	ctrl.EnsureSessionPath()
	err = ctrl.RunTurn(t.Context(), "What is 10.24.0.0/22?")
	ctrl.Close()
	if err != nil {
		t.Fatal(err)
	}
	entries, check, err := sift.ReadLedger(root)
	if err != nil || !check.Intact() {
		t.Fatalf("ledger: %v, %+v", err, check)
	}
	var calls []sift.LedgerEntry
	for _, e := range entries {
		if e.Kind == sift.LedgerTool && e.Tool == "net_calc" {
			calls = append(calls, e)
		}
	}
	if len(calls) != 1 || calls[0].Agent != "root" || calls[0].Outcome != "ok" {
		t.Fatalf("net_calc entries = %+v, want one ok call made by root", calls)
	}
	text, intact, err := sift.RenderLedger(root, 50)
	if err != nil || !intact || !strings.Contains(text, "net_calc") || !strings.Contains(text, "agent=root") {
		t.Fatalf("engagement_log text = %q (intact %v, err %v)", text, intact, err)
	}
}
