package boot

import (
	"strings"
	"testing"

	"reasonix/internal/contract/agentcomposition"
	"reasonix/internal/runtime/agent"
)

func TestSiftDeferredProviderSurfaceReducesSchemasWhileKeepingAllToolsCallable(t *testing.T) {
	home, root := compositionTestWorkspace(t, "openai")

	res, err := BuildRuntime(t.Context(), Options{
		Home:             home,
		WorkspaceRoot:    root,
		AgentComposition: agentcomposition.BuiltinOperator,
		resolvedShell:    pinnedEffectShell(),
	})
	if err != nil {
		t.Fatalf("BuildRuntime(operator): %v", err)
	}
	defer res.Controller.Close()

	visible := res.Snapshot.ToolSchemas()
	if len(visible) >= 35 {
		t.Fatalf("expected deferred provider-visible schema surface < 35 tools, got %d", len(visible))
	}
	visibleSet := map[string]bool{}
	for _, s := range visible {
		visibleSet[s.Name] = true
	}
	for _, want := range []string{"bash", "read_file", "edit_file", "use_capability", "nmap_scan", "nuclei_scan", "sqli_check", "secret_scan"} {
		if !visibleSet[want] {
			t.Errorf("expected signature/core tool %q to be provider-visible", want)
		}
	}
	for _, deferred := range []string{"ghidra_inspect", "volatility_inspect", "batfish_query", "pentest_report"} {
		if visibleSet[deferred] {
			t.Errorf("expected long-tail tool %q to be deferred out of provider schemas", deferred)
		}
	}
	sys := res.Snapshot.SystemPrompt()
	if !strings.Contains(sys, "Additional specialized tools in this mode are available via use_capability") || !strings.Contains(sys, "ghidra_inspect") {
		t.Fatalf("system prompt missing static deferred tool index")
	}
	shape := agent.CaptureShape(sys, visible, 0)
	if shape.ToolSchemaTokens > 10_000 {
		t.Fatalf("operator provider schema tokens = %d, expected <= 10000 after deferral", shape.ToolSchemaTokens)
	}
	t.Logf("operator: provider_visible=%d schema_tokens=%d", len(visible), shape.ToolSchemaTokens)
}

func TestSiftSecTriageDeferredSurfaceKeepsWriteToolsExcluded(t *testing.T) {
	home, root := compositionTestWorkspace(t, "openai")

	res, err := BuildRuntime(t.Context(), Options{
		Home:             home,
		WorkspaceRoot:    root,
		AgentComposition: agentcomposition.BuiltinSecTriage,
		resolvedShell:    pinnedEffectShell(),
	})
	if err != nil {
		t.Fatalf("BuildRuntime(sec-triage): %v", err)
	}
	defer res.Controller.Close()

	visible := res.Snapshot.ToolSchemas()
	visibleSet := map[string]bool{}
	for _, s := range visible {
		visibleSet[s.Name] = true
	}
	for _, forbidden := range []string{"write_file", "edit_file", "multi_edit", "delete_range", "delete_symbol", "move_file", "notebook_edit"} {
		if visibleSet[forbidden] {
			t.Fatalf("hardened sec-triage exposed write tool %q", forbidden)
		}
	}
	if !visibleSet["use_capability"] {
		t.Fatal("sec-triage missing use_capability")
	}
	if len(visible) >= 30 {
		t.Fatalf("sec-triage visible schemas = %d, want < 30", len(visible))
	}
	shape := agent.CaptureShape(res.Snapshot.SystemPrompt(), visible, 0)
	t.Logf("sec-triage: provider_visible=%d schema_tokens=%d", len(visible), shape.ToolSchemaTokens)
}
