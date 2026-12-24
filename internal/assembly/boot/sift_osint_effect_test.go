package boot

import (
	"testing"

	"reasonix/internal/contract/agentcomposition"
)

// Every built-in composition must start: one whose sift tools are never
// registered fails with "Required module is unavailable".
func TestEveryBuiltinCompositionStarts(t *testing.T) {
	for _, d := range agentcomposition.Builtins() {
		t.Run(d.ID, func(t *testing.T) {
			home, root := compositionTestWorkspace(t, "openai")
			res, err := BuildRuntime(t.Context(), Options{
				Home: home, WorkspaceRoot: root, AgentComposition: d.ID, resolvedShell: pinnedEffectShell(),
			})
			if err != nil {
				t.Fatalf("BuildRuntime(%s): %v", d.ID, err)
			}
			res.Controller.Close()
		})
	}
}

func TestEffectOSINTCompositionOffersItsTools(t *testing.T) {
	home, root := compositionTestWorkspace(t, "openai")
	res, err := BuildRuntime(t.Context(), Options{
		Home: home, WorkspaceRoot: root, AgentComposition: agentcomposition.BuiltinOSINT, resolvedShell: pinnedEffectShell(),
	})
	if err != nil {
		t.Fatalf("BuildRuntime(osint): %v", err)
	}
	defer res.Controller.Close()
	visible := map[string]bool{}
	for _, s := range res.Snapshot.ToolSchemas() {
		visible[s.Name] = true
	}
	for _, want := range []string{"osint_lookup", "osint_board", "media_metadata", "use_capability"} {
		if !visible[want] {
			t.Errorf("osint mode does not offer %s", want)
		}
	}
	for _, never := range []string{"write_file", "edit_file", "multi_edit", "nmap_scan", "nuclei_scan"} {
		if visible[never] {
			t.Errorf("osint mode offers %s", never)
		}
	}
}
