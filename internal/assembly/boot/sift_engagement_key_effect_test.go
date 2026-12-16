package boot

import (
	"testing"

	"reasonix/internal/contract/config"
	"reasonix/internal/tools/sift"
)

// A session keys its workspace's ledger with the key under the user's state
// root: the assembly, not the tool, is what points the ledger at it.
func TestBuiltSessionKeysItsLedgerOutsideTheWorkspace(t *testing.T) {
	home, root := compositionTestWorkspace(t, "openai")
	writeFile(t, root, "reasonix.toml", "default_model = \"test-model\"\n[[providers]]\nname=\"test-model\"\nkind=\"openai\"\nbase_url=\"http://127.0.0.1:1/v1\"\nmodel=\"x\"\n")
	approveWorkspaceAt(t, home, root)
	ctrl, err := Build(t.Context(), Options{Home: home, WorkspaceRoot: root, AgentComposition: "builtin:sec-triage", resolvedShell: pinnedEffectShell()})
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Close()
	info, err := sift.LedgerKeyStatus(root)
	if err != nil {
		t.Fatalf("the session left ledger keying off: %v", err)
	}
	if want := config.RootsForHome(home).EngagementDir(); info.Dir != want {
		t.Errorf("key directory = %q, want %q under the state root", info.Dir, want)
	}
}
