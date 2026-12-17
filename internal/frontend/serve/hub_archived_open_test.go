package serve

import (
	"context"
	"path/filepath"
	"testing"

	"reasonix/internal/base/testenv"
	"reasonix/internal/contract/provider"
	"reasonix/internal/state/sessionstore"
)

// Opening an archived conversation shows that conversation, and what the
// person archived stays archived until they say otherwise.
func TestOpeningAnArchivedSessionKeepsItArchived(t *testing.T) {
	root := testenv.TempDir(t)
	writeServeModelConfig(t)
	closeSharedCatalogsOnCleanup(t)
	h := NewHub(HubOptions{ProviderResolver: homeResolver()})
	defer h.Shutdown()
	path := filepath.Join(SessionDirFor(root), "20261001-120000.jsonl")
	s := sessionstore.NewSession("system")
	s.Add(provider.Message{Role: provider.RoleUser, Content: "first topic of the archived talk"})
	s.Add(provider.Message{Role: provider.RoleAssistant, Content: "an answer"})
	if err := s.SaveSnapshot(path); err != nil {
		t.Fatal(err)
	}
	if err := sessionstore.SetSessionArchived(path, true); err != nil {
		t.Fatal(err)
	}

	rt, err := h.Open(context.Background(), OpenRequest{Root: root, SessionPath: path})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { rt.Server.Controller().Close() })

	if got := rt.Server.Controller().SessionPath(); mustEval(t, got) != mustEval(t, path) {
		t.Fatalf("the pane is on %q, want the archived session %q", got, path)
	}
	meta, _, err := sessionstore.LoadBranchMeta(path)
	if err != nil {
		t.Fatal(err)
	}
	if !meta.Archived {
		t.Fatal("opening the archived session un-archived it")
	}
}

func mustEval(t *testing.T, p string) string {
	t.Helper()
	r, err := filepath.EvalSymlinks(p)
	if err != nil {
		t.Fatal(err)
	}
	return r
}
