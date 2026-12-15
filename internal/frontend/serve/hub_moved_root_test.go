package serve

import (
	"context"
	"path/filepath"
	"testing"

	"reasonix/internal/base/testenv"
	"reasonix/internal/contract/provider"
	"reasonix/internal/state/sessionstore"
)

func TestAPathThatIsNotTheMovedSessionIsStillRefused(t *testing.T) {
	root := testenv.TempDir(t)
	writeServeModelConfig(t)
	closeSharedCatalogsOnCleanup(t)
	h := NewHub(HubOptions{ProviderResolver: homeResolver()})
	defer h.Shutdown()
	dir := SessionDirFor(root)
	s := sessionstore.NewSession("system")
	s.Add(provider.Message{Role: provider.RoleUser, Content: "kept"})
	s.Add(provider.Message{Role: provider.RoleAssistant, Content: "an answer"})
	if err := s.SaveSnapshot(filepath.Join(dir, "20261001-120000.jsonl")); err != nil {
		t.Fatal(err)
	}
	elsewhere := testenv.TempDir(t)
	cases := map[string]string{
		"dot-dot":        elsewhere + string(filepath.Separator) + "x" + string(filepath.Separator) + ".." + string(filepath.Separator) + filepath.Base(dir) + string(filepath.Separator) + "20261001-120000.jsonl",
		"another folder": filepath.Join(elsewhere, "gone", "20261001-120000.jsonl"),
		"other name":     filepath.Join(elsewhere, filepath.Base(dir), "20261001-999999.jsonl"),
	}
	for name, p := range cases {
		_, err := h.Open(context.Background(), OpenRequest{Root: root, SessionPath: p})
		if err == nil {
			t.Errorf("%s: %s opened", name, p)
		}
	}
}

// A remembered path from another project names that project's conversation, not
// this one's: a file of the same name in this project's directory must not stand
// in for it.
func TestAPathFromAnotherProjectIsNotResolvedIntoThisOne(t *testing.T) {
	root := testenv.TempDir(t)
	writeServeModelConfig(t)
	closeSharedCatalogsOnCleanup(t)
	h := NewHub(HubOptions{ProviderResolver: homeResolver()})
	defer h.Shutdown()
	dir := SessionDirFor(root)
	const name = "20261001-120000.jsonl"
	s := sessionstore.NewSession("system")
	s.Add(provider.Message{Role: provider.RoleUser, Content: "this project's talk"})
	s.Add(provider.Message{Role: provider.RoleAssistant, Content: "an answer"})
	if err := s.SaveSnapshot(filepath.Join(dir, name)); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(filepath.Dir(filepath.Dir(dir)), "some-other-project", "sessions", name)
	if rt, err := h.Open(context.Background(), OpenRequest{Root: root, SessionPath: other}); err == nil {
		h.Close(rt.ID)
		t.Fatalf("a path under another project's session folder opened %s", rt.Server.Controller().SessionPath())
	}
}
