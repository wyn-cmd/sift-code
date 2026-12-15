package serve

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"reasonix/internal/contract/provider"
	"reasonix/internal/session/control"
	"reasonix/internal/state/sessionstore"
	"reasonix/internal/state/store"
)

func TestSweepWaitsForAWindowToSyncItsPins(t *testing.T) {
	s := newProviderEditServer(t)
	dir := s.ctl().SessionDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "old.jsonl")
	sess := sessionstore.NewSession("sys")
	sess.Add(provider.Message{Role: provider.RoleUser, Content: "hi"})
	if err := sess.Save(path); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-90 * 24 * time.Hour)
	if err := sessionstore.UpdateBranchMeta(path, false, func(m *sessionstore.BranchMeta) error {
		m.UpdatedAt = old
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{path, store.SessionEventLog(path)} {
		if _, err := os.Stat(p); err == nil {
			_ = os.Chtimes(p, old, old)
		}
	}
	if err := s.ctl().SaveAutoArchiveSettings(control.AutoArchiveSettings{Enabled: true, Days: 3}); err != nil {
		t.Fatal(err)
	}
	pinsSynced.Store(false)
	t.Cleanup(func() { pinsSynced.Store(false) })
	if n := s.sweepInactiveSessions(); n != 0 {
		t.Fatalf("archived %d before any window synced its pins", n)
	}
	pinsSynced.Store(true)
	if n := s.sweepInactiveSessions(); n != 1 {
		t.Fatalf("archived %d after the sync, want 1", n)
	}
}
