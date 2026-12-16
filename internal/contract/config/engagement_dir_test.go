package config

import (
	"path/filepath"
	"testing"

	"reasonix/internal/base/testenv"
)

// The engagement ledger's HMAC key is the one secret that makes a rewritten
// ledger detectable, so it sits under the state root, outside every project,
// & is denied to every reader the way the peer spool is.
func TestEngagementDirIsUnderTheStateRootAndDeniedToReaders(t *testing.T) {
	cfg := Default()
	cfg.roots = RootsForHome(testenv.TempDir(t))

	dir := cfg.Roots().EngagementDir()
	if dir == "" || filepath.Base(dir) != "engagement" || filepath.Dir(dir) != filepath.Dir(cfg.Roots().SessionDir()) {
		t.Fatalf("EngagementDir = %q, want <state root>/engagement beside sessions", dir)
	}
	for _, root := range cfg.ForbiddenRootsForRoot(testenv.TempDir(t)) {
		if samePath(root, dir) {
			return
		}
	}
	t.Fatalf("ForbiddenRootsForRoot does not list %s", dir)
}
