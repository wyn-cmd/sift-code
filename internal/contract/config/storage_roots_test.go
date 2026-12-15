package config

import (
	"strings"
	"testing"

	"reasonix/internal/base/testenv"
)

// A surface offering to move a root has to say when the environment already
// holds it, instead of accepting an edit that resolution would ignore.
func TestPinnedRootNamesTheVariableHoldingIt(t *testing.T) {
	t.Setenv("REASONIX_HOME", testenv.TempDir(t))
	t.Setenv("REASONIX_STATE_HOME", "")
	if got := RootPinnedBy(RootState); got != "" {
		t.Fatalf("unpinned state reported %q", got)
	}
	t.Setenv("REASONIX_STATE_HOME", testenv.TempDir(t))
	if got := RootPinnedBy(RootState); got != "REASONIX_STATE_HOME" {
		t.Fatalf("pinned state reported %q", got)
	}
	if got := RootPinnedBy(RootWorktrees); got != "" {
		t.Fatalf("worktrees have no variable of their own, got %q", got)
	}
}

func quote(s string) string {
	out := make([]rune, 0, len(s)+2)
	out = append(out, '"')
	for _, r := range s {
		if r == '\\' || r == '"' {
			out = append(out, '\\')
		}
		out = append(out, r)
	}
	return string(append(out, '"'))
}

// The setter rules on what configuration can rule on, and refuses the rest
// with a reason rather than writing a line resolution would ignore.
func TestSetStorageDirRefusesWhatItCannotHonour(t *testing.T) {
	t.Setenv("REASONIX_HOME", testenv.TempDir(t))
	c := Default()
	if err := c.SetStorageDir(RootLocks, testenv.TempDir(t)); err == nil {
		t.Fatal("locks accepted a relocation")
	}
	if err := c.SetStorageDir(RootHome, testenv.TempDir(t)); err == nil {
		t.Fatal("home accepted a relocation")
	}
	if err := c.SetStorageDir(RootID("nowhere"), testenv.TempDir(t)); err == nil {
		t.Fatal("an undeclared root accepted a relocation")
	}
	t.Setenv("REASONIX_CACHE_HOME", testenv.TempDir(t))
	if err := c.SetStorageDir(RootCache, testenv.TempDir(t)); err == nil {
		t.Fatal("a root the environment pins accepted a relocation the environment would override")
	}
}

// A project checkout must not be able to redirect where this machine keeps its
// data — the same rule [secrets] and [remote] carry.
func TestProjectConfigCannotRelocateAnything(t *testing.T) {
	c := Default()
	c.Storage = map[string]string{string(RootState): "/from/the/repo"}
	if body := RenderTOMLForScope(c, RenderScopeProject); strings.Contains(body, "[storage]") {
		t.Fatalf("project scope rendered a storage section:\n%s", body)
	}
}
