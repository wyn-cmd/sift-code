package migration

import (
	"os"
	"path/filepath"
	"testing"

	"reasonix/internal/base/testenv"
	"reasonix/internal/contract/config"
	"reasonix/internal/contract/event"
	"reasonix/internal/state/workspacelist"
)

func seed(t *testing.T, dir, name, file string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, name), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name, file), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
}

// defaultRoots puts the OS defaults in a temp tree and clears both redirects,
// so what runs is the path a real install takes.
func defaultRoots(t *testing.T) string {
	t.Helper()
	base := testenv.TempDir(t)
	t.Setenv("HOME", base)
	t.Setenv("USERPROFILE", base)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(base, ".config"))
	t.Setenv("AppData", filepath.Join(base, "AppData"))
	t.Setenv("REASONIX_HOME", "")
	t.Setenv("REASONIX_STATE_HOME", "")
	return base
}

// A run that redirects its roots by environment is a scratch run; it must not
// pull the production install across, which is the rule the legacy importers
// already follow.
func TestAdoptSkipsWhenTheRootsAreRedirectedForThisRun(t *testing.T) {
	base := testenv.TempDir(t)
	home := filepath.Join(base, "home")
	t.Setenv("REASONIX_HOME", home)
	t.Setenv("REASONIX_STATE_HOME", filepath.Join(base, "state"))
	seed(t, home, "appearance", "wp.png")
	if got := AdoptRelocatedStateEntries(event.Discard); len(got) != 0 {
		t.Fatalf("a redirected run adopted %v", got)
	}
}

func put(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// With the state root where it defaults to, there is no previous root: nothing
// may be renamed or copied onto itself.
func TestAdoptLeavesAnUnmovedInstallAlone(t *testing.T) {
	base := defaultRoots(t)
	_ = base
	home := config.ReasonixHomeDir()
	if home == "" {
		t.Skip("no default home on this platform")
	}
	if config.MemoryUserDir() != home {
		t.Skip("state root does not default to home here")
	}
	put(t, filepath.Join(home, "AGENTS.md"), "rules")
	put(t, filepath.Join(home, "memory", "global", "m.md"), "m")
	put(t, filepath.Join(home, workspacelist.FileName), `{"paths":["/w"]}`)
	if got := AdoptRelocatedStateEntries(event.Discard); len(got) != 0 {
		t.Fatalf("adopted %v on an unmoved install", got)
	}
	for _, name := range []string{"AGENTS.md", "memory", workspacelist.FileName} {
		if !exists(filepath.Join(home, name)) {
			t.Errorf("%s was set aside on an unmoved install", name)
		}
	}
}
