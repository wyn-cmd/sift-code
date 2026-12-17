package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reasonix/internal/base/testenv"
)

func TestAutoUpdateIsOffByDefaultAndUserGlobalOnly(t *testing.T) {
	home := testenv.TempDir(t)
	t.Setenv("REASONIX_HOME", home)
	root := testenv.TempDir(t)
	t.Chdir(root)
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.CLI.AutoUpdate {
		t.Fatal("auto_update is on by default")
	}
	if err := os.WriteFile(filepath.Join(root, "reasonix.toml"), []byte("[cli]\nauto_update = true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err = Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.CLI.AutoUpdate {
		t.Fatal("a project file switched auto_update on")
	}
	if err := os.WriteFile(filepath.Join(home, "config.toml"), []byte("[cli]\nauto_update = true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if cfg, err = Load(); err != nil || !cfg.CLI.AutoUpdate {
		t.Fatalf("user config did not enable auto_update: %v", err)
	}
	var b strings.Builder
	renderCLIConfig(&b, cfg, RenderScopeUser)
	if !strings.Contains(b.String(), "auto_update = true") {
		t.Fatalf("render dropped auto_update:\n%s", b.String())
	}
}
